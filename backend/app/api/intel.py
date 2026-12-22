"""Optional online lookups (VirusTotal hash search). Off until the user adds a key."""
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import Investigation
from app.services import intel

router = APIRouter()


class KeyIn(BaseModel):
    api_key: str = Field(default="", max_length=200)
    name: str | None = Field(default=None, max_length=40)


class MetaIn(BaseModel):
    name: str | None = Field(default=None, max_length=40)
    enabled: bool | None = None


def _available(service: str) -> None:
    t = intel.SERVICE_TYPES.get(service)
    if t is None:
        raise HTTPException(status_code=404, detail="Unknown service")
    if not t["available"]:
        raise HTTPException(status_code=409, detail=f"{t['title']} is not supported yet")


@router.get("/intel/status")
def status():
    return {"online": intel.is_online(), "types": intel.types(),
            "services": {k: intel.key_info(k) for k, v in intel.SERVICE_TYPES.items() if v["available"]}}


@router.put("/intel/{service}")
def put_key(service: str, body: KeyIn):
    _available(service)
    try:
        intel.set_key(service, body.api_key, body.name)
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))
    return intel.key_info(service)


@router.patch("/intel/{service}")
def patch_service(service: str, body: MetaIn):
    _available(service)
    if not intel.set_meta(service, body.name, body.enabled):
        raise HTTPException(status_code=404, detail="Service has no key yet")
    return intel.key_info(service)


@router.post("/intel/{service}/test")
def test_key(service: str):
    _available(service)
    return intel.test_service(service)


@router.get("/analysis/{analysis_id}/virustotal")
def virustotal(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    item = db.get(Investigation, analysis_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return intel.vt_lookup(item.sha256)


@router.get("/intel/clipboard")
def clipboard():
    return intel.read_clipboard_key()


@router.get("/analysis/{analysis_id}/hybrid")
def hybrid(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    item = db.get(Investigation, analysis_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return intel.ha_lookup(item.sha256)


@router.get("/intel/{service}/lookup/{sha256}")
def lookup(service: str, sha256: str):
    """Online lookup of one hash (used by the graph for any node). Only the hash is sent."""
    _available(service)
    return intel.vt_lookup(sha256) if service == "virustotal" else intel.ha_lookup(sha256)
