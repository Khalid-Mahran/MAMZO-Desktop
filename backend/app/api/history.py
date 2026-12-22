"""History, similarity and comparison (local database only)."""
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.fingerprint import Fingerprint
from app.models.investigation import Investigation
from app.services import app_settings, history

router = APIRouter()


def _busy(item: Investigation) -> bool:
    """Being analyzed now. One that has been "running" for an hour was left behind when the program was closed."""
    made = item.created_at if item.created_at.tzinfo else item.created_at.replace(tzinfo=timezone.utc)
    return item.status == "running" and datetime.now(timezone.utc) - made < timedelta(hours=1)


@router.get("/history")
def list_history(db: Session = Depends(get_db)):
    rows = db.query(Investigation).order_by(Investigation.created_at.desc()).limit(200).all()
    return [{"analysis_id": str(r.id), "filename": r.filename, "sha256": r.sha256, "size_bytes": r.size_bytes,
             "detected_type": r.detected_type, "status": r.status, "created_at": r.created_at.isoformat()} for r in rows]


@router.delete("/analysis/{analysis_id}")
def delete_analysis(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    item = db.get(Investigation, analysis_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    if _busy(item):
        raise HTTPException(status_code=409, detail="This analysis is still running")
    history.delete(db, item)
    return {"deleted": 1}


@router.delete("/history")
def delete_all(db: Session = Depends(get_db)):
    """Every finished analysis with its sample, results and evidence."""
    n = busy = 0
    for item in db.query(Investigation).all():
        if _busy(item):
            busy += 1
            continue
        history.delete(db, item)
        n += 1
    return {"deleted": n, "still_running": busy}


@router.get("/analysis/{analysis_id}/similar")
def similar(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    if db.get(Investigation, analysis_id) is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return history.find_similar(db, analysis_id)


@router.get("/compare/{a}/{b}")
def compare(a: uuid.UUID, b: uuid.UUID, db: Session = Depends(get_db)):
    fa, fb = db.get(Fingerprint, a), db.get(Fingerprint, b)
    if fa is None or fb is None:
        raise HTTPException(status_code=404, detail="Both analyses must be completed first")
    A, B = history._load(fa), history._load(fb)
    ia, ib = set(A["imports"]), set(B["imports"])
    return {**history.compare(A, B),
            "imports": {"only_a": len(ia - ib), "only_b": len(ib - ia), "shared": len(ia & ib)},
            "network": {"only_a": sorted(set(A["network"]) - set(B["network"]))[:50],
                        "only_b": sorted(set(B["network"]) - set(A["network"]))[:50],
                        "shared": sorted(set(A["network"]) & set(B["network"]))[:50]}}


@router.get("/settings")
def get_settings():
    return app_settings.load()


@router.put("/settings")
def put_settings(body: dict):
    return app_settings.save(body)


@router.delete("/history/memory")
def clear_memory(db: Session = Depends(get_db)):
    """Forget all fingerprints (the analyses themselves stay)."""
    n = db.query(Fingerprint).delete()
    db.commit()
    return {"cleared": n}
