"""GET /api/analysis/{analysis_id}/results and GET /api/reports/{analysis_id} (static analysis only)."""
import uuid

import io
import zipfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import Investigation
from app.schemas.static_analysis import Graph, StaticResultOut, YaraOut
from app.services.analysis_runner import AnalysisError, get_or_run
from app.services.static_analysis import report as report_mod
from app.services.static_analysis.disasm import disassemble_entry

router = APIRouter()


def _result_for(db: Session, analysis_id: uuid.UUID) -> tuple[Investigation, dict]:
    item = db.get(Investigation, analysis_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    try:
        return item, get_or_run(db, item)
    except AnalysisError as err:
        raise HTTPException(status_code=err.status_code, detail=err.detail)


@router.get("/analysis/{analysis_id}/results", response_model=StaticResultOut)
def get_results(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    return _result_for(db, analysis_id)[1]


@router.get("/analysis/{analysis_id}/graph", response_model=Graph)
def get_graph(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    return _result_for(db, analysis_id)[1]["graph"]


@router.get("/analysis/{analysis_id}/mitre")
def get_mitre(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    res = _result_for(db, analysis_id)[1]
    return {"techniques": res["mitre"], "heuristics": res["heuristics"], "risk": res["risk"]}


@router.get("/analysis/{analysis_id}/yara", response_model=YaraOut)
def get_yara(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    return _result_for(db, analysis_id)[1]["yara"]


@router.get("/reports/{analysis_id}")
def get_report(analysis_id: uuid.UUID, format: str = "json", db: Session = Depends(get_db)):
    if format not in ("json", "markdown"):
        raise HTTPException(status_code=400, detail="format must be 'json' or 'markdown'")
    item, result = _result_for(db, analysis_id)
    rep = report_mod.build_report({"filename": item.filename}, result)
    if format == "markdown":
        return PlainTextResponse(report_mod.to_markdown(rep), media_type="text/markdown")
    return rep


@router.get("/analysis/{analysis_id}/disasm")
def get_disasm(analysis_id: uuid.UUID, member: str | None = None, db: Session = Depends(get_db)):
    item = db.get(Investigation, analysis_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    try:
        data = Path(item.stored_path).read_bytes()
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Sample file not found in quarantine")
    if member:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                info = z.getinfo(member)
                if info.file_size > 50 * 1024 * 1024:
                    raise HTTPException(status_code=413, detail="Member too large")
                data = z.read(info)
        except KeyError:
            raise HTTPException(status_code=404, detail="Member not found in archive")
        except zipfile.BadZipFile:
            raise HTTPException(status_code=400, detail="Not a ZIP archive")
    try:
        return disassemble_entry(data)
    except Exception:
        raise HTTPException(status_code=422, detail="Not a valid PE file")
