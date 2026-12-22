"""Recorded evidence of an analysis: add a capture, trace, dump or findings text; list; remove. Files are read, never run and never kept."""
import mmap
import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.api.analysis import _result_for
from app.core.database import get_db
from app.services import evidence
from app.services.evidence import EvidenceError, correlate, store
from app.services.static_analysis.deadline import AnalysisTimeout
from app.services.validation import ValidationError, sanitize_filename

router = APIRouter()


def _view(item, result) -> dict:
    items = store.load(item)
    return {"items": items, "links": correlate.correlate(result, items)}


@router.get("/analysis/{analysis_id}/evidence")
def list_evidence(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    return _view(*_result_for(db, analysis_id))


@router.post("/analysis/{analysis_id}/evidence", status_code=201)
def add_evidence(analysis_id: uuid.UUID, file: UploadFile = File(...), process: str = Form("", max_length=260), pid: int | None = Form(None, ge=0, le=2**32 - 1),
                 date: str = Form("", max_length=10), utc_offset: float | None = Form(None, ge=-14, le=14), marker: str = Form("", max_length=200),
                 db: Session = Depends(get_db)):
    item, result = _result_for(db, analysis_id)
    opts = {"process": process, "pid": pid, "date": date, "utc_offset": utc_offset, "marker": marker}
    f = file.file
    try:
        name = sanitize_filename(file.filename)
        f.seek(0, 2)
        size = f.tell()
        f.seek(0)
        if size > evidence.MAX_BYTES:
            raise HTTPException(status_code=413, detail=f"File is larger than {evidence.MAX_BYTES // (1024 * 1024)} MB")
        if size < 1024 * 1024:
            found = evidence.analyze(name, f.read(), opts)
        else:
            f.rollover()
            f.flush()
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                found = evidence.analyze(name, mm, opts)
        store.add(item, found)
    except ValidationError as err:
        raise HTTPException(status_code=err.status_code, detail=err.detail)
    except EvidenceError as err:
        raise HTTPException(status_code=422, detail=str(err))
    except AnalysisTimeout:
        raise HTTPException(status_code=504, detail="Reading this file took too long and was stopped")
    return _view(item, result)


@router.delete("/analysis/{analysis_id}/evidence/{evidence_id}")
def remove_evidence(analysis_id: uuid.UUID, evidence_id: str, db: Session = Depends(get_db)):
    item, result = _result_for(db, analysis_id)
    if not store.remove(item, evidence_id):
        raise HTTPException(status_code=404, detail="No such evidence")
    return _view(item, result)
