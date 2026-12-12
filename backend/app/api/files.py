"""POST /api/files/upload and GET /api/analysis/{analysis_id}."""
import os
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.models.investigation import Investigation
from app.schemas.investigation import InvestigationOut
from app.services.quarantine import store_upload
from app.services.validation import ValidationError, sanitize_filename

router = APIRouter()


@router.post("/files/upload", response_model=InvestigationOut, status_code=201)
def upload_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    try:
        safe_name = sanitize_filename(file.filename)
        stored = store_upload(
            file.file, settings.quarantine_dir, settings.max_upload_mb
        )
    except ValidationError as err:
        raise HTTPException(status_code=err.status_code, detail=err.detail)

    try:
        item = Investigation(
            filename=safe_name,
            sha256=stored.sha256,
            size_bytes=stored.size_bytes,
            detected_type=stored.detected_type,
            stored_path=stored.stored_path,
        )
        db.add(item)
        db.commit()
        db.refresh(item)
    except Exception:
        db.rollback()
        os.unlink(stored.stored_path)  # no orphan files if the DB write fails
        raise
    return item


@router.get("/analysis/{analysis_id}", response_model=InvestigationOut)
def get_analysis(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    item = db.get(Investigation, analysis_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return item
