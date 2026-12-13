"""POST /api/files/upload and GET /api/analysis/{analysis_id}."""
import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import Investigation
from app.schemas.investigation import InvestigationOut
from app.services import ingest
from app.services.validation import ValidationError

router = APIRouter()


@router.post("/files/upload", response_model=InvestigationOut, status_code=201)
def upload_file(file: UploadFile = File(...), zip_pw: str | None = Form(None, alias="zip_password"), db: Session = Depends(get_db)):
    try:
        return ingest.register(db, file.file, file.filename, zip_pw)
    except ValidationError as err:
        raise HTTPException(status_code=err.status_code, detail=err.detail)


@router.get("/analysis/{analysis_id}", response_model=InvestigationOut)
def get_analysis(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    item = db.get(Investigation, analysis_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return item
