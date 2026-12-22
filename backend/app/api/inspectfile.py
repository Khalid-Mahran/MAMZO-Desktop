"""POST /api/inspect: look inside ANY file for a hidden program. POST /api/inspect/extract: open a program found inside as a normal analysis.

The file is read into memory (size limit below), looked at as bytes, and never executed, loaded or saved by the first endpoint.
"""
import io
import threading

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.schemas.investigation import InvestigationOut
from app.services import ingest
from app.services.static_analysis import inspector, report_docx
from app.services.validation import ValidationError, sanitize_filename

router = APIRouter()
CHUNK = 1024 * 1024
_slots = threading.Semaphore(2)  # each file is held in memory


def _read(stream) -> bytes:
    out = bytearray()
    while True:
        chunk = stream.read(CHUNK)
        if not chunk:
            break
        out += chunk
        if len(out) > inspector.MAX_BYTES:
            raise HTTPException(status_code=413, detail=f"File exceeds the {inspector.MAX_BYTES // (1024 * 1024)} MB limit of this check")
    if not out:
        raise HTTPException(status_code=400, detail="File is empty")
    return bytes(out)


def _name(raw) -> str:
    try:
        return sanitize_filename(raw)
    except ValidationError as err:
        raise HTTPException(status_code=err.status_code, detail=err.detail)


@router.post("/inspect")
def inspect_any_file(file: UploadFile = File(...)):
    name = _name(file.filename)
    with _slots:
        return inspector.inspect(name, _read(file.file))


@router.post("/inspect/report")
def inspection_report(file: UploadFile = File(...)):
    """The same check as a Word file. The file is read again, so that the report cannot say something the check did not."""
    name = _name(file.filename)
    with _slots:
        body = report_docx.build_inspection(inspector.inspect(name, _read(file.file)))
    return Response(body, media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document", headers={"Content-Disposition": 'attachment; filename="mamzo_check.docx"'})


@router.post("/inspect/extract", response_model=InvestigationOut, status_code=201)
def extract_program(file: UploadFile = File(...), offset: int = Form(...), db: Session = Depends(get_db)):
    """Cut the Windows program that starts at `offset` out of the file (in memory) and register it like any upload."""
    name = _name(file.filename)
    data = _read(file.file)
    prog = next((p for p in inspector.find_programs(data) if p["offset"] == offset and p["format"] == "PE"), None)
    if prog is None:
        raise HTTPException(status_code=404, detail="No Windows program starts at that position")
    stem = name.rsplit(".", 1)[0][:60]
    try:
        return ingest.register(db, io.BytesIO(data[offset:offset + prog["size"]]), f"{stem}_at_{offset}.exe")
    except ValidationError as err:
        raise HTTPException(status_code=err.status_code, detail=err.detail)
