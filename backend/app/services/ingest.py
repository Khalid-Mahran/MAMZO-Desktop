"""Put a sample into quarantine and register it. Shared by the upload endpoint and the MCP server.

The sample is only copied and hashed, never executed.
"""
import os
from typing import BinaryIO

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.investigation import Investigation
from app.services import zip_password
from app.services.quarantine import store_upload
from app.services.validation import sanitize_filename


def register(db: Session, stream: BinaryIO, filename: str | None, zip_pw: str | None = None) -> Investigation:
    """Raises ValidationError for bad input (empty, too large, unsupported type)."""
    safe_name = sanitize_filename(filename)
    stored = store_upload(stream, settings.quarantine_dir, settings.max_upload_mb)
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
    if zip_pw and item.detected_type == "zip":
        zip_password.set_password(item.id, zip_pw)  # memory only, never stored
    return item
