"""Quarantine storage: stream an upload to disk, hash it, never execute it."""
import hashlib
import os
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from app.services.validation import ValidationError, detect_file_type

CHUNK_SIZE = 1024 * 1024  # 1 MB


@dataclass
class StoredFile:
    stored_path: str
    sha256: str
    size_bytes: int
    detected_type: str


def store_upload(stream: BinaryIO, quarantine_dir: str, max_mb: int) -> StoredFile:
    """Stream `stream` into quarantine. Raises ValidationError on bad input."""
    directory = Path(quarantine_dir).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)

    if shutil.disk_usage(directory).free < 300 * 1024 * 1024:
        raise ValidationError(507, "Less than 300 MB are free on this disk. Delete old analyses in History first.")
    max_bytes = max_mb * 1024 * 1024
    target = directory / uuid.uuid4().hex  # server-chosen name, no extension
    hasher = hashlib.sha256()
    size = 0
    detected_type = None

    try:
        first = stream.read(CHUNK_SIZE)
        if not first:
            raise ValidationError(400, "File is empty")
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            chunk = first
            while chunk:
                if detected_type is None:
                    detected_type = detect_file_type(chunk[:8])
                size += len(chunk)
                if size > max_bytes:
                    raise ValidationError(413, f"File exceeds {max_mb} MB limit")
                hasher.update(chunk)
                out.write(chunk)
                chunk = stream.read(CHUNK_SIZE)

        if size == 0:
            raise ValidationError(400, "File is empty")
    except Exception:
        target.unlink(missing_ok=True)  # never leave partial files behind
        raise

    return StoredFile(
        stored_path=str(target),
        sha256=hasher.hexdigest(),
        size_bytes=size,
        detected_type=detected_type,
    )
