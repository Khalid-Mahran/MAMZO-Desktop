"""Runs static analysis for one Investigation and caches the result next to the quarantined file.

Status flow (matches docs/api-contract.md): queued -> running -> completed | failed.
No database schema change: the result is a JSON file `<stored_path>.static.json` (mode 0600).
"""
import contextlib
import json
import mmap
import os
from pathlib import Path

from sqlalchemy.orm import Session

from app.models.investigation import Investigation
from app.core.config import settings
from app.services import history
from app.services.static_analysis.pipeline import SCHEMA_VERSION, analyze

RESULT_SUFFIX = ".static.json"


LARGE_BYTES = 64 * 1024 * 1024  # above this the file is memory-mapped, not read into RAM


@contextlib.contextmanager
def _open_sample(path: str):
    """Yield the sample as bytes (small) or a read-only mmap (large). The OS pages it in on demand."""
    with open(path, "rb") as f:
        if os.fstat(f.fileno()).st_size > LARGE_BYTES:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                yield mm
        else:
            yield f.read()


class AnalysisError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _result_path(item: Investigation) -> Path:
    return Path(item.stored_path + RESULT_SUFFIX)


def get_or_run(db: Session, item: Investigation) -> dict:
    cached = _result_path(item)
    if item.status == "completed" and cached.exists():
        stored = json.loads(cached.read_text(encoding="utf-8"))
        if stored.get("schema_version") == SCHEMA_VERSION:
            return stored
    if item.status == "running":
        raise AnalysisError(409, "Analysis already running")

    item.status = "running"
    db.commit()
    try:
        with _open_sample(item.stored_path) as data:
            result = analyze(
                str(item.id), item.filename, item.detected_type, data,
                max_depth=settings.max_extraction_depth, max_nodes=settings.max_graph_nodes,
            )
        fd = os.open(cached, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(result, out, ensure_ascii=False)
    except FileNotFoundError:
        item.status = "failed"
        db.commit()
        raise AnalysisError(404, "Sample file not found in quarantine")
    except Exception:
        item.status = "failed"
        db.commit()
        raise AnalysisError(500, "Analysis failed")
    item.status = "completed"
    db.commit()
    try:
        history.save(db, item.id, history.build(result, _imphash(item)))
    except Exception:
        db.rollback()  # history is a bonus: never fail the analysis because of it
    return result


def _imphash(item: Investigation):
    if item.detected_type != "pe":
        return None
    try:
        import pefile

        pe = pefile.PE(item.stored_path, fast_load=False)
        try:
            return pe.get_imphash() or None
        finally:
            pe.close()
    except Exception:
        return None
