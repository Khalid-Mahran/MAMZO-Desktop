"""Runs static analysis for one Investigation and caches the result next to the quarantined file.

Status flow (matches docs/api-contract.md): queued -> running -> completed | failed.
No database schema change: the result is a JSON file `<stored_path>.static.json` (mode 0600).
"""
import contextlib
import json
import logging
import mmap
import os
import threading
from pathlib import Path

from sqlalchemy.orm import Session

from app.models.investigation import Investigation
from app.core.config import settings
from app.services import history, zip_password
from app.services.static_analysis import deadline
from app.services.static_analysis.pipeline import SCHEMA_VERSION, analyze

RESULT_SUFFIX = ".static.json"
log = logging.getLogger("mamzo.analysis")
TIME_LIMIT = float(os.environ.get("MAMZO_ANALYSIS_SECONDS", "120"))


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


_running: set = set()  # analyses running in THIS process; the database status alone can be stale after a crash
_guard = threading.Lock()
_timed_out: set = set()  # items whose analysis hit the time limit in this run: not retried, so zombie threads cannot stack up


def _read_cached(item: Investigation):
    """The cached result, or None if it is missing, damaged (for example cut short by a crash) or from an older schema."""
    try:
        stored = json.loads(_result_path(item).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return stored if isinstance(stored, dict) and stored.get("schema_version") == SCHEMA_VERSION else None


def _write_cached(item: Investigation, result: dict) -> None:
    """Write next to the sample, then rename: a crash can never leave a half-written result behind."""
    path = _result_path(item)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(result, out, ensure_ascii=False)
    os.replace(tmp, path)


def get_or_run(db: Session, item: Investigation) -> dict:
    if item.status == "completed":
        cached = _read_cached(item)
        if cached is not None:
            return cached
    key = str(item.id)
    if key in _timed_out:
        raise AnalysisError(504, f"Analysis stopped earlier: it took longer than {int(TIME_LIMIT)} seconds. Restart MAMZO to try again.")
    with _guard:
        if key in _running:
            raise AnalysisError(409, "Analysis already running")
        _running.add(key)
    try:
        db.refresh(item)
        if item.status == "completed":  # another request finished it while this one waited for the slot
            cached = _read_cached(item)
            if cached is not None:
                return cached
        return _run(db, item)
    finally:
        with _guard:
            _running.discard(key)


def _analyze_limited(item: Investigation, data) -> dict:
    """Run the analysis in a worker thread with a time limit. Hot loops check the deadline and stop themselves;
    the join timeout frees the request even if some library call does not."""
    box: dict = {}

    def work():
        deadline.start(TIME_LIMIT)
        try:
            box["result"] = analyze(
                str(item.id), item.filename, item.detected_type, data,
                max_depth=settings.max_extraction_depth, max_nodes=settings.max_graph_nodes,
                zip_password=zip_password.get_password(item.id),
            )
        except BaseException as err:  # re-raised in the caller
            box["error"] = err

    t = threading.Thread(target=work, daemon=True, name="mamzo-analysis")
    t.start()
    t.join(TIME_LIMIT + 15)
    if t.is_alive():
        _timed_out.add(str(item.id))
        raise deadline.AnalysisTimeout("worker did not stop")
    if "error" in box:
        raise box["error"]
    return box["result"]


def _run(db: Session, item: Investigation) -> dict:
    item.status = "running"
    db.commit()
    try:
        with _open_sample(item.stored_path) as data:
            result = _analyze_limited(item, data)
        _write_cached(item, result)
    except FileNotFoundError:
        item.status = "failed"
        db.commit()
        raise AnalysisError(404, "Sample file not found in quarantine")
    except (deadline.AnalysisTimeout, BufferError) as err:
        if isinstance(err, BufferError) and str(item.id) not in _timed_out:
            log.exception("analysis %s failed", item.id)
            item.status = "failed"
            db.commit()
            raise AnalysisError(500, "Analysis failed (details are in the MAMZO log)")
        _timed_out.add(str(item.id))
        log.warning("analysis %s stopped: time limit (%ss)", item.id, TIME_LIMIT)
        item.status = "failed"
        db.commit()
        raise AnalysisError(504, f"Analysis stopped: it took longer than {int(TIME_LIMIT)} seconds. The file may be built to stall parsers.")
    except Exception:
        log.exception("analysis %s failed", item.id)
        item.status = "failed"
        db.commit()
        raise AnalysisError(500, "Analysis failed (details are in the MAMZO log)")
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
