"""Runs static analysis for one Investigation and caches the result next to the quarantined file.

Status flow (matches docs/api-contract.md): queued -> running -> completed | failed.
No database schema change: the result is a JSON file `<stored_path>.static.json` (mode 0600).
"""
import contextlib
import errno
import json
import logging
import mmap
import os
import re
import threading
import time
import uuid
from pathlib import Path

from sqlalchemy.exc import InvalidRequestError
from sqlalchemy.orm import Session

from app.models.investigation import Investigation
from app.core.config import settings
from app.services import history, zip_password
from app.services.static_analysis import deadline
from app.services.static_analysis.pipeline import SCHEMA_VERSION, analyze

RESULT_SUFFIX = ".static.json"
log = logging.getLogger("mamzo.analysis")
TIME_LIMIT = float(os.environ.get("MAMZO_ANALYSIS_SECONDS", "120"))


GONE = "The stored copy of this file is missing or cannot be opened. An antivirus program may have removed or blocked it."
LARGE_BYTES = 64 * 1024 * 1024  # above this the file is memory-mapped, not read into RAM


@contextlib.contextmanager
def _open_sample(path: str):
    """Yield the sample as bytes (small) or a read-only mmap (large). The OS pages it in on demand."""
    small = None
    try:
        f = open(path, "rb")
        if os.fstat(f.fileno()).st_size <= LARGE_BYTES:
            with f:
                small = f.read()  # closed before the work starts: Windows cannot delete a file that is open
    except OSError as err:
        if err.errno in (errno.ENOENT, errno.EINVAL, errno.EACCES, errno.EPERM):  # an antivirus program removes a sample or refuses to open it
            raise FileNotFoundError(err.errno, GONE) from err
        raise
    if small is not None:
        yield small
        return
    with f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        yield mm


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
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(stored, dict) or stored.get("schema_version") != SCHEMA_VERSION:
        return None
    from app.schemas.static_analysis import StaticResultOut

    try:
        StaticResultOut.model_validate(stored)
    except ValueError:
        return None  # damaged on the disk: it is made again
    return stored


def _write_cached(item: Investigation, result: dict) -> None:
    """Write next to the sample, then rename: a crash can never leave a half-written result behind."""
    path = _result_path(item)
    write_private(path, result)


def write_private(path: Path, data) -> None:
    """JSON with mode 0600 through a temporary file of its own name: two MAMZO programs can write at the same time."""
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(data, out, ensure_ascii=False)
        for i in range(20):  # Windows refuses while another request is reading the file
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if i == 19:
                    raise
                time.sleep(0.05)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def busy(item: Investigation) -> bool:
    with _guard:
        return str(item.id) in _running or item.status == "running"


def still_there(db: Session, item: Investigation) -> bool:
    """False when the analysis was deleted while work on it was going on: then nothing of it may stay behind."""
    if db.query(Investigation.id).filter(Investigation.id == item.id).first() is not None:
        return True
    history.remove_files(item.stored_path)
    return False


def clean_up(db: Session) -> None:
    """At the start: a program that was killed can leave analyses marked as running. Files are never deleted here."""
    db.query(Investigation).filter(Investigation.status == "running").update({"status": "queued"})
    db.commit()


def remove_orphans(db: Session) -> None:
    """Part of "Delete history": files that no entry points to, for example after a program was killed while it copied a sample."""
    known = {Path(p).name for (p,) in db.query(Investigation.stored_path)}
    folder = Path(settings.quarantine_dir)
    old = time.time() - 600  # another MAMZO may be copying a file right now
    for f in folder.iterdir() if folder.is_dir() else []:
        if re.fullmatch(r"[0-9a-f]{32}(?:\..*)?", f.name) and f.name[:32] not in known:
            try:
                if f.is_file() and not f.is_symlink() and f.stat().st_mtime < old:
                    f.unlink()
            except OSError:
                pass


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
        try:
            db.refresh(item)
        except InvalidRequestError:
            raise AnalysisError(404, "This analysis was deleted")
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
        if not still_there(db, item):
            db.expunge(item)
            raise AnalysisError(404, "This analysis was deleted")
    except AnalysisError:
        raise
    except FileNotFoundError:
        if not still_there(db, item):
            db.expunge(item)
            raise AnalysisError(404, "This analysis was deleted")
        item.status = "failed"
        db.commit()
        raise AnalysisError(404, GONE)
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
        history.save(db, item.id, history.build(result, (result.get("pe_extra") or {}).get("imphash")))
    except Exception:
        db.rollback()  # history is a bonus: never fail the analysis because of it
    return result
