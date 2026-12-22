"""The findings of the evidence added to one analysis: a JSON file next to the quarantined sample (mode 0600). Raw evidence is never stored."""
import contextlib
import json
import os
import threading
import time
import uuid
from pathlib import Path

from app.models.investigation import Investigation

SUFFIX = ".evidence.json"
MAX_ITEMS = 12
_lock = threading.Lock()


def _path(item: Investigation) -> Path:
    return Path(item.stored_path + SUFFIX)


def load(item: Investigation) -> list[dict]:
    try:
        data = json.loads(_path(item).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [r for r in data if _whole(r)] if isinstance(data, list) else []


SCHEMA = 2  # findings of an older MAMZO have another shape: they are not shown, and the file can be added again


def _whole(r) -> bool:
    return (isinstance(r, dict) and r.get("schema") == SCHEMA and isinstance(r.get("findings"), dict)
            and all(isinstance(r.get(k), str) for k in ("id", "kind", "name", "sha256", "kind_label")))


@contextlib.contextmanager
def _only_one(item: Investigation):
    """A lock that also holds between two MAMZO programs."""
    lock = Path(item.stored_path + SUFFIX + ".lock")
    end = time.monotonic() + 15
    with _lock:
        while True:
            try:
                os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
                break
            except FileExistsError:
                try:
                    stale = time.time() - lock.stat().st_mtime > 30
                except OSError:
                    continue
                if stale or time.monotonic() > end:
                    lock.unlink(missing_ok=True)
                time.sleep(0.02)
        try:
            yield
        finally:
            lock.unlink(missing_ok=True)


def _save(item: Investigation, rows: list[dict]) -> None:
    path = _path(item)
    if not rows:
        path.unlink(missing_ok=True)
        return
    from app.services.analysis_runner import write_private

    write_private(path, rows)


def add(item: Investigation, found: dict) -> dict:
    from app.services.evidence import EvidenceError

    with _only_one(item):
        rows = [r for r in load(item) if not (r["sha256"] == found["sha256"] and r["kind"] == found["kind"])]  # added again: the new reading replaces the old
        if len(rows) >= MAX_ITEMS:
            raise EvidenceError(f"An analysis holds up to {MAX_ITEMS} evidence files. Remove one first.")
        found = {"id": uuid.uuid4().hex, "schema": SCHEMA, **found}
        _save(item, rows + [found])
    return found


def remove(item: Investigation, evidence_id: str) -> bool:
    with _only_one(item):
        rows = load(item)
        left = [r for r in rows if r["id"] != evidence_id]
        if len(left) == len(rows):
            return False
        _save(item, left)
    return True
