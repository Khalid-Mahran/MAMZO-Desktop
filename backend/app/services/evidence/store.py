"""The findings of the evidence added to one analysis: a JSON file next to the quarantined sample (mode 0600). Raw evidence is never stored."""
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
    return data if isinstance(data, list) else []


def replace(tmp, path) -> None:
    for i in range(20):  # Windows refuses while another request is reading the file
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if i == 19:
                raise
            time.sleep(0.05)


def _save(item: Investigation, rows: list[dict]) -> None:
    path = _path(item)
    if not rows:
        path.unlink(missing_ok=True)
        return
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(rows, out, ensure_ascii=False)
    replace(tmp, path)


def add(item: Investigation, found: dict) -> dict:
    from app.services.evidence import EvidenceError

    with _lock:
        rows = [r for r in load(item) if not (r["sha256"] == found["sha256"] and r["kind"] == found["kind"])]  # added again: the new reading replaces the old
        if len(rows) >= MAX_ITEMS:
            raise EvidenceError(f"An analysis holds up to {MAX_ITEMS} evidence files. Remove one first.")
        found = {"id": uuid.uuid4().hex, **found}
        _save(item, rows + [found])
    return found


def remove(item: Investigation, evidence_id: str) -> bool:
    with _lock:
        rows = load(item)
        left = [r for r in rows if r["id"] != evidence_id]
        if len(left) == len(rows):
            return False
        _save(item, left)
    return True
