"""Tiny settings file (JSON) next to the database. Only holds user switches."""
import json
import os
from pathlib import Path

_DEFAULTS = {"history_enabled": True, "light_theme": False}


def _path() -> Path | None:
    p = os.environ.get("MAMZO_SETTINGS")
    return Path(p) if p else None


def load() -> dict:
    p = _path()
    if p and p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError
            return {**_DEFAULTS, **{k: data[k] for k in _DEFAULTS if isinstance(data.get(k), bool)}}
        except (OSError, ValueError):
            pass
    return dict(_DEFAULTS)


def save(values: dict) -> dict:
    cur = load()
    cur.update({k: bool(v) for k, v in values.items() if k in _DEFAULTS})
    p = _path()
    if p:
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(cur), encoding="utf-8")
        os.replace(tmp, p)
    return cur


def history_enabled() -> bool:
    return load()["history_enabled"]
