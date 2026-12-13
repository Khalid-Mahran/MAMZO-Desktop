"""Graph node levels and node lookup: pure functions, no network."""
import hashlib
import importlib.util
import io
import os
import tempfile
import zipfile

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("SECRET_KEY", "test")
os.environ.setdefault("QUARANTINE_DIR", tempfile.mkdtemp())

import pytest  # noqa: E402

from app.services.static_analysis import ecosystem, rules  # noqa: E402
from app.services.static_analysis.pipeline import analyze  # noqa: E402

SMOKE = os.path.join(os.path.dirname(__file__), "..", "..", "packaging", "smoke_test.py")


def tiny_pe() -> bytes:
    if not os.path.exists(SMOKE):
        pytest.skip("packaging/smoke_test.py not found")
    spec = importlib.util.spec_from_file_location("smoke_test", SMOKE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.tiny_pe()


def make_zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def test_find_member_direct_nested_and_missing():
    inner = make_zip({"deep/x.bin": b"deep-bytes"})
    outer = make_zip({"a.txt": b"hello", "inner.zip": inner})
    assert ecosystem.find_member(io.BytesIO(outer), sha(b"hello")) == b"hello"
    assert ecosystem.find_member(io.BytesIO(outer), sha(b"deep-bytes")) == b"deep-bytes"
    assert ecosystem.find_member(io.BytesIO(outer), sha(b"nope")) is None


def test_level_is_computed_from_rule_hits_only(monkeypatch):
    pe = tiny_pe()
    outer = make_zip({"one.exe": pe, "note.txt": b"plain"})
    plain = analyze("x", "o.zip", "zip", outer)
    nodes = {n["label"].split("!")[-1]: n for n in plain["graph"]["nodes"]}
    assert nodes["one.exe"]["level"] == "low" and nodes["one.exe"]["rules"] == {"strong": 0, "weak": 0, "ids": []}
    assert nodes["note.txt"].get("level") is None and nodes["o.zip"].get("level") is None

    def fake(evidence):
        return {"heuristics": [{"rule_id": "H-A", "strength": "weak", "name": "", "techniques": [], "evidence": []}], "mitre": []}
    monkeypatch.setattr(rules, "evaluate", fake)
    r = analyze("x", "o.zip", "zip", outer)
    assert next(n for n in r["graph"]["nodes"] if n["label"].endswith("one.exe"))["level"] == "medium"

    def fake_strong(evidence):
        return {"heuristics": [{"rule_id": "H-B", "strength": "strong", "name": "", "techniques": [], "evidence": []},
                               {"rule_id": "H-C", "strength": "weak", "name": "", "techniques": [], "evidence": []}], "mitre": []}
    monkeypatch.setattr(rules, "evaluate", fake_strong)
    r = analyze("x", "o.zip", "zip", outer)
    n = next(n for n in r["graph"]["nodes"] if n["label"].endswith("one.exe"))
    assert n["level"] == "high" and n["rules"]["strong"] == 1 and n["rules"]["weak"] == 1
