"""Faults found by the stress round: small files that used much time or memory, deleting during work, damaged files."""
import json
import os
import struct
import time
import uuid
from types import SimpleNamespace

import pytest

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("SECRET_KEY", "test")

from app.core.config import settings
from app.models.investigation import Investigation
from app.services import analysis_runner, app_settings, intel
from app.services.dynamic import findings, strace
from app.services.evidence import EvidenceError, store
from app.services.static_analysis import deadline, ecosystem, inspector, strings_iocs


def _quick(limit, f, *a):
    t = time.monotonic()
    got = f(*a)
    assert time.monotonic() - t < limit
    return got


def test_a_write_full_of_line_ends_is_read_quickly():
    text = '1 openat(AT_FDCWD, "/etc/cron.d/x", O_WRONLY|O_CREAT, 0644) = 3\n' + ('1 write(3, "' + "\\n" * 2900 + '", 5800) = 5800\n') * 60
    _quick(8, strace.parse, text)


def test_a_very_long_number_in_a_recording_is_no_crash():
    strace.parse("12 nanosleep({tv_sec=" + "9" * 5000 + "}, NULL) = 0\n")


def test_text_that_looks_like_our_marker_costs_nothing():
    deadline.start(60)
    s = "redacted:" * 14000
    assert _quick(3, strings_iocs._hashed, s) == []


def test_the_loop_check_uses_one_map():
    deadline.start(60)
    adj = {str(i): [str(i + 1)] for i in range(400)}
    assert ecosystem._would_cycle(adj, "400", "0") is True
    assert ecosystem._would_cycle(adj, "0", "400") is False


def test_a_picture_of_filler_bytes_is_measured_quickly():
    d = b"\xff\xd8\xff\xda" + struct.pack(">H", 2) + b"\xff\x00" * (4 << 20) + b"\xff\xd9"
    assert _quick(3, inspector._jpeg_end, d) == len(d)


def test_a_lone_surrogate_in_a_report_is_removed():
    rep = json.dumps({"report_version": "1", "runs": [], "entry_points": [], "strings": {"in_memory": {"ansi": ["http://a\ud800b.com/xxxx"]}}}).encode()
    try:
        json.dumps(findings.parse_file("speakeasy", rep), ensure_ascii=False).encode("utf-8")
    except EvidenceError:
        pass


def test_evidence_with_wrong_contents_is_skipped(tmp_path):
    item = SimpleNamespace(stored_path=str(tmp_path / "s"))
    for bad in ([1], [{"id": "1"}], {"a": 1}):
        (tmp_path / "s.evidence.json").write_text(json.dumps(bad))
        assert store.load(item) == []


def test_damaged_settings_files_are_ignored(tmp_path, monkeypatch):
    monkeypatch.setenv("MAMZO_SETTINGS", str(tmp_path / "settings.json"))
    (tmp_path / "settings.json").write_text("[]")
    (tmp_path / "intel.json").write_text('{"virustotal": {"key": 5}}')
    assert app_settings.load()["history_enabled"] is True
    assert intel._load() == {"virustotal": {"key": 5}}
    (tmp_path / "intel.json").write_text("[]")
    assert intel._load() == {}


@pytest.mark.skipif(os.name == "nt", reason="uses utime on a folder of loose files")
def test_what_a_killed_program_left(tmp_path, monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.core.database import Base

    monkeypatch.setattr(settings, "quarantine_dir", str(tmp_path))
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    keep, gone, new = (uuid.uuid4().hex for _ in range(3))
    for n in (keep, keep + ".static.json", gone, gone + ".evidence.json", new, "note.txt"):
        (tmp_path / n).write_text("x")
        if not n.startswith(new):
            os.utime(tmp_path / n, (1, 1))
    with Session(eng) as db:
        cols = {c.name for c in Investigation.__table__.columns}
        row = {"id": uuid.uuid4(), "filename": "a", "stored_path": str(tmp_path / keep), "sha256": "0" * 64, "size_bytes": 1, "size": 1, "detected_type": "pe", "status": "running"}
        db.add(Investigation(**{k: v for k, v in row.items() if k in cols}))
        db.commit()
        analysis_runner.clean_up(db)
        assert db.query(Investigation).one().status == "queued"
        assert len(list(tmp_path.iterdir())) == 6  # a start never deletes a file
        analysis_runner.remove_orphans(db)
    assert {f.name for f in tmp_path.iterdir()} == {keep, keep + ".static.json", new, "note.txt"}
