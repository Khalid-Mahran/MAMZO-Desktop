"""The any-file inspector and the verdict light. Bytes only; nothing is executed. The model is replaced by a fake score."""
import importlib.util
import io
import os
import random
import struct
import tempfile
import zlib

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("SECRET_KEY", "test")
os.environ.setdefault("QUARANTINE_DIR", tempfile.mkdtemp())
os.environ.setdefault("MAMZO_SETTINGS", os.path.join(tempfile.mkdtemp(), "settings.json"))

import pytest  # noqa: E402

from app.services.static_analysis import inspector, ml_ember, pipeline, report, report_docx  # noqa: E402

SMOKE = os.path.join(os.path.dirname(__file__), "..", "..", "packaging", "smoke_test.py")


def tiny_pe() -> bytes:
    if not os.path.exists(SMOKE):
        pytest.skip("packaging/smoke_test.py not found")
    spec = importlib.util.spec_from_file_location("smoke_test", SMOKE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.tiny_pe()


def fake_score(p):
    return lambda data: {"available": True, "malicious_probability": p, "calibrated": False, "threshold": 0.5, "leans": "x", "model": "fake", "source": "fake", "note": "fake"}


def png() -> bytes:
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")) + chunk(b"IEND", b"")


def jpeg() -> bytes:
    thumb_like = b"\xff\xd8\xff\xd9" + b"x" * 10  # an inner EOI inside an APP segment must not end the picture
    app1 = b"\xff\xe1" + struct.pack(">H", 2 + len(thumb_like)) + thumb_like
    sos = b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x01\x00\x00\x3f\x00"
    return b"\xff\xd8" + app1 + sos + b"\x12\xff\x00\x34\xff\xd0\x56" + b"\xff\xd9"


def gif() -> bytes:
    return b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0, 0, 0) + b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0) + b"\x02" + b"\x02\x4c\x01\x00" + b"\x3b"


def test_formats_end_where_they_should():
    assert inspector.container_end(png(), "PNG") == len(png())
    assert inspector.container_end(jpeg(), "JPEG") == len(jpeg())
    assert inspector.container_end(gif(), "GIF") == len(gif())
    assert inspector.container_end(png()[:-5], "PNG") is None  # cut short: no end to speak of


def test_plain_picture_has_no_program_and_a_green_light(monkeypatch):
    monkeypatch.setattr(ml_ember, "score", fake_score(0.99))
    for data, fmt in ((png(), "PNG"), (jpeg(), "JPEG"), (gif(), "GIF")):
        r = inspector.inspect("a", data)
        assert r["file_type"]["format"] == fmt and r["programs"] == []
        assert r["verdict"]["light"] == "green" and r["verdict"]["percent"] is None and r["verdict"]["label"] == "No program found"
        assert r["extra_data"] is None


@pytest.mark.parametrize("make", [png, jpeg, gif])
def test_program_appended_to_a_picture_is_found_and_scored(monkeypatch, make):
    monkeypatch.setattr(ml_ember, "score", fake_score(0.9512))
    pic, pe = make(), tiny_pe()
    r = inspector.inspect("cat.png", pic + b"junk" + pe)
    assert len(r["programs"]) == 1
    p = r["programs"][0]
    assert p["format"] == "PE" and p["offset"] == len(pic) + 4 and p["size"] == len(pe) and not p["whole_file"]
    assert "appended after the end" in p["location"]
    assert r["verdict"]["light"] == "red" and r["verdict"]["percent"] == 95
    assert any(f["level"] == "high" for f in r["findings"])


def test_light_levels_follow_the_model_lines(monkeypatch):
    pe = tiny_pe()
    for prob, light, pct in ((0.90, "red", 90), (0.8999, "amber", 89), (0.50, "amber", 50), (0.4999, "green", 49), (0.0, "green", 0)):
        monkeypatch.setattr(ml_ember, "score", fake_score(prob))
        v = inspector.inspect("x.exe", pe)["verdict"]
        assert (v["light"], v["percent"]) == (light, pct), prob


def test_a_program_file_itself_and_its_overlay(monkeypatch):
    monkeypatch.setattr(ml_ember, "score", fake_score(0.2))
    pe = tiny_pe()
    r = inspector.inspect("a.exe", pe + b"\x00" * 100)
    assert r["file_type"]["kind"] == "program" and r["programs"][0]["whole_file"] and r["programs"][0]["size"] == len(pe)
    assert r["extra_data"]["size"] == 100 and r["verdict"]["light"] == "green"
    assert not any(f["level"] == "high" for f in r["findings"])


def test_second_program_inside_a_program_file_is_found(monkeypatch):
    monkeypatch.setattr(ml_ember, "score", fake_score(0.95))
    pe = tiny_pe()
    r = inspector.inspect("a.exe", pe + pe)
    assert [p["offset"] for p in r["programs"]] == [0, len(pe)]
    assert "appended after the end" in r["programs"][1]["location"]


def test_random_mz_bytes_are_not_a_program(monkeypatch):
    monkeypatch.setattr(ml_ember, "score", fake_score(0.99))
    rng = random.Random(1)
    blob = b"".join(b"MZ" + bytes(rng.randrange(256) for _ in range(60)) for _ in range(200))
    assert inspector.inspect("noise.bin", png() + blob)["programs"] == []


def test_elf_is_found_but_not_scored():
    elf = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8 + struct.pack("<HHI", 2, 62, 1) + b"\0" * 8 + struct.pack("<Q", 0) + struct.pack("<Q", 0) + b"\0" * 8 + struct.pack("<HHHHHH", 64, 0, 0, 0, 0, 0)
    elf = elf.ljust(64, b"\0")
    r = inspector.inspect("a.out", png() + elf)
    assert r["programs"][0]["format"] == "ELF" and r["verdict"]["light"] == "grey" and r["verdict"]["percent"] is None


def test_no_model_means_a_grey_light_not_a_guess(monkeypatch):
    monkeypatch.setattr(ml_ember, "score", lambda d: {"available": False, "reason": "model file not found"})
    v = inspector.inspect("x", png() + tiny_pe())["verdict"]
    assert v["light"] == "grey" and v["percent"] is None and "model file not found" in v["basis"]


def test_hostile_and_random_input_never_raises(monkeypatch):
    monkeypatch.setattr(ml_ember, "score", fake_score(0.5))
    pe = bytearray(tiny_pe())
    rng = random.Random(7)
    for i in range(400):
        d = bytearray(pe if i % 2 else png() + pe)
        for _ in range(rng.randrange(1, 12)):
            d[rng.randrange(len(d))] = rng.randrange(256)
        inspector.inspect("f", bytes(d[: rng.randrange(1, len(d) + 1)]))
    for n in (1, 2, 3, 63, 64, 65):
        inspector.inspect("f", b"MZ" + b"\xff" * (n - 2) if n >= 2 else b"M")


def test_archive_hidden_in_a_picture_is_reported():
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "hi")
    r = inspector.inspect("p.png", png() + buf.getvalue())
    assert [a["format"] for a in r["embedded_archives"]] == ["ZIP"] and any(f["level"] == "warn" for f in r["findings"])


def test_report_has_the_light_at_the_bottom_in_all_formats(monkeypatch):
    monkeypatch.setattr(ml_ember, "score", fake_score(0.9512))
    pe = tiny_pe()
    st = pipeline.analyze("id1", "a.exe", "pe", pe)
    rep = report.build_report({"filename": "a.exe"}, st)
    vl = rep["sections"]["11_verdict_light"]
    assert vl["light"] == "red" and vl["malware_score_percent"] == 95 and "RED" in vl["lamp"]
    assert list(rep["sections"])[-1] == "11_verdict_light"
    md = report.to_markdown(rep)
    assert "## 11. Verdict Light" in md and md.index("Verdict Light") > md.index("Additional Notes")
    from docx import Document
    d = Document(io.BytesIO(report_docx.build("a.exe", st, rep)))
    texts = [p.text for p in d.paragraphs]
    assert "11. Verdict light" in texts and any("RED" in t and "95%" in t for t in texts)


def test_report_light_is_grey_without_a_model_score(monkeypatch):
    monkeypatch.setattr(ml_ember, "score", lambda d: {"available": False, "reason": "no model"})
    st = pipeline.analyze("id2", "a.exe", "pe", tiny_pe())
    vl = report.build_report({"filename": "a.exe"}, st)["sections"]["11_verdict_light"]
    assert vl["light"] == "grey" and vl["malware_score_percent"] is None and "no model" in vl["meaning"]


def test_inspect_and_extract_endpoints(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.core.database import Base, get_db
    from app.main import app
    from app.models import fingerprint, investigation  # noqa: F401

    monkeypatch.setattr(ml_ember, "score", fake_score(0.93))
    engine = create_engine(f"sqlite:///{tmp_path / 'i.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    maker = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def db_for_test():
        db = maker()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_for_test
    try:
        c = TestClient(app, base_url="http://127.0.0.1")
        pic, pe = png(), tiny_pe()
        body = pic + pe
        r = c.post("/api/inspect", files={"file": ("cat.png", body)})
        assert r.status_code == 200
        j = r.json()
        assert j["verdict"]["light"] == "red" and j["verdict"]["percent"] == 93 and j["programs"][0]["offset"] == len(pic)
        assert c.post("/api/inspect", files={"file": ("e.bin", b"")}).status_code == 400
        ok = c.post("/api/inspect/extract", files={"file": ("cat.png", body)}, data={"offset": str(len(pic))})
        assert ok.status_code == 201 and ok.json()["detected_type"] == "pe"
        assert c.post("/api/inspect/extract", files={"file": ("cat.png", body)}, data={"offset": "5"}).status_code == 404
    finally:
        app.dependency_overrides.pop(get_db, None)
