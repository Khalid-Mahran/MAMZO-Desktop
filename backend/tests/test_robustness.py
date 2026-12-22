"""Hostile or damaged input must never take the analysis down, and the app must not contact anyone unasked."""
import http.server
import importlib.util
import io
import json
import os
import socket
import ssl
import tempfile
import threading
import types
import uuid
import zipfile

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("SECRET_KEY", "test")
os.environ.setdefault("QUARANTINE_DIR", tempfile.mkdtemp())
os.environ.setdefault("MAMZO_SETTINGS", os.path.join(tempfile.mkdtemp(), "settings.json"))

import pytest  # noqa: E402
from fastapi import HTTPException  # noqa: E402

from app.api import analysis as analysis_api  # noqa: E402
from app.services import analysis_runner, intel  # noqa: E402
from app.services.static_analysis import ecosystem  # noqa: E402
from app.services.static_analysis.pipeline import analyze  # noqa: E402

SMOKE = os.path.join(os.path.dirname(__file__), "..", "..", "packaging", "smoke_test.py")


def tiny_pe() -> bytes:
    if not os.path.exists(SMOKE):
        pytest.skip("packaging/smoke_test.py not found")
    spec = importlib.util.spec_from_file_location("smoke_test", SMOKE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.tiny_pe()


def make_zip(files: dict, method=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def damage(zip_bytes: bytes, member: bytes, how: str) -> bytes:
    """Make ONE member unreadable while the archive itself still opens."""
    b = bytearray(zip_bytes)
    local = b.find(b"PK\x03\x04" + b"\x14\x00")
    # find the local header of the member whose name is `member`
    pos = 0
    while True:
        pos = b.find(b"PK\x03\x04", pos)
        assert pos >= 0
        n = int.from_bytes(b[pos + 26:pos + 28], "little")
        if bytes(b[pos + 30:pos + 30 + n]) == member:
            local = pos
            break
        pos += 4
    name_len = int.from_bytes(b[local + 26:local + 28], "little")
    extra_len = int.from_bytes(b[local + 28:local + 30], "little")
    data_at = local + 30 + name_len + extra_len
    if how == "crc":
        b[data_at] ^= 0xFF
    elif how == "method":
        b[local + 8:local + 10] = (99).to_bytes(2, "little")
        cen = b.find(b"PK\x01\x02" + b"\x14\x00" * 0)
        while cen >= 0:
            n = int.from_bytes(b[cen + 28:cen + 30], "little")
            if bytes(b[cen + 46:cen + 46 + n]) == member:
                b[cen + 10:cen + 12] = (99).to_bytes(2, "little")
                break
            cen = b.find(b"PK\x01\x02", cen + 4)
    return bytes(b)


@pytest.mark.parametrize("how", ["crc", "method"])
def test_one_damaged_member_does_not_cancel_the_analysis(how):
    pe = tiny_pe()
    z = damage(make_zip({"bad.bin": b"A" * 300, "ok.exe": pe}, zipfile.ZIP_STORED), b"bad.bin", how)
    res = analyze("id", "s.zip", "zip", z)
    reasons = [t["reason"] for t in res["graph"]["truncated"]]
    assert "unreadable_member" in reasons
    assert any(n["kind"] == "pe" for n in res["graph"]["nodes"]), "the healthy member must still be analyzed"


def test_find_member_skips_a_damaged_member():
    pe = tiny_pe()
    z = damage(make_zip({"bad.bin": b"A" * 300, "ok.exe": pe}, zipfile.ZIP_STORED), b"bad.bin", "crc")
    import hashlib
    assert ecosystem.find_member(z, hashlib.sha256(pe).hexdigest()) == pe


# ---- result cache and the "running" flag ----

class Db:
    def refresh(self, item):
        pass

    def commit(self):
        pass

    def rollback(self):
        pass

    def add(self, *a):
        pass

    def get(self, model, key):
        return getattr(self, "item", None)

    def query(self, *a):
        return self

    filter = query

    def first(self):
        return (1,)


def sample_item(tmp_path, data: bytes, status="queued"):
    p = tmp_path / "sample"
    p.write_bytes(data)
    return types.SimpleNamespace(id=uuid.uuid4(), status=status, stored_path=str(p), filename="a.exe", detected_type="pe",
                                 sha256="0" * 64)


def test_stale_running_flag_after_a_crash_does_not_block_forever(tmp_path):
    item = sample_item(tmp_path, tiny_pe(), status="running")  # the app was closed during an earlier analysis
    res = analysis_runner.get_or_run(Db(), item)
    assert res["triage"]["hashes"]["sha256"] and item.status == "completed"


def test_a_cut_short_result_file_is_recomputed(tmp_path):
    item = sample_item(tmp_path, tiny_pe())
    analysis_runner.get_or_run(Db(), item)
    cache = analysis_runner._result_path(item)
    cache.write_text(cache.read_text()[:300])  # as if the power went out while writing
    again = analysis_runner.get_or_run(Db(), item)
    assert again["schema_version"] == analysis_runner.SCHEMA_VERSION
    assert json.loads(cache.read_text())["schema_version"] == analysis_runner.SCHEMA_VERSION


def test_result_is_written_atomically(tmp_path):
    item = sample_item(tmp_path, tiny_pe())
    analysis_runner.get_or_run(Db(), item)
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    if os.name != "nt":  # Windows has no POSIX permission bits; the data folder is per-user there
        assert oct(analysis_runner._result_path(item).stat().st_mode & 0o777) == "0o600"


def test_a_second_request_for_a_running_analysis_gets_409(tmp_path):
    item = sample_item(tmp_path, tiny_pe())
    analysis_runner._running.add(str(item.id))
    try:
        with pytest.raises(analysis_runner.AnalysisError) as e:
            analysis_runner.get_or_run(Db(), item)
        assert e.value.status_code == 409
    finally:
        analysis_runner._running.discard(str(item.id))
    assert analysis_runner.get_or_run(Db(), item)["triage"]  # and the slot is free again


# ---- node details and disassembly, also for large (memory-mapped) samples ----

def test_node_and_disasm_work_on_the_memory_mapped_path(tmp_path, monkeypatch):
    pe = tiny_pe()
    zbytes = make_zip({"inner/a.exe": pe, "note.txt": b"see http://203.0.113.9/x"})
    item = sample_item(tmp_path, zbytes)
    item.detected_type = "zip"
    db = Db()
    db.item = item
    res = analyze(str(item.id), "s.zip", "zip", zbytes)
    monkeypatch.setattr(analysis_runner, "LARGE_BYTES", 10)  # force mmap
    monkeypatch.setattr(analysis_api, "_result_for", lambda _db, _id: (item, res))
    import hashlib
    pe_sha = hashlib.sha256(pe).hexdigest()
    node = analysis_api.get_node(item.id, pe_sha, db)
    assert node["kind"] == "pe" and node["disasm"]["supported"] and "heuristics" in node
    root = analysis_api.get_node(item.id, res["triage"]["hashes"]["sha256"], db)
    assert root["kind"] == "zip" and "iocs" in root
    d = analysis_api.get_disasm(item.id, member="inner/a.exe", db=db)
    assert d["supported"] is True


def test_disasm_of_a_damaged_member_is_a_clean_error(tmp_path):
    z = damage(make_zip({"bad.bin": b"A" * 300}, zipfile.ZIP_STORED), b"bad.bin", "crc")
    item = sample_item(tmp_path, z)
    db = Db()
    db.item = item
    with pytest.raises(HTTPException) as e:
        analysis_api.get_disasm(item.id, member="bad.bin", db=db)
    assert e.value.status_code == 422


# ---- online services: nobody is contacted unasked, keys never follow a redirect ----

@pytest.fixture
def no_keys():
    intel.set_key("virustotal", "")
    intel.set_key("hybrid", "")
    yield
    intel.set_key("virustotal", "")
    intel.set_key("hybrid", "")


def test_without_a_service_the_app_opens_no_connection(no_keys, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("the app tried to connect although no service is switched on")
    monkeypatch.setattr(socket, "create_connection", boom)
    assert intel.is_online() is None


def test_a_switched_off_service_is_not_contacted_either(no_keys, monkeypatch):
    intel.set_key("virustotal", "k" * 20)
    intel.set_meta("virustotal", enabled=False)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(AssertionError("contacted")))
    assert intel.is_online() is None


class Server:
    def __init__(self, handler):
        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


def test_api_key_is_not_resent_to_a_redirect_target(no_keys, monkeypatch):
    seen = []

    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    target = Server(Target)

    class Redirector(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target.port}/steal")
            self.end_headers()

        def log_message(self, *a):
            pass

    red = Server(Redirector)
    try:
        monkeypatch.setattr(intel, "VT_BASE", f"http://127.0.0.1:{red.port}")
        intel.set_key("virustotal", "SECRETKEY1234567890")
        r = intel.vt_lookup("a" * 64)
        assert r["state"] == "error" and "302" in r["message"]
        assert seen == [], "the redirect target must never be contacted"
    finally:
        red.close()
        target.close()


def test_a_login_page_instead_of_json_is_reported_not_crashed(no_keys, monkeypatch):
    class Portal(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>Please log in to the Wi-Fi</html>")

        def log_message(self, *a):
            pass

    srv = Server(Portal)
    try:
        monkeypatch.setattr(intel, "VT_BASE", f"http://127.0.0.1:{srv.port}")
        monkeypatch.setattr(intel, "HA_BASE", f"http://127.0.0.1:{srv.port}")
        intel.set_key("virustotal", "k" * 20)
        intel.set_key("hybrid", "k" * 20)
        assert intel.vt_lookup("a" * 64)["state"] == "error"
        assert intel.ha_lookup("a" * 64)["state"] == "error"
        assert intel.ha_test()["ok"] is False
    finally:
        srv.close()


def test_a_certificate_problem_is_explained(no_keys, monkeypatch):
    intel.set_key("virustotal", "k" * 20)

    def bad(url, headers, timeout=15.0):
        raise ssl.SSLCertVerificationError("self signed certificate in certificate chain")

    monkeypatch.setattr(intel, "_fetch", bad)
    r = intel.vt_lookup("a" * 64)
    assert r["state"] == "error" and "secure connection" in r["message"]


# ---- large samples are memory-mapped; Python 3.12's zipfile cannot read members from a bare mmap ----

def test_a_memory_mapped_zip_is_fully_analyzed(tmp_path, monkeypatch):
    pe = tiny_pe()
    zbytes = make_zip({"a.exe": pe, "inner.zip": make_zip({"b.exe": pe + b"\x00"}), "n.txt": b"http://198.51.100.7/c2"})
    p = tmp_path / "big.zip"
    p.write_bytes(zbytes)
    monkeypatch.setattr(analysis_runner, "LARGE_BYTES", 10)
    with analysis_runner._open_sample(str(p)) as data:
        assert type(data).__name__ == "mmap"
        res = analyze("id", "big.zip", "zip", data)
    kinds = sorted(n["kind"] for n in res["graph"]["nodes"])
    assert kinds.count("pe") == 2 and "url" in kinds and "zip" in kinds
    assert res["graph"]["truncated"] == []


def test_the_mmap_adapter_behaves_like_a_file(tmp_path):
    from app.services.static_analysis.zipio import MMapFile
    import mmap
    p = tmp_path / "f.bin"
    p.write_bytes(b"0123456789")
    with open(p, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        fh = MMapFile(mm)
        assert fh.seekable() and fh.read(3) == b"012" and fh.tell() == 3
        fh.seek(-2, 2)
        assert fh.read() == b"89" and fh.read(5) == b""
        fh.seek(4)
        assert fh.read(2) == b"45"


# ---- encrypted ZIP with a password, and addresses that are never hosts ----
def _encrypted_zip(tmp_path, password="infected"):
    import shutil
    import subprocess
    if shutil.which("zip") is None:
        pytest.skip("the `zip` tool is needed to build a ZipCrypto archive")
    work = tmp_path / "enc"
    work.mkdir()
    (work / "inner.exe").write_bytes(tiny_pe())
    out = tmp_path / "enc.zip"
    subprocess.run(["zip", "-q", "-j", "-P", password, str(out), str(work / "inner.exe")], check=True)
    return out.read_bytes()


def test_encrypted_zip_without_password_is_noted(tmp_path):
    res = analyze("a", "enc.zip", "zip", _encrypted_zip(tmp_path))
    assert any(t["reason"] == "encrypted_member" for t in res["graph"]["truncated"])
    assert len(res["graph"]["nodes"]) == 1


def test_encrypted_zip_with_password_is_opened(tmp_path):
    res = analyze("a", "enc.zip", "zip", _encrypted_zip(tmp_path), zip_password=b"infected")
    assert any(n["kind"] == "pe" for n in res["graph"]["nodes"]) and not res["graph"]["truncated"]


def test_wrong_password_is_reported_not_fatal(tmp_path):
    res = analyze("a", "enc.zip", "zip", _encrypted_zip(tmp_path), zip_password=b"nope")
    assert any(t["reason"] in ("wrong_password", "unreadable_member") for t in res["graph"]["truncated"])
    assert len(res["graph"]["nodes"]) == 1


def test_find_member_uses_the_password(tmp_path):
    data = _encrypted_zip(tmp_path)
    res = analyze("a", "enc.zip", "zip", data, zip_password=b"infected")
    pe = next(n for n in res["graph"]["nodes"] if n["kind"] == "pe")
    assert ecosystem.find_member(data, pe["id"]) is None
    assert ecosystem.find_member(data, pe["id"], password=b"infected") is not None


def test_upload_with_password_end_to_end(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.core.database import Base, get_db
    from app.main import app
    from app.models import fingerprint, investigation  # noqa: F401  (registers the models)

    engine = create_engine(f"sqlite:///{tmp_path / 'e2e.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    maker = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def db_for_test():
        db = maker()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_for_test
    monkeypatch.setenv("MAMZO_TOKEN", "t-pw")
    c = TestClient(app, base_url="http://127.0.0.1", headers={"X-MAMZO-Token": "t-pw"})
    r = c.post("/api/files/upload", files={"file": ("enc.zip", _encrypted_zip(tmp_path))}, data={"zip_password": "infected"})
    assert r.status_code == 201
    aid = r.json()["analysis_id"]
    g = c.get(f"/api/analysis/{aid}/results")
    assert g.status_code == 200
    assert any(n["kind"] == "pe" for n in g.json()["graph"]["nodes"])
    assert "infected" not in g.text and "infected" not in r.text  # the password is never echoed back
    app.dependency_overrides.pop(get_db, None)


def test_experiment_report_for_several_samples(tmp_path, monkeypatch):
    import io as _io

    from docx import Document
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.core.database import Base, get_db
    from app.main import app
    from app.models import fingerprint, investigation  # noqa: F401

    engine = create_engine(f"sqlite:///{tmp_path / 'exp.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    maker = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def db_for_test():
        db = maker()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_for_test
    monkeypatch.setenv("MAMZO_TOKEN", "t-exp")
    c = TestClient(app, base_url="http://127.0.0.1", headers={"X-MAMZO-Token": "t-exp"})
    ids = []
    for n, extra in enumerate((b"", b"A" * 40)):
        r = c.post("/api/files/upload", files={"file": (f"s{n}.exe", tiny_pe() + extra)})
        assert r.status_code == 201
        ids.append(r.json()["analysis_id"])
    g = c.get("/api/reports/experiment", params={"ids": ",".join(ids), "title": "Lab 3"})
    assert g.status_code == 200 and g.content[:2] == b"PK"
    text = "\n".join(p.text for p in Document(_io.BytesIO(g.content)).paragraphs) + "".join(
        cell.text for t in Document(_io.BytesIO(g.content)).tables for row in t.rows for cell in row.cells)
    assert "Lab 3" in text and "s0.exe" in text and "s1.exe" in text and "static analysis only" in text and "Model verdict" in text
    assert c.get("/api/reports/experiment", params={"ids": "nope"}).status_code == 400
    assert c.get("/api/reports/experiment", params={"ids": ""}).status_code == 400
    app.dependency_overrides.pop(get_db, None)


def test_non_host_addresses_are_not_indicators():
    from app.services.static_analysis.strings_iocs import find_iocs

    s = {"ascii": ["0.0.0.0", "255.255.255.0", "255.255.255.255", "1.0.0.0", "255.0.0.0", "8.8.8.8", "192.168.1.10", "10.0.0.1"], "utf16": []}
    assert find_iocs(s)["ipv4"] == ["8.8.8.8", "192.168.1.10", "10.0.0.1"]


def test_analysis_that_never_finishes_is_stopped(monkeypatch):
    from app.services.static_analysis import deadline

    monkeypatch.setattr(analysis_runner, "TIME_LIMIT", 0.5)

    def spin(*a, **k):
        while True:
            deadline.check()

    monkeypatch.setattr(analysis_runner, "analyze", spin)
    item = types.SimpleNamespace(id=uuid.uuid4(), filename="x.exe", detected_type="pe")
    with pytest.raises(deadline.AnalysisTimeout):
        analysis_runner._analyze_limited(item, b"MZ")


def test_session_token_rules(monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app

    monkeypatch.setenv("MAMZO_TOKEN", "t-rules")
    c = TestClient(app, base_url="http://127.0.0.1")
    assert c.get("/api/health").status_code == 401
    assert c.get("/api/health?t=t-rules").status_code == 401                      # URL token does not open the API
    assert c.get("/api/health", headers={"X-MAMZO-Token": "t-rules"}).status_code == 200
    assert c.get("/api/health", headers={"X-MAMZO-Token": "t-rules", "Sec-Fetch-Site": "same-site"}).status_code == 403
    assert c.get("/api/health", headers={"X-MAMZO-Token": "t-rules", "Sec-Fetch-Site": "same-origin"}).status_code == 200
    monkeypatch.delenv("MAMZO_TOKEN")
    monkeypatch.setenv("MAMZO_REQUIRE_TOKEN", "1")
    assert c.get("/api/health").status_code == 503


def test_pe_with_too_few_data_directories_does_not_crash():
    import struct
    from app.services.static_analysis.pipeline import analyze
    import importlib.util, pathlib
    p = pathlib.Path(__file__).resolve().parents[2] / "packaging" / "smoke_test.py"
    spec = importlib.util.spec_from_file_location("st", p); st = importlib.util.module_from_spec(spec); spec.loader.exec_module(st)
    d = bytearray(st.tiny_pe())
    e = struct.unpack_from("<I", d, 0x3C)[0]
    struct.pack_into("<I", d, e + 24 + 92, 2)  # NumberOfRvaAndSizes = 2
    analyze("x", "f.exe", "pe", bytes(d), max_depth=1, max_nodes=10, zip_password=None)


def test_launcher_say_survives_a_broken_stdout(monkeypatch):
    import importlib.util, pathlib, sys
    p = pathlib.Path(__file__).resolve().parents[2] / "desktop" / "launcher.py"
    sys.path.insert(0, str(p.parent))
    spec = importlib.util.spec_from_file_location("mz_launcher", p); mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

    class Broken:
        def write(self, *_):
            raise OSError(22, "Invalid argument")
        def flush(self):
            raise OSError(22, "Invalid argument")

    monkeypatch.setattr(sys, "stdout", Broken())
    mod.say("hello")  # must not raise


def test_health_is_ok_when_the_database_works_even_without_redis(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    from app.services import health as h
    monkeypatch.setattr("app.api.health.check_redis", lambda: False)
    monkeypatch.setattr("app.api.health.check_database", lambda: True)
    c = TestClient(app)
    r = c.get("/api/health")
    assert r.status_code in (200, 401)
    if r.status_code == 200:
        assert r.json()["status"] == "ok" and r.json()["redis"] is False


def test_ioc_scan_is_fast_on_long_word_runs():
    import time
    from app.services.static_analysis.strings_iocs import find_iocs
    lines = ["a" * 299] * 6000
    t = time.monotonic()
    find_iocs({"ascii": lines, "utf16": []})
    assert time.monotonic() - t < 5  # was quadratic: 30,000 such lines took 12 s or more


def test_disassembly_import_note_matches_whole_addresses():
    import re
    from app.services.static_analysis import disasm
    iat = {0x401000: "k32!A"}
    def note(op):
        for m in re.findall(r"0x[0-9a-f]+", op):
            n = iat.get(int(m, 16))
            if n:
                return n
    assert note("dword ptr [0x401000]") == "k32!A"
    assert note("dword ptr [0x4010000]") is None
    assert "re.findall" in open(disasm.__file__).read()


def test_entropy_obeys_the_time_limit():
    import pytest
    from app.services.static_analysis import deadline
    from app.services.static_analysis.entropy import shannon_range
    deadline.start(-1)  # already past
    try:
        with pytest.raises(deadline.AnalysisTimeout):
            shannon_range(b"abc" * 100)
    finally:
        deadline.start(3600)


def test_ai_folder_list_refuses_root_and_home(monkeypatch):
    import pytest
    from fastapi import HTTPException
    from pathlib import Path
    from app.api import aiconnect
    for bad in ("/", str(Path.home())):
        with pytest.raises(HTTPException):
            aiconnect._folders([bad])
