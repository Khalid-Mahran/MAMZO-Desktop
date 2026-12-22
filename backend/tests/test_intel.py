"""VirusTotal hash lookup: no network needed, the HTTP call is replaced."""
import os
import tempfile

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("SECRET_KEY", "test")
os.environ.setdefault("QUARANTINE_DIR", tempfile.mkdtemp())
os.environ["MAMZO_SETTINGS"] = os.path.join(tempfile.mkdtemp(), "settings.json")

import pytest  # noqa: E402

from app.services import intel  # noqa: E402

H = "a" * 64


@pytest.fixture(autouse=True)
def clean():
    intel.set_key("virustotal", "")
    intel.set_key("hybrid", "")
    yield
    intel.set_key("virustotal", "")
    intel.set_key("hybrid", "")


def fake(status, body=None, boom=False):
    def _f(url, headers, timeout=15.0):
        _f.calls.append((url, headers))
        if boom:
            raise OSError("down")
        return status, body or {}
    _f.calls = []
    return _f


def test_no_key():
    assert intel.vt_lookup(H)["state"] == "no_key"


def test_bad_hash_never_sent(monkeypatch):
    intel.set_key("virustotal", "k")
    f = fake(200)
    monkeypatch.setattr(intel, "_fetch", f)
    assert intel.vt_lookup("../../etc/passwd")["state"] == "error"
    assert f.calls == []


def test_found(monkeypatch):
    intel.set_key("virustotal", "secretkey1234")
    body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 40, "suspicious": 1, "harmless": 0, "undetected": 20},
            "popular_threat_classification": {"suggested_threat_label": "trojan.x", "popular_threat_name": [{"value": "x", "count": 3}]},
            "type_description": "Win32 EXE", "names": ["a.exe"]}}}
    f = fake(200, body)
    monkeypatch.setattr(intel, "_fetch", f)
    r = intel.vt_lookup(H)
    assert r["state"] == "found" and r["stats"]["malicious"] == 40 and r["threat_names"] == ["x"]
    assert f.calls[0][1]["x-apikey"] == "secretkey1234" and f.calls[0][0].endswith("/files/" + H)


@pytest.mark.parametrize("status,state", [(404, "not_found"), (401, "bad_key"), (403, "bad_key"), (429, "rate_limited"), (500, "error")])
def test_statuses(monkeypatch, status, state):
    intel.set_key("virustotal", "k")
    monkeypatch.setattr(intel, "_fetch", fake(status, {"error": {"code": "X"}}))
    assert intel.vt_lookup(H)["state"] == state
    monkeypatch.setattr(intel, "_fetch", fake(status))  # a page of a proxy, not of VirusTotal
    assert intel.vt_lookup(H)["state"] == ("rate_limited" if status == 429 else "error")


def test_offline(monkeypatch):
    intel.set_key("virustotal", "k")
    monkeypatch.setattr(intel, "_fetch", fake(0, boom=True))
    assert intel.vt_lookup(H)["state"] == "offline"


def test_key_file_private_and_hidden():
    intel.set_key("virustotal", "abcd1234efgh")
    p = intel._path()
    if os.name != "nt":  # Windows has no POSIX permission bits; the data folder is per-user there
        assert oct(p.stat().st_mode & 0o777) == "0o600"
    info = intel.key_info("virustotal")
    assert info == {"configured": True, "hint": "…efgh", "name": "VirusTotal", "enabled": True}
    assert "abcd1234efgh" not in str(info)


def test_test_key(monkeypatch):
    intel.set_key("virustotal", "k")
    monkeypatch.setattr(intel, "_fetch", fake(404, {"error": {"code": "X"}}))
    assert intel.vt_test()["ok"] is True
    monkeypatch.setattr(intel, "_fetch", fake(401))
    assert intel.vt_test()["ok"] is False


def test_clipboard_only_returns_key_like_text(monkeypatch):
    import subprocess
    import sys
    monkeypatch.setattr(sys, "platform", "darwin")
    class R:  # noqa: N801
        def __init__(self, out): self.stdout = out
    for text, ok in (("a" * 64, True), ("my password is hunter2 and more text", False), ("", False)):
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: R(text))
        r = intel.read_clipboard_key()
        assert r["ok"] is ok and ("key" in r) is ok


def test_old_key_file_format_still_works():
    intel._store({"virustotal": "old-style-key-1234"})
    assert intel.key_info("virustotal")["configured"] is True
    assert intel.key_info("virustotal")["hint"] == "…1234"


def test_name_enable_and_disable():
    intel.set_key("virustotal", "k" * 20, "My VT")
    assert intel.key_info("virustotal")["name"] == "My VT"
    assert intel.set_meta("virustotal", enabled=False)
    assert intel.key_info("virustotal")["enabled"] is False
    assert intel.vt_lookup(H)["state"] == "disabled"
    intel.set_meta("virustotal", name="Renamed", enabled=True)
    assert intel.key_info("virustotal")["name"] == "Renamed"
    assert intel.key_info("virustotal")["enabled"] is True
    assert intel.set_meta("cape", name="x") is False


def test_unavailable_types_listed_but_rejected():
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    st = c.get("/api/intel/status").json()
    assert {t["id"]: t["available"] for t in st["types"]} == {"virustotal": True, "hybrid": True, "cape": False}
    assert c.put("/api/intel/cape", json={"api_key": "x" * 20}).status_code == 409
    assert c.put("/api/intel/nope", json={"api_key": "x" * 20}).status_code == 404
    assert c.put("/api/intel/virustotal", json={"api_key": "x" * 20, "name": "Mine"}).json()["name"] == "Mine"
    assert c.patch("/api/intel/virustotal", json={"enabled": False}).json()["enabled"] is False
    assert "x" * 20 not in c.get("/api/intel/status").text


HA_BODY = {"reports": [
    {"verdict": "no specific threat", "threat_score": 5, "av_detect": 0, "vx_family": None, "environment_description": "Windows 10 64 bit", "analysis_start_time": "2023-01-01T00:00:00+00:00"},
    {"verdict": "malicious", "threat_score": 100, "av_detect": 77, "vx_family": "Trojan.X", "environment_description": "Windows 7 32 bit", "analysis_start_time": "2023-02-03T19:18:31+00:00"},
]}


def test_hybrid_found_uses_header_and_hash_only(monkeypatch):
    intel.set_key("hybrid", "h" * 30)
    f = fake(200, HA_BODY)
    monkeypatch.setattr(intel, "_fetch", f)
    r = intel.ha_lookup(H)
    url, headers = f.calls[0]
    assert url.endswith(f"/api/v2/search/hash?hash={H}") and headers["api-key"] == "h" * 30
    assert r["state"] == "found" and r["reports"] == 2 and r["verdict"] == "malicious"
    assert r["threat_score"] == 100 and r["av_detect"] == 77 and r["families"] == ["Trojan.X"]


@pytest.mark.parametrize("status,body,state", [(200, {"reports": []}, "not_found"), (200, {}, "error"), (401, {"message": "no"}, "bad_key"), (401, {}, "error"), (429, {}, "rate_limited"), (500, {}, "error")])
def test_hybrid_states(monkeypatch, status, body, state):
    intel.set_key("hybrid", "h" * 30)
    monkeypatch.setattr(intel, "_fetch", fake(status, body))
    assert intel.ha_lookup(H)["state"] == state


def test_hybrid_no_key_offline_and_test(monkeypatch):
    assert intel.ha_lookup(H)["state"] == "no_key"
    intel.set_key("hybrid", "h" * 30)
    monkeypatch.setattr(intel, "_fetch", fake(0, boom=True))
    assert intel.ha_lookup(H)["state"] == "offline"
    f = fake(200, {"auth_level": 100})
    monkeypatch.setattr(intel, "_fetch", f)
    assert intel.ha_test()["ok"] is True and f.calls[0][0].endswith("/api/v2/key/current")
    monkeypatch.setattr(intel, "_fetch", fake(403))
    assert intel.ha_test()["ok"] is False
    monkeypatch.setattr(intel, "_fetch", fake(200, {"status": "login required"}))
    assert intel.ha_test()["ok"] is False
    intel.update_service("hybrid", enabled=False) if hasattr(intel, "update_service") else None


def test_desktop_only_answers_to_local_host_names():
    from fastapi.testclient import TestClient
    from app.main import app
    assert TestClient(app, base_url="http://127.0.0.1:5000").get("/api/health").status_code == 200
    assert TestClient(app, base_url="http://localhost:5000").get("/api/health").status_code == 200
    assert TestClient(app, base_url="http://evil.example.com").get("/api/health").status_code == 400
    assert TestClient(app, base_url="http://evil.example.com").get("/api/intel/clipboard").status_code == 400


def test_session_token_protects_the_api(monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app

    monkeypatch.setenv("MAMZO_TOKEN", "s3cret-token")
    c = TestClient(app, base_url="http://127.0.0.1")
    assert c.get("/api/health").status_code == 401
    assert c.get("/api/health", headers={"X-MAMZO-Token": "nope"}).status_code == 401
    assert c.get("/api/health", headers={"X-MAMZO-Token": "s3cret-token"}).status_code != 401
    r = c.get("/?t=s3cret-token")  # the window's first request hands out the cookie
    assert "mamzo=s3cret-token" in r.headers.get("set-cookie", "") and "httponly" in r.headers["set-cookie"].lower()
    assert c.get("/api/intel/status").status_code == 200  # cookie now travels with every request
    assert TestClient(app, base_url="http://127.0.0.1").get("/api/intel/status?t=bad").status_code == 401


# Shape taken from a real Hybrid Analysis reply: the search list has no score, family or AV percentage;
# those are in the summary of one report.
REAL_SEARCH = {"sha256s": [H], "reports": [
    {"id": "681d6ce6a8875503b308d351", "environment_id": 140, "environment_description": "Windows 11 64 bit", "state": "SUCCESS",
     "error_type": None, "error_origin": None, "verdict": "malicious"},
    {"id": "616e4e123381dc51fa12d201", "environment_id": 300, "environment_description": "Linux (Ubuntu 16.04, 64 bit)", "state": "ERROR",
     "error_type": "FILE_TYPE_BAD_ERROR", "error_origin": "USER", "verdict": None},
]}
REAL_SUMMARY = {"job_id": "681d6ce6a8875503b308d351", "verdict": "malicious", "threat_score": 100, "av_detect": 59, "vx_family": None,
                "analysis_start_time": "2025-05-09T02:48:07+00:00"}


def test_hybrid_reads_score_from_the_report_summary(monkeypatch):
    intel.set_key("hybrid", "h" * 30)
    calls = []

    def routed(url, headers, timeout=15.0):
        calls.append(url)
        return (200, REAL_SUMMARY) if "/report/" in url else (200, REAL_SEARCH)

    monkeypatch.setattr(intel, "_fetch", routed)
    r = intel.ha_lookup(H)
    assert calls[1].endswith("/api/v2/report/681d6ce6a8875503b308d351/summary")
    assert r["reports"] == 2 and r["finished"] == 1 and r["verdict"] == "malicious"
    assert r["threat_score"] == 100 and r["av_detect"] == 59 and r["families"] == []
    assert r["environments"] == ["Windows 11 64 bit: malicious"] and r["last_analysis"].startswith("2025-05-09")


def test_hybrid_still_answers_when_the_summary_call_fails(monkeypatch):
    intel.set_key("hybrid", "h" * 30)

    def routed(url, headers, timeout=15.0):
        if "/report/" in url:
            raise OSError("down")
        return 200, REAL_SEARCH

    monkeypatch.setattr(intel, "_fetch", routed)
    r = intel.ha_lookup(H)
    assert r["state"] == "found" and r["verdict"] == "malicious" and r["threat_score"] is None
