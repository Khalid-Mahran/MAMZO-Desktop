"""Optional online lookups. Only a SHA-256 hash ever leaves this computer, never the file.

The API key lives in a small file next to the database (owner-only permissions) and is
never sent back to the browser: the UI only learns whether a key exists and its last 4 characters.
"""
import http.client
import json
import math
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VT_BASE = os.environ.get("MAMZO_VT_BASE", "https://www.virustotal.com")
HA_BASE = os.environ.get("MAMZO_HA_BASE", "https://hybrid-analysis.com")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
# SHA-256 of the empty file: harmless, used only to test that a key works.
_EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
_memory_only: dict = {}

# Service types the app has code for. A service only becomes available once its API has been
# checked against a real reply; the others are listed so the UI can show what is coming.
SERVICE_TYPES = {
    "virustotal": {"title": "VirusTotal", "available": True},
    "hybrid": {"title": "Hybrid Analysis", "available": True},
    "cape": {"title": "CAPE Sandbox", "available": False},
}


def _path() -> Path | None:
    p = os.environ.get("MAMZO_SETTINGS")
    return Path(p).with_name("intel.json") if p else None


def _load() -> dict:
    p = _path()
    if p is None:
        return dict(_memory_only)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _store(data: dict) -> None:
    p = _path()
    if p is None:
        _memory_only.clear()
        _memory_only.update(data)
        return
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def _entry(service: str) -> dict | None:
    """Stored entry as {key, name, enabled}. Older files stored just the key string."""
    raw = _load().get(service)
    if isinstance(raw, str):
        raw = {"key": raw}
    if not isinstance(raw, dict) or not raw.get("key") or not isinstance(raw["key"], str):
        return None
    return {"key": raw["key"], "name": str(raw.get("name") or "")[:40], "enabled": raw.get("enabled") is not False}


def set_key(service: str, key: str, name: str | None = None) -> None:
    data = _load()
    key = (key or "").strip()
    if not key:
        data.pop(service, None)
    else:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", key):
            raise ValueError("This does not look like an API key: it may hold only letters, digits, - and _ (no spaces or line breaks).")
        old = _entry(service) or {}
        data[service] = {"key": key, "name": (name if name is not None else old.get("name", ""))[:40].strip(), "enabled": old.get("enabled", True)}
    _store(data)


def set_meta(service: str, name: str | None = None, enabled: bool | None = None) -> bool:
    e = _entry(service)
    if e is None:
        return False
    if name is not None:
        e["name"] = name[:40].strip()
    if enabled is not None:
        e["enabled"] = bool(enabled)
    data = _load()
    data[service] = e
    _store(data)
    return True


def key_info(service: str) -> dict:
    e = _entry(service)
    title = SERVICE_TYPES.get(service, {}).get("title", service)
    if e is None:
        return {"configured": False, "hint": None, "name": title, "enabled": False}
    return {"configured": True, "hint": "…" + e["key"][-4:], "name": e["name"] or title, "enabled": e["enabled"]}


def types() -> list:
    return [{"id": k, **v} for k, v in SERVICE_TYPES.items()]


def is_online(timeout: float = 2.0) -> bool | None:
    """None when no service is switched on: then the app contacts nobody, not even to check the connection.
    Otherwise True if the server of any switched-on service accepts a connection."""
    bases = [base for svc, base in (("virustotal", VT_BASE), ("hybrid", HA_BASE)) if (_entry(svc) or {}).get("enabled")]
    if not bases:
        return None
    for base in bases:
        parts = urllib.parse.urlsplit(base)
        try:
            with socket.create_connection((parts.hostname, parts.port or (80 if parts.scheme == "http" else 443)), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def _ssl_context() -> ssl.SSLContext:
    """Verify certificates. Python on macOS often has no system CA list, so prefer certifi's."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: urllib would resend the API key header to wherever it points."""

    def redirect_request(self, *args, **kwargs):
        return None


class BadReply(Exception):
    """A 200 answer that is not the JSON object a real service sends (a captive portal or proxy page, for example)."""


def _fetch(url: str, headers: dict, timeout: float = 15.0) -> tuple[int, dict]:
    """GET -> (status, json object). Network failures raise OSError, a non-JSON 200 raises BadReply. Replaced in tests."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_ssl_context()))
    try:
        with opener.open(req, timeout=timeout) as r:
            try:
                body = json.loads(r.read(2_000_000).decode("utf-8", "replace"))
            except (ValueError, RecursionError):
                raise BadReply() from None
            if not isinstance(body, dict):
                raise BadReply()
            return r.status, body
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read(200_000).decode("utf-8", "replace"))
        except (ValueError, RecursionError, OSError, http.client.HTTPException):
            body = {}
        return e.code, body if isinstance(body, dict) else {}
    except http.client.HTTPException:
        raise BadReply() from None


def _as(kind, v):
    """The value when it has the expected type, otherwise an empty one: an answer from outside can hold anything."""
    return v if isinstance(v, kind) else kind()


def _count(v):
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else None


def _net_problem(exc: Exception, name: str) -> dict:
    """User-facing answer for a failed request."""
    if isinstance(exc, BadReply):
        return {"state": "error", "message": f"{name} did not answer like the service does. A network login page or proxy may be in the way."}
    if isinstance(exc, ssl.SSLError) or isinstance(getattr(exc, "reason", None), ssl.SSLError):
        return {"state": "error", "message": f"Could not verify the secure connection to {name}. A proxy or antivirus that inspects HTTPS (common on university networks) may be in the way."}
    return {"state": "offline", "message": f"Could not reach {name}. Check your internet connection."}


def vt_lookup(sha256: str) -> dict:
    sha256 = (sha256 or "").lower()
    if not _SHA256.match(sha256):
        return {"state": "error", "message": "Not a valid SHA-256 hash."}
    e = _entry("virustotal")
    if e is None:
        return {"state": "no_key", "message": "Add your VirusTotal API key in Services first."}
    if not e["enabled"]:
        return {"state": "disabled", "message": "This service is switched off in Services."}
    key = e["key"]
    try:
        status, body = _fetch(f"{VT_BASE}/api/v3/files/{sha256}", {"x-apikey": key, "accept": "application/json"})
    except (OSError, BadReply, ValueError) as exc:
        return _net_problem(exc, "VirusTotal")
    link = f"https://www.virustotal.com/gui/file/{sha256}"
    if status == 200:
        a = _as(dict, _as(dict, body.get("data")).get("attributes"))
        if not a:
            return _net_problem(BadReply(), "VirusTotal")
        stats = _as(dict, a.get("last_analysis_stats"))
        cls = _as(dict, a.get("popular_threat_classification"))
        names = [n.get("value") for n in _as(list, cls.get("popular_threat_name")) if isinstance(n, dict)][:5]
        return {
            "state": "found", "sha256": sha256, "link": link,
            "stats": {k: _count(stats.get(k)) for k in ("malicious", "suspicious", "harmless", "undetected", "timeout", "failure", "type-unsupported")},
            "threat_label": _as(str, cls.get("suggested_threat_label")) or None,
            "threat_names": [str(n) for n in names if n],
            "type": _as(str, a.get("type_description")) or None,
            "first_seen": a.get("first_submission_date"),
            "last_analysis": a.get("last_analysis_date"),
            "names": [str(n) for n in _as(list, a.get("names"))][:5],
        }
    if status in (401, 403, 404) and not _as(dict, body.get("error")).get("code"):
        return _net_problem(BadReply(), "VirusTotal")  # VirusTotal always names its error; a page of a proxy does not
    if status == 404:
        return {"state": "not_found", "sha256": sha256, "link": link,
                "message": "VirusTotal has no record of this file. That does not mean it is safe, only that nobody uploaded it there."}
    if status in (401, 403):
        return {"state": "bad_key", "message": "VirusTotal rejected the API key."}
    if status == 429:
        return {"state": "rate_limited", "message": "VirusTotal limit reached (the free key allows 4 lookups a minute and 500 a day). Try again later."}
    return {"state": "error", "message": f"VirusTotal answered with status {status}."}


def vt_test() -> dict:
    r = vt_lookup(_EMPTY_SHA256)
    ok = r["state"] in ("found", "not_found")
    return {"ok": ok, "state": r["state"], "message": "Key works." if ok else r.get("message", "Failed.")}


_SEVERITY = {"malicious": 4, "suspicious": 3, "whitelisted": 1, "no specific threat": 1, "no verdict": 0}


_REPORT_ID = re.compile(r"^[A-Za-z0-9]{8,64}$")


def ha_lookup(sha256: str) -> dict:
    """Hybrid Analysis: search finished reports for this hash, then read the best one's summary. Only the hash is sent.

    Checked against a real reply: GET /api/v2/search/hash?hash=<sha256> answers {sha256s, reports:[{id, state, verdict,
    environment_description ...}]}. The score, antivirus percentage, family and start time are not in that list; they are
    in GET /api/v2/report/<id>/summary, so one extra request fetches them. Every field is read defensively: anything
    missing is shown as missing, never guessed.
    """
    sha256 = (sha256 or "").lower()
    if not _SHA256.match(sha256):
        return {"state": "error", "message": "Not a valid SHA-256 hash."}
    e = _entry("hybrid")
    if e is None:
        return {"state": "no_key", "message": "Add your Hybrid Analysis API key in Services first."}
    if not e["enabled"]:
        return {"state": "disabled", "message": "This service is switched off in Services."}
    headers = {"api-key": e["key"], "user-agent": "Falcon Sandbox", "accept": "application/json"}
    try:
        status, body = _fetch(f"{HA_BASE}/api/v2/search/hash?hash={sha256}", headers)
    except (OSError, BadReply, ValueError) as exc:
        return _net_problem(exc, "Hybrid Analysis")
    link = f"https://hybrid-analysis.com/sample/{sha256}"
    if status == 200:
        if not isinstance(body.get("reports"), list):
            return _net_problem(BadReply(), "Hybrid Analysis")
        reports = [r for r in body["reports"] if isinstance(r, dict)]
        if not reports:
            return {"state": "not_found", "sha256": sha256, "link": link,
                    "message": "Hybrid Analysis has no finished report for this file. That does not mean it is safe."}
        done = [r for r in reports if r.get("state") in (None, "SUCCESS")]  # the others are failed sandbox runs
        verdicts = [str(r.get("verdict")) for r in done if r.get("verdict")]
        best = max(done, key=lambda r: _SEVERITY.get(str(r.get("verdict")), 2), default=None)
        detail = {}
        rid = best.get("id") if best else None
        if isinstance(rid, str) and _REPORT_ID.match(rid):
            try:
                st2, summary = _fetch(f"{HA_BASE}/api/v2/report/{rid}/summary", headers)
                detail = summary if st2 == 200 and isinstance(summary, dict) else {}
            except (OSError, BadReply, ValueError):
                detail = {}  # the verdicts above are still useful without the summary

        def pick(key):
            v = detail.get(key, (best or {}).get(key))
            return v if _count(v) is not None else None

        families = sorted({str(r["vx_family"]) for r in [detail, *done] if r.get("vx_family")})[:5]
        envs = []
        for r in done:
            d = r.get("environment_description")
            if d:
                envs.append(f"{d}: {r.get('verdict') or 'no verdict'}")
        started = detail.get("analysis_start_time") or (best or {}).get("analysis_start_time")
        return {
            "state": "found", "sha256": sha256, "link": link, "reports": len(reports), "finished": len(done),
            "verdict": max(verdicts, key=lambda v: _SEVERITY.get(v, 2)) if verdicts else None,
            "threat_score": pick("threat_score"), "av_detect": pick("av_detect"),
            "families": families, "environments": list(dict.fromkeys(envs))[:6],
            "last_analysis": str(started) if started else None,
        }
    if status in (401, 403) and not body:
        return _net_problem(BadReply(), "Hybrid Analysis")
    if status in (401, 403):
        return {"state": "bad_key", "message": "Hybrid Analysis rejected the API key (or this key level may not search)."}
    if status == 429:
        return {"state": "rate_limited", "message": "Hybrid Analysis limit reached. Try again later."}
    return {"state": "error", "message": f"Hybrid Analysis answered with status {status}."}


def ha_test() -> dict:
    e = _entry("hybrid")
    if e is None:
        return {"ok": False, "state": "no_key", "message": "Add your Hybrid Analysis API key first."}
    if not e["enabled"]:
        return {"ok": False, "state": "disabled", "message": "This service is switched off in Services."}
    try:
        status, body = _fetch(f"{HA_BASE}/api/v2/key/current", {"api-key": e["key"], "user-agent": "Falcon Sandbox", "accept": "application/json"})
    except (OSError, BadReply, ValueError) as exc:
        return {"ok": False, **_net_problem(exc, "Hybrid Analysis")}
    if status in (200, 401, 403) and not (body if status != 200 else any(re.search("key|auth|user", str(k)) for k in body)):
        return {"ok": False, **_net_problem(BadReply(), "Hybrid Analysis")}
    if status == 200:
        return {"ok": True, "state": "ok", "message": "Key works."}
    if status in (401, 403):
        return {"ok": False, "state": "bad_key", "message": "Hybrid Analysis rejected the API key."}
    return {"ok": False, "state": "error", "message": f"Hybrid Analysis answered with status {status}."}


def test_service(service: str) -> dict:
    return vt_test() if service == "virustotal" else ha_test()


_KEYLIKE = re.compile(r"^[A-Za-z0-9_\-]{16,128}$")


def read_clipboard_key() -> dict:
    """Fallback for the Paste button when the web view blocks clipboard access.
    Only returns text that looks like an API key; anything else on the clipboard is never sent to the UI."""
    if sys.platform == "darwin":
        cmd = ["pbpaste"]
    elif sys.platform.startswith("win"):
        cmd = ["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"]
    else:
        cmd = next((c for c in (["wl-paste", "-n"], ["xclip", "-selection", "clipboard", "-o"], ["xsel", "-ob"]) if shutil.which(c[0])), None)
    if not cmd:
        return {"ok": False, "message": "No clipboard tool found. Click the box and paste with Ctrl+V."}
    try:
        text = subprocess.run(cmd, capture_output=True, timeout=5, text=True, errors="replace", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return {"ok": False, "message": "Could not read the clipboard. Click the box and paste with Ctrl+V."}
    if not _KEYLIKE.match(text):
        return {"ok": False, "message": "The clipboard does not hold something that looks like an API key. Copy the key again."}
    return {"ok": True, "key": text}
