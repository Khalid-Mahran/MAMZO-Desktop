"""Faults of review round 5: the changes of round 4, what leaves the program, and Windows."""
import errno
import os
import time

import pytest

for k, v in {"DATABASE_URL": "sqlite://", "REDIS_URL": "redis://127.0.0.1:1/0", "SECRET_KEY": "test"}.items():
    os.environ.setdefault(k, v)

from app import mcp_server
from app.services import analysis_runner, behavior, evidence, history, intel
from app.services.dynamic import strace
from app.services.static_analysis import sanitize, stix_export, strings_iocs
from test_evidence import C, S, _eth, _ip4, _tcp, pcap
from test_review_round4 import acts, read, rows


def test_a_link_that_is_gone_does_not_rename_files():
    text = '7 symlink("/etc/passwd", "/tmp/x") = 0\n7 unlink("/tmp/x") = 0\n7 openat(AT_FDCWD, "/tmp/x", O_WRONLY|O_CREAT, 0600) = 3\n7 write(3, "x", 1) = 1\n'
    assert acts(text)[-1] == ("write", "/tmp/x", None)
    text = '7 symlink("/etc/shadow", "/tmp/y") = 0\n7 rename("/tmp/z", "/tmp/y") = 0\n7 openat(AT_FDCWD, "/tmp/y", O_WRONLY) = 3\n'
    assert acts(text)[-1][1] == "/tmp/y"


def test_two_processes_that_start_children_together():
    text = ('1 clone(child_stack=NULL, flags=SIGCHLD) = 2\n1 openat(AT_FDCWD, "/tmp/one", O_WRONLY|O_CREAT, 0600) = 3\n2 openat(AT_FDCWD, "/tmp/two", O_WRONLY|O_CREAT, 0600) = 3\n2 chdir("/etc") = 0\n'
            '1 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>\n2 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>\n5 getpid() = 5\n1 <... clone resumed>) = 5\n2 <... clone resumed>) = 6\n'
            '5 write(3, "x", 1) = 1\n6 write(3, "x", 1) = 1\n5 openat(AT_FDCWD, "crontab", O_WRONLY|O_CREAT, 0600) = 4\n')
    got = [t for a, t, _ in acts(text)]
    assert got[-3:] == ["/tmp/one", "/tmp/two", "crontab"]


def test_the_start_folder_and_folders_beside_a_number():
    text = '7 openat(AT_FDCWD, "payload", O_WRONLY|O_CREAT, 0700) = 3\n7 execve("/work/payload", ["p"], 0x7ff /* 1 var */) = 0\n'
    assert strace.parse(text, "/work")["events"][-1]["act"] == "run a file it wrote"
    assert acts('7 chdir("/work") = 0\n7 openat(5</tmp>, "payload", O_WRONLY|O_CREAT, 0700) = 3</tmp/payload>\n')[-1][1] == "/tmp/payload"


def test_one_line_of_quotes_does_not_stop_the_reader():
    t = time.monotonic()
    strace.parse('7 write(1, ' + '\\"' * 39000 + "\n" + '7 write(1, ' + '\\"' * 39000 + "\\\n")
    assert time.monotonic() - t < 2


def test_answers_stay_in_order_when_two_frames_are_swapped():
    a = lambda seq, fl, d=b"": _eth(_ip4(C, S, 6, _tcp(50000, 80, seq, fl, d)))  # noqa: E731
    b = lambda seq, fl, d=b"": _eth(_ip4(S, C, 6, _tcp(80, 50000, seq, fl, d)))  # noqa: E731
    get = [f"GET /{i} HTTP/1.1\r\nHost: a.example\r\n\r\n".encode() for i in range(3)]
    ans = [f"HTTP/1.1 {c} X\r\nContent-Length: 0\r\n\r\n".encode() for c in (200, 404, 500)]
    n, m = len(get[0]), len(ans[0])
    f = read(pcap([a(0, 2), b(0, 18), a(1, 24, get[0]), b(1, 24, ans[0]), b(1 + m, 24, ans[1]), a(1 + n, 24, get[1]), a(1 + 2 * n, 24, get[2]), b(1 + 2 * m, 24, ans[2])]))
    assert [r["status"] for r in f["http"]] == [200, 404, 500]


def test_dates_of_a_trace_are_real_distances():
    day = lambda times: [e["time"][8:10] for e in read(rows(times, "Date & Time"), "t.csv", process="a.exe", date="2026-12-09", utc_offset=0.0)["events"]["file_writes"]]  # noqa: E731
    assert day(["12/9/2026 11:59:59 PM", "12/10/2026 12:00:00 AM", "12/9/2026 11:59:59 PM", "12/10/2026 1:00:00 AM"]) == ["09", "10", "09", "10"]
    assert day(["12/9/2026 1:00:00 PM", "12/12/2026 1:00:00 PM"]) == ["09", "12"] and day(["09.12.2026 13:00:00", "11.12.2026 13:00:00"]) == ["09", "11"]


# ---- secrets, exports, services ----
@pytest.mark.parametrize("text,secret", [
    ("http://bob:Hunter2x@evil.example/panel/gate.php", "Hunter2x"), ("ftp://u:Pa55word@files.evil.example/", "Pa55word"), ("https://evil.example/up?id=7&token=abcdef123456", "abcdef123456"),
    ("key ghp_" + "a1B2" * 9, "a1B2a1B2"), ("xoxb-1234567890-abcdefghijkl", "1234567890-abc"), ("-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA7", "MIIEowIB")])
def test_other_secrets_are_hashed(text, secret):
    got = sanitize.scrub(text)
    assert secret not in got and "redacted:sha256-" in got and sanitize.redact_secrets(got) == got


def test_a_key_in_lines_and_a_password_that_looks_like_mail():
    data = b"\0-----BEGIN PRIVATE KEY-----\n" + b"\n".join([b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo" + bytes([65 + i]) * 20 for i in range(3)]) + b"\n-----END PRIVATE KEY-----\nafter the key\n"
    s = strings_iocs.extract_strings(data, 6, 100)["ascii"]
    assert not any("QUJDREV" in x for x in s) and "after the key" in s
    got = strings_iocs.find_iocs({"ascii": [sanitize.scrub("ftp://user:Secret99@files.evil-host.ru/a"), sanitize.scrub("http://user:Secret99@files.evil-host.ru/a")], "utf16": []})
    assert got["emails"] == [] and any("files.evil-host.ru" in u for u in got["urls"]) and "Secret99" not in str(got)


def test_a_secret_leaves_the_rest_of_the_text_alone():
    text = '{"gate":"http:\\/\\/drop.example\\/gate.php","hook":"https://discord.com/api/webhooks/123456789012345678/abcdefghijABCDEFGHIJ"}'
    got = sanitize.redact_secrets(text)
    assert "http:\\/\\/drop.example\\/gate.php" in got and "abcdefghijABC" not in got


def test_stix_has_milliseconds_and_all_indicators():
    st = {"analysis_id": "1", "analyzed_at": "2026-12-22T15:31:17+00:00", "triage": {"hashes": {"sha256": "a" * 64}}, "mitre": [{"technique_id": "T1055", "name": "x"}],
          "iocs": {"urls": ["http://a.example/x"], "registry_keys": ["HKCU\\Software\\Run"], "file_paths": ["C:\\a\\b.exe"], "exfil_endpoints": ["https://discord.com/api/webhooks/1/\u27e6redacted:sha256-00000000\u27e7"]}}
    objs = stix_export.build(st)["objects"]
    assert all(o["created"].endswith("Z") and len(o["created"]) == 24 for o in objs)
    pats = " ".join(o.get("pattern", "") for o in objs)
    assert "HKEY_CURRENT_USER\\\\Software\\\\Run" in pats and "file:name = 'b.exe'" in pats and "LIKE 'https://discord.com/api/webhooks/1/%'" in pats
    assert [o["created"] for o in objs if o["type"] == "attack-pattern"] == [stix_export._FIXED]


def test_an_ai_client_gets_the_rule_as_it_is():
    rule = 'rule a {\n  strings:\n    $s0 = "http://evil.example/x"\n}'
    got = mcp_server._defang({"rules": [{"rule": rule, "artifact": "http://x"}], "text": mcp_server.Exact("# A\n\n- `b`")})
    assert got["rules"][0]["rule"] == rule and got["rules"][0]["artifact"].startswith("hxxp") and got["text"] == "# A\n\n- `b`"


@pytest.mark.parametrize("body", [{"data": []}, {"data": {"attributes": "x"}}, {"data": {"attributes": {"last_analysis_stats": "x", "names": 5, "popular_threat_classification": []}}}, {}])
def test_an_odd_answer_is_not_a_crash(monkeypatch, body, tmp_path):
    monkeypatch.setattr(intel, "_entry", lambda s: {"key": "k", "name": "", "enabled": True})
    monkeypatch.setattr(intel, "_fetch", lambda *a, **k: (200, body))
    r = intel.vt_lookup("a" * 64)
    assert r["state"] == "error" or r["stats"]["malicious"] is None
    assert intel.ha_lookup("a" * 64)["state"] == "error"
    monkeypatch.setattr(intel, "_entry", lambda s: {"key": "k", "name": "", "enabled": False})
    assert intel.ha_test()["state"] == "disabled"


# ---- Windows ----
def test_a_blocked_or_open_sample_has_its_own_message(monkeypatch, tmp_path):
    import builtins

    p = tmp_path / "s"
    p.write_bytes(b"x")
    real = builtins.open

    def blocked(f, *a, **k):
        if str(f) == str(p):
            raise OSError(errno.EINVAL, "Invalid argument")
        return real(f, *a, **k)

    monkeypatch.setattr(builtins, "open", blocked)
    with pytest.raises(FileNotFoundError) as e, analysis_runner._open_sample(str(p)):
        pass
    assert "antivirus" in str(e.value)
    monkeypatch.setattr(builtins, "open", real)
    monkeypatch.setattr(history.time, "sleep", lambda s: None)
    monkeypatch.setattr(history.Path, "unlink", lambda self, missing_ok=False: (_ for _ in ()).throw(PermissionError(13, "in use")))
    with pytest.raises(history.InUse):
        history.remove_files(str(p))


@pytest.mark.parametrize("code", ["utf-16", "utf-8-sig"])
def test_text_saved_by_windows_programs(code):
    text = '7 execve("/tmp/a", ["a"], 0x7ff /* 1 var */) = 0\n7 openat(AT_FDCWD, "/tmp/b", O_WRONLY|O_CREAT, 0600) = 3\n7 close(3) = 0\n'
    got = evidence.analyze("t.txt", text.encode(code), {})
    assert got["kind"] == "strace" and got["findings"]["events"][1]["target"] == "/tmp/b"


def test_everything_inside_a_zip_is_marked_as_compressed():
    st = {"detected_type": "zip", "triage": {"hashes": {}}, "iocs": {"urls": ["http://a.example/x"]}, "iocs_not_in_file": []}
    assert behavior.ioc_rows(st, [])[0][3] == "compressed in the archive"
