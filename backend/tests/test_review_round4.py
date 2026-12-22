"""Faults of review round 4: programs that hide from the recorder, captures with holes, and statements that said too much."""
import os
import struct
import subprocess
import sys
import time

import pytest

for k, v in {"DATABASE_URL": "sqlite://", "REDIS_URL": "redis://127.0.0.1:1/0", "SECRET_KEY": "test"}.items():
    os.environ.setdefault(k, v)

from app.services import evidence
from app.services.dynamic import findings, strace
from app.services.evidence import correlate
from app.services.static_analysis import packing, sanitize
from test_evidence import C, REQ, RESP, S, _eth, _ip4, _tcp, pcap, talk


try:
    from app.services.dynamic import guest
except ImportError:  # Windows: this part runs only inside the Linux container
    guest = None


def acts(text):
    return [(e["act"], e["target"], e["failed"]) for e in strace.parse(text)["events"]]


def read(raw, name="a.pcap", **o):
    return evidence.analyze(name, raw, o)["findings"]


# ---- the recorder ----
@pytest.mark.skipif(sys.platform != "linux" or os.uname().machine != "x86_64", reason="the filter is for the Linux container")
def test_the_filter_refuses_what_hides_or_harms_the_recorder():
    code = """
import os, signal, ctypes, sys
sys.path.insert(0, sys.argv[1])
from app.services.dynamic import guest
c = ctypes.CDLL(None, use_errno=True)
c.prctl(38, 1, 0, 0, 0)
guest.FENCE[:] = os.pipe()
if os.fork() == 0:
    guest.fence()
    if os.fork() == 0:
        try: os.kill(os.getppid(), signal.SIGUSR1); print("sent")
        except PermissionError: print("refused")
        os.kill(-1, 0); print("everybody ok")
        kid = os.fork()
        if kid == 0: os._exit(7)
        print("child", os.waitstatus_to_exitcode(os.waitpid(kid, 0)[1]))
        print("dumpable", c.prctl(4, 0, 0, 0, 0), c.prctl(3, 0, 0, 0, 0))
        r = c.syscall(56, 0x00800011, 0, 0, 0, 0)
        if r == 0: os._exit(0)
        print("untraced", r)
        sys.stdout.flush(); os._exit(0)
    os.wait(); os._exit(0)
os.wait()
"""
    out = subprocess.run([sys.executable, "-c", code, os.path.dirname(os.path.dirname(__file__))], capture_output=True, text=True, timeout=30).stdout
    assert out.split("\n")[:5] == ["refused", "everybody ok", "child 7", "dumpable 0 1", "untraced -1"]


def test_a_text_of_the_program_is_not_a_result_or_a_flag():
    got = acts('7 openat(AT_FDCWD, "/tmp/O_RDWR", O_RDONLY) = 3\n7 openat(AT_FDCWD, "/tmp/x = -1 ENOENT (No such file)", O_WRONLY|O_CREAT, 0700) = 4\n7 write(4, ") = -1 EPERM (x)", 16) = 16\n')
    assert got == [("read", "/tmp/O_RDWR", None), ("create or open for writing", "/tmp/x = -1 ENOENT (No such file)", None), ("write", "/tmp/x = -1 ENOENT (No such file)", None)]


def test_a_command_full_of_brackets_is_read_at_once():
    t = time.monotonic()
    e = strace.parse('7 execve("/nx", [' + ", ".join(['"' + "[" * 250 + '"'] * 60) + "], 0x7ff /* 1 var */) = 0\n")["events"][0]
    assert time.monotonic() - t < 1 and e["target"] == "/nx" and e["detail"].startswith("[[[")


def test_times_behind_a_call_do_not_hide_its_result():
    assert acts('7 openat(AT_FDCWD, "/tmp/a", O_WRONLY|O_CREAT, 0700) = 3 <0.000065>\n7 write(3, "x", 1) = 1 <0.000011>\n')[1] == ("write", "/tmp/a", None)
    assert acts('7 openat(AT_FDCWD, "/tmp/a", O_WRONLY) = -1 EACCES (Permission denied) <0.000065>\n')[0][2] == "EACCES"


def test_a_child_has_the_files_that_were_open_when_it_started():
    text = ('7 openat(AT_FDCWD, "/tmp/one", O_WRONLY|O_CREAT, 0600) = 3\n7 clone(child_stack=NULL, flags=SIGCHLD) = 8\n7 close(3) = 0\n'
            '7 openat(AT_FDCWD, "/tmp/two", O_WRONLY|O_CREAT, 0600) = 3\n8 write(3, "x", 1) = 1\n7 write(3, "x", 1) = 1\n')
    assert [t for a, t, _ in acts(text) if a == "write"] == ["/tmp/one", "/tmp/two"]


def test_relative_names_links_and_renames_are_followed():
    text = ('7 chdir("/tmp/w") = 0\n7 openat(AT_FDCWD, "a", O_WRONLY|O_CREAT, 0600) = 3\n7 rename("a", "b") = 0\n7 symlink("b", "c") = 0\n7 execve("./c", ["c"], 0x7ff /* 1 var */) = 0\n')
    assert acts(text)[-1] == ("run a file it wrote", "/tmp/w/b", None)
    text = '7 openat(AT_FDCWD, "/tmp", O_RDONLY|O_DIRECTORY) = 5\n7 openat(5, "d/x", O_WRONLY|O_CREAT, 0600) = 6\n7 writev(6, [{iov_base="@reboot /tmp/d/x", iov_len=16}], 1) = 16\n'
    assert acts(text)[-1] == ("write a scheduled-job line", "/tmp/d/x", None)
    assert acts('7 openat2(AT_FDCWD, "/tmp/z", {flags=O_WRONLY|O_CREAT, mode=0600, resolve=0}, 24) = 3\n')[0][0] == "create or open for writing"


def test_names_in_other_alphabets_are_readable():
    assert acts('7 unlink("/tmp/\\331\\205\\330\\261") = 0\n')[0][1] == "/tmp/\u0645\u0631"


def test_missing_parts_of_a_run_are_said():
    run = '7 execve("/work/a", ["a"], 0x7ff /* 1 var */) = 0\n'
    say = lambda text, **g: " ".join(findings.from_strace(text, {"program": "/work/a", "exit_code": 0, "memory_looks": 1, **g})["notes"])  # noqa: E731
    assert "hid its memory" in say(run + "7 openat(AT_FDCWD, 0x55d0, O_RDONLY) = 3\n")
    assert "recorder was stopped" in say(run, exit_code=-10) and "recorder was stopped" not in say(run + "7 +++ killed by SIGUSR1 +++\n", exit_code=-10)
    assert "filter" in say(run, fenced=False) and "not complete" in say(run, files_cut=True) and "could be searched" in say(run, memory_looks=0)
    assert say(run, fenced=True) == ""
    assert strace.parse(run + "7 clone(child_stack=NULL, flags=CLONE_UNTRACED|SIGCHLD) = -1 EPERM (Operation not permitted)\n")["events"][-1]["cat"] == "evasion"


@pytest.mark.skipif(guest is None, reason="runs in the Linux container")
def test_closed_and_large_files_are_listed(tmp_path, monkeypatch):
    real = os.walk
    monkeypatch.setattr(guest.os, "walk", lambda top: real(tmp_path) if top == "/work" else iter(()))
    (tmp_path / "locked").write_bytes(b"x")
    (tmp_path / "locked").chmod(0)
    (tmp_path / "me").write_bytes(b"sample")
    left, cut = guest.left_files(str(tmp_path / "me"), b"sample")
    assert [os.path.basename(x["path"]) for x in left] == ["locked"] and not cut
    (tmp_path / "me").write_bytes(b"other")
    assert any(x["changed"] for x in guest.left_files(str(tmp_path / "me"), b"sample")[0])


# ---- captures ----
def test_an_answer_belongs_to_its_own_request():
    a = lambda seq, fl, d=b"": _eth(_ip4(C, S, 6, _tcp(50000, 80, seq, fl, d)))  # noqa: E731
    b = lambda seq, fl, d=b"": _eth(_ip4(S, C, 6, _tcp(80, 50000, seq, fl, d)))  # noqa: E731
    ok, no = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx", b"HTTP/1.1 404 Not Found\r\nContent-Length: 1\r\n\r\nx"
    get = b"GET /b HTTP/1.1\r\nHost: a.example\r\n\r\n"
    f = read(pcap([b(500, 24, ok), a(900, 24, get), b(500 + len(ok), 24, no)]))  # the capture starts with the answer to an earlier request
    assert [(r["url"], r["status"], r["answer"]) for r in f["http"]] == [("http://a.example/b", 404, "yes")]
    f = read(pcap([a(900, 24, get), b(500, 24, b"rest of a body"), b(514, 24, ok)]))
    assert f["http"][0]["answer"] == "unknown" and any("does not mean the server was silent" in n for n in f["notes"])


def test_refused_is_not_silent_and_one_answer_counts():
    syn = lambda sp, dp: _eth(_ip4(C, S, 6, _tcp(sp, dp, 1, 2)))  # noqa: E731
    rst = _eth(_ip4(S, C, 6, _tcp(81, 50000, 0, 20)))
    f = read(pcap([syn(50000, 81), rst]))
    assert f["conversations"][0]["refused"] and not f["conversations"][0]["answered"]
    static = {"iocs": {"ipv4": [S]}}
    say = lambda f: correlate.correlate(static, [{"kind": "pcap", "name": "p", "findings": f}])[0]["meaning"]  # noqa: E731
    assert "refused" in say(f)
    f = read(pcap([syn(50000 + i, 81) for i in range(3)] + talk(REQ, RESP)))
    assert "It was contacted" in say(f)


def test_other_ways_to_carry_packets():
    ppp = lambda ip: b"\xff\x03\x00\x21" + ip  # noqa: E731
    pppoe = lambda ip: b"\0" * 12 + b"\x88\x64\x11\0\0\1" + struct.pack(">H", len(ip) + 2) + b"\0\x21" + ip  # noqa: E731
    assert read(pcap(talk(REQ, RESP, wrap=ppp), link=9))["http_total"] == 1 and read(pcap(talk(REQ, RESP, wrap=pppoe)))["http_total"] == 1
    assert any("link type" in n for n in read(pcap(talk(REQ, RESP), link=105))["notes"])
    assert any("cut" in n for n in read(pcap(talk(REQ, RESP))[:-3])["notes"]) and not read(pcap(talk(REQ, RESP)))["notes"]


def test_a_looked_up_name_is_tied_to_the_connection():
    q = b"\x04evil\x07example\0\0\1\0\1"
    ans = struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0) + q + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + bytes(int(x) for x in S.split("."))
    udp = _eth(_ip4("10.0.0.1", C, 17, struct.pack(">HHHH", 53, 5000, 8 + len(ans), 0) + ans))
    f = read(pcap([udp] + talk(REQ.replace(b"evil.example", b""), RESP)))
    assert f["conversations"][0]["name"] == "evil.example" or any(c["name"] == "evil.example" for c in f["conversations"])
    got = correlate.correlate({"iocs": {"hosts": ["evil.example"]}}, [{"kind": "pcap", "name": "p", "findings": f}])
    assert any(x["value"] == "evil.example" and "It was contacted" in x["meaning"] for x in got)


# ---- Procmon ----
def rows(times, col="Time of Day"):
    return (f'"{col}","Process Name","PID","Operation","Path","Result","Detail"\r\n' + "".join(f'"{t}","a.exe","1","WriteFile","C:\\x","SUCCESS",""\r\n' for t in times)).encode("utf-8-sig")


def test_days_of_a_long_recording():
    day = lambda times, col="Time of Day": [e["time"][8:10] for e in read(rows(times, col), "t.csv", process="a.exe", date="2026-12-09", utc_offset=0.0)["events"]["file_writes"]]  # noqa: E731
    assert day(["22:00:00", "15:00:00"]) == ["09", "10"]
    assert day(["23:59:59.9", "00:00:00.1", "23:59:59.95", "00:00:00.2"]) == ["09", "10", "09", "10"]
    assert day(["12/9/2026 11:00:00 AM", "12/9/2026 1:00:00 PM", "12/10/2026 2:00:00 PM"], "Date & Time") == ["09", "09", "10"]


# ---- statements about a file ----
def test_one_upx_text_is_not_a_packed_file():
    alone = packing.assess(b"MZ" + b"\0" * 100 + b"UPX!" + b"\0" * 100, {"sections": []})["indicators"]
    assert "not enough" in [i for i in alone if i["type"] == "upx_marker"][0]["detail"]


def test_a_name_that_turns_around_is_written_out():
    assert sanitize.visible("invoice\u202efdp.exe") == "invoice\\u202efdp.exe" and sanitize.visible("\u0645\u0644\u0641 \U0001f468\u200d\U0001f469.exe") == "\u0645\u0644\u0641 \U0001f468\u200d\U0001f469.exe"
