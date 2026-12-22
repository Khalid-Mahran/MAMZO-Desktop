"""One test for each fault the second round of outside testers found."""
import json
import struct
import subprocess
import sys
from pathlib import Path

from app.services import behavior
from app.services.dynamic import emulation, findings, strace
from app.services.evidence import correlate, pcap, trace

H = "1 1700000000.%d "


def ran(*lines, name="x", **guest):
    text = '9 1700000000.0 execve("/work/x", ["/work/x"], 0x1) = 0\n' + "".join(f"9 1700000001.{i} {x}\n" if not x[0].isdigit() else x + "\n" for i, x in enumerate(lines))
    f = findings.from_strace(text, {"program": "/work/x", "exit_code": 0, **guest})
    return f, {t["id"]: t["level"] for t in behavior.build({"filename": name}, [{"kind": "sandbox", "name": "s", "findings": f}])["techniques"]}


def test_debugger_check_counts_although_it_fails_under_a_recorder():
    assert ran("ptrace(PTRACE_TRACEME) = -1 EPERM (x)")[1] == {"T1622": "seen"}


def test_file_deletion_looks_at_the_order_and_the_result():
    w = 'openat(AT_FDCWD, "a.pid", O_WRONLY|O_CREAT, 0644) = 3'
    assert "T1070.004" not in ran('unlink("a.pid") = -1 ENOENT (x)', w)[1] and "T1070.004" not in ran('unlink("a.pid") = 0', w)[1]
    assert "T1070.004" not in ran(w, 'unlink("a.pid") = 0')[1]  # its own temporary file
    assert ran(w, 'chmod("a.pid", 0755) = 0', 'unlink("a.pid") = 0')[1]["T1070.004"] == "seen" and ran('unlink("/work/x") = 0')[1]["T1070.004"] == "seen"


def test_failed_steps_say_so():
    f, _ = ran('unlink("gone") = -1 ENOENT (x)', 'rename("/tmp/x", "/etc/cron.d/job") = 0')
    b = behavior.build({}, [{"kind": "sandbox", "name": "s", "findings": f}])
    assert "failed: ENOENT" in str(b["timeline"]) and "to /etc/cron.d/job" in str(b["timeline"]) and "T1053.003" in str(b["techniques"])


def test_places_that_start_programs():
    for p, tid in ((r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell", "T1547.004"), (r"HKLM\System\CurrentControlSet\Services\Demo\ImagePath", "T1543.003"),
                   ("/home/u/.bashrc", "T1546.004"), ("/home/u/.config/autostart/x.desktop", "T1547.013"), (r"HKCU\Software\Demo", None)):
        assert behavior.autostart_id(p) == tid


def test_children_and_threads_share_open_files():
    line = 'write(4, "* * * * * root /tmp/x\\n", 22) = 22'
    opened = 'openat(AT_FDCWD, "/etc/cron.d/k", O_WRONLY|O_CREAT, 0644) = 4'
    f = ran(opened, "clone(child_stack=NULL, flags=CLONE_CHILD_SETTID|SIGCHLD) = 11", "11 1700000002.0 clone(child_stack=NULL, flags=SIGCHLD) = 12", "12 1700000003.0 " + line)[0]
    assert any(e["act"] == "write a scheduled-job line" for e in f["events"])
    f = ran("clone(child_stack=0x1, flags=CLONE_VM|CLONE_FILES|CLONE_THREAD) = 11", opened, "11 1700000003.0 " + line, "fchmod(4, 0755) = 0")[0]
    assert {"write a scheduled-job line", "make executable"} <= {e["act"] for e in f["events"]}


def test_process_listing_is_not_an_attack_on_the_recorder():
    f, ids = ran('openat(AT_FDCWD, "/proc", O_RDONLY|O_DIRECTORY) = 3', 'openat(AT_FDCWD, "/proc/1/comm", O_RDONLY) = 4', 'openat(AT_FDCWD, "/proc/9/comm", O_RDONLY) = 4')
    assert ids == {"T1057": "seen"} and not any(e["cat"] == "evasion" for e in f["events"])


def test_addresses_are_not_lost():
    f = ran('connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.9")}, 16) = -1 ENETUNREACH (x)',
            'connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("8.8.8.8")}, 16) = -1 ENETUNREACH (x)',
            'connect(3, {sa_family=AF_INET6, sin6_port=htons(8443), inet_pton(AF_INET6, "2001:db8::5", &sin6_addr)}, 28) = -1 ENETUNREACH (x)',
            'sendmsg(4, {msg_name={sa_family=AF_INET, sin_port=htons(5000), sin_addr=inet_addr("198.51.100.7")}, msg_namelen=16}, 0) = 2', resolvers=["8.8.8.8"])[0]
    assert [x["value"] for x in f["indicators"]] == ["192.0.2.9", "2001:db8::5", "198.51.100.7"] and any("look up a name" in n for n in f["notes"])


def test_part_of_a_longer_value_proves_nothing():
    f = {"indicators": [{"value": v, "type": t, "seen": "used"} for v, t in (("192.0.2.1", "ip"), ("evil.com", "host"), ("other.shop", "host"), ("here.net", "host"))]}
    findings.mark_hidden(f, b"192.0.2.10 notevil.com.au ... here.net. done")
    assert [x["in_file"] for x in f["indicators"]] == [None, None, False, True]


def api(name, tick=1, **args):
    return {"event": "api", "api_name": name, "pos": {"tick": tick, "pid": 4}, "args": [{"name": k, "type": "str" if isinstance(v, str) and not v.startswith("0x") else "int", "value": v, "display": v} for k, v in args.items()]}


def emulated(*events):
    return emulation.parse({"report_version": "7", "runs": [{"pid": 4, "instruction_count": 9, "events": list(events)}]})["events"]


def test_emulated_calls_keep_their_full_address():
    e = emulated({"event": "net_dns", "query": "192.0.2.6", "pos": {"tick": 1}}, api("urlmon.URLDownloadToFileA", szURL="http://192.0.2.6/y.exe", szFileName="C:\\y.exe"))
    assert [(x["act"], x["target"]) for x in e] == [("download to a file", "http://192.0.2.6/y.exe, C:\\y.exe")]
    assert emulated(api("msvcrt.system", cmd="whoami"))[0]["target"] == "whoami"
    assert emulated(api("kernel32.CreateToolhelp32Snapshot", dwFlags="0x8")) == [] and emulated(api("kernel32.CreateToolhelp32Snapshot", dwFlags="0x2"))
    s = api("ws2_32.sendto")
    s["args"] = [{"name": "to", "type": "struct", "value": "0x1", "display": "{sa_family: 0x2, sa_data: 0x1388c000020a0000000000000000}"}]
    assert emulated(s)[0]["target"] == "192.0.2.10:5000"


def test_clock_words_of_other_languages():
    want = trace._seconds("15:04:05")
    for t in ("3:04:05 PM", "오후 3:04:05", "下午 03:04:05", "3:04:05 CH", "3:04:05 μμ", "3:04:05 م", "3:04:05 p. m.", "15.04.05,0000000", "09.12.2026 15:04:05"):
        assert trace._seconds(t) == want, t
    assert trace._seconds("3:04:05 xyz") == -1 and trace._seconds("오전 12:00:01") == 10**7


def test_relative_strace_times_are_read():
    t = '     0.000000 execve("/a", ["/a"], 0x1) = 0\n     0.000100 brk(NULL) = 0x1\n     0.000200 unlink("/tmp/x") = 0\n'
    assert strace.looks_like(t.encode()) and any(e["act"] == "delete" for e in strace.parse(t)["events"])


def _frame(proto, seg, src=b"\x0a\0\0\x05", dst=b"\xcb\0\x71\x07"):
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 1, 0, 64, proto, 0, src, dst)
    return b"\2" * 6 + b"\4" * 6 + b"\x08\0" + ip + seg


def _cap(*frames):
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(struct.pack("<IIII", 1700000000 + i, 0, len(f), len(f)) + f for i, f in enumerate(frames))


def test_udp_is_listed_and_a_refused_connection_is_not_a_contact():
    a, b = b"\x0a\0\0\x05", b"\xcb\0\x71\x07"
    syn = struct.pack(">HHIIBBHHH", 50000, 443, 1, 0, 0x50, 2, 1000, 0, 0)
    rst = struct.pack(">HHIIBBHHH", 443, 50000, 0, 2, 0x50, 0x14, 0, 0, 0)
    f = pcap.parse(_cap(_frame(17, struct.pack(">HHHH", 40000, 4444, 10, 0) + b"hi"), _frame(6, syn), _frame(6, rst, b, a)), {})
    rows = {(c.get("proto", "TCP"), c["port"]): c["answered"] for c in f["conversations"]}
    assert rows == {("UDP", 4444): False, ("TCP", 443): False}
    links = correlate.correlate({"iocs": {"urls": [], "ipv4": ["203.0.113.7"]}}, [{"kind": "pcap", "name": "c", "findings": f}])
    assert "no answer" in links[0]["meaning"] and "It was contacted" not in links[0]["meaning"]


def test_command_line_never_ends_with_the_code_of_a_crash(tmp_path):
    here = Path(__file__).resolve().parents[1]
    p = tmp_path / "x.bin"
    p.write_bytes(b"hello\n" * 9)
    r = subprocess.run([sys.executable, "-m", "app.cli", "scan", str(p), "--json"], cwd=here, capture_output=True, env={**__import__("os").environ, "PYTHONIOENCODING": "cp1252"})
    assert r.returncode == 3 and json.loads(r.stdout)  # not a program, and nobody checked what it is
