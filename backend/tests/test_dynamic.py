"""Sandbox, behaviour readers, code map, ELF, techniques, YARA scan, comparison. The recordings in ground_truth/ come from the harmless
programs beside them. No test here runs a program; the one that needs Docker is skipped when the sandbox image is not on the computer."""
import json
import random
import struct
import sys
import time
from pathlib import Path

import pytest

from tests.test_evidence import client, dump, pcap, talk  # noqa: F401
from tests.test_inspector import tiny_pe
from app.services import behavior, evidence
from app.services.dynamic import emulation, findings, sandbox, strace
from app.services.static_analysis import codemap, elf_parse, pipeline, reference, yara_scan

IN_LINUX_BOX = pytest.mark.skipif(sys.platform == "win32", reason="guest.py runs only inside the Linux container and needs fcntl")
GT = Path(__file__).parent / "ground_truth"


def rec(name):
    return json.loads((GT / name).read_text())


def acts(f):
    return {(e["cat"], e["act"]) for e in f["events"]}


def tiny_elf(code=b"\x31\xc0\xc3", needed=True, bits64=True) -> bytes:
    """One loaded part, an optional DYNAMIC part with one library and the imports connect and execve."""
    names = b"\0libc.so.6\0connect\0execve\0"
    base, n = 0x400000, 2 if needed else 1
    symtab = 64 + 56 * n
    strtab = symtab + 72
    syms = b"\0" * 24 + b"".join(struct.pack("<IBBHQQ", names.index(x), 0x12, 0, 0, 0, 0) for x in (b"connect", b"execve"))
    dyn_at = strtab + len(names) + (-len(names) % 8)
    dyn = b"".join(struct.pack("<qQ", *x) for x in ((1, 1), (5, base + strtab), (6, base + symtab), (10, len(names)), (0, 0)))
    code_at = dyn_at + len(dyn)
    total = code_at + len(code)
    head = b"\x7fELF\2\1\1" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, base + code_at, 64, 0, 0, 64, 56, n, 0, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, total, total, 4096)
    if needed:
        ph += struct.pack("<IIQQQQQQ", 2, 6, dyn_at, base + dyn_at, base + dyn_at, len(dyn), len(dyn), 8)
    return head + ph + syms + names + b"\0" * (-len(names) % 8) + dyn + code


# ---- recordings of the ground-truth programs ----
def test_linux_ground_truth_every_planted_step_is_seen():
    f = findings.from_guest("trace", rec("planted_linux.guest.json"))
    assert {("file", "read"), ("persist", "write a scheduled-job line"), ("file", "make executable"), ("process", "start a child process"), ("process", "run"), ("memory", "ask for write+execute memory"),
            ("network", "connect"), ("time", "sleep"), ("file", "delete")} <= acts(f)
    findings.mark_hidden(f, b"nothing of it here")
    assert [(x["value"], x["seen"], x["in_file"]) for x in f["indicators"]] == [("http://planted.example/in.php", "memory", False)]
    b = behavior.build({"filename": "p"}, [{"kind": "sandbox", "name": "box", "findings": f}])
    assert {t["id"] for t in b["techniques"] if t["level"] == "seen"} == {"T1053.003", "T1070.004", "T1087.001", "T1222.002"}
    assert [t["id"] for t in b["techniques"] if t["level"] == "hint"] == ["T1140"]  # only in memory: not called seen


def test_windows_ground_truth_every_planted_step_is_seen():
    f = findings.from_speakeasy(rec("planted_windows.speakeasy.json"))
    findings.mark_hidden(f, b"MZ")
    b = behavior.build({"filename": "p.exe"}, [{"kind": "sandbox", "name": "box", "findings": f}])
    assert {t["id"] for t in b["techniques"]} == {"T1622", "T1082", "T1033", "T1547.001", "T1071.001", "T1140"} and b["counts"]["seen"] == 6
    assert ("mutex", "create a mutex") in acts(f) and ("memory", "ask for write+execute memory") in acts(f)
    assert {h["value"] for h in b["hidden"]} == {"planted.example", "http://planted.example:8080/in.php"}
    a = behavior.action_list(b)
    assert a["now"][0] == "Block and search for: planted.example" and any("Autoruns" in x for x in a["now"])


def test_plain_programs_stay_silent():
    for f in (findings.from_speakeasy(rec("plain_windows.speakeasy.json")), findings.from_guest("trace", rec("plain_linux.guest.json"))):
        b = behavior.build({"filename": "p"}, [{"kind": "sandbox", "name": "box", "findings": f}])
        assert b["techniques"] == [] and b["hidden"] == [] and f["indicators"] == []


# ---- strace ----
def test_strace_unfinished_calls_failed_calls_and_other_time_styles():
    t = ('[pid 7] 10:00:01 openat(AT_FDCWD, "/tmp/a", O_WRONLY|O_CREAT, 0644 <unfinished ...>\n[pid 8] 10:00:01 connect(3, {sa_family=AF_INET6, sin6_port=htons(443), inet_pton(AF_INET6, "2001:db8::5", &sin6_addr)}, 28) = -1 ENETUNREACH (x)\n'
         '[pid 7] 10:00:02 <... openat resumed>) = 4\n[pid 7] 10:00:03 write(4, "*/5 * * * * root /tmp/x\\n", 24) = 24\n[pid 7] 10:00:03 unlink("/nope") = -1 ENOENT (No such file)\n[pid 7] 10:00:04 execve("/tmp/a", ["/tmp/a", "-d"], 0x1) = 0\n'
         '[pid 7] 10:00:05 ptrace(PTRACE_TRACEME) = -1 EPERM (x)\n')
    assert strace.looks_like(t.encode())
    e = strace.parse(t)["events"]
    assert [x["act"] for x in e] == ["connect", "create or open for writing", "write a scheduled-job line", "delete", "run a file it wrote", "ask to be traced (finds a debugger)"]
    assert e[0]["target"] == "[2001:db8::5]:443" and e[0]["failed"] == "ENETUNREACH" and e[3]["failed"] == "ENOENT" and e[4]["detail"] == "/tmp/a -d"


def test_ordinary_text_is_not_strace():
    assert not strace.looks_like(b"hello\nworld\nthis is text\n" * 5) and not strace.looks_like(b'main("x")\nfoo(1)\nbar()\n')


# ---- odd answers from the box ----
def test_damaged_answers_of_the_emulator_never_crash():
    rnd, base = random.Random(3), json.dumps(rec("planted_windows.speakeasy.json"))
    junk = [None, 1, -1, "x", [], {}, [None], {"pos": 5}, True, 1e300, "0x", "\ud800"]

    def spoil(o):
        if isinstance(o, dict):
            return {k: (rnd.choice(junk) if rnd.random() < .06 else spoil(v)) for k, v in o.items()}
        if isinstance(o, list):
            return [rnd.choice(junk) if rnd.random() < .06 else spoil(v) for v in o]
        return o
    for _ in range(150):
        f = findings.from_speakeasy(spoil(json.loads(base)))
        behavior.build({"filename": "a"}, [{"kind": "sandbox", "name": "b", "findings": f}])


def test_strace_damage_never_crashes_and_long_lines_are_quick():
    import base64
    rnd, text = random.Random(4), base64.b64decode(rec("planted_linux.guest.json")["strace"])
    for _ in range(200):
        b = bytearray(text)
        for _ in range(30):
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        findings.from_strace(bytes(b).decode("latin-1"))
    t = time.monotonic()
    findings.from_strace('1 1.0 open("' + "\\" * 200000 + '", O_WRONLY) = 3\n' + "1 1.0 write(3, " + '"' * 100000 + "\n" + "(" * 300000)
    assert time.monotonic() - t < 3


# ---- sandbox launcher ----
def test_container_command_has_every_wall(monkeypatch):
    c = sandbox.command("box")
    pairs = set(zip(c, c[1:]))
    assert {("--network", "none"), ("--cap-drop", "ALL"), ("--security-opt", "no-new-privileges"), ("--user", "65534:65534"), ("--pull", "never"), ("--memory", "1g"), ("--memory-swap", "1g"), ("--pids-limit", "128"), ("--log-driver", "none")} <= pairs
    assert "--read-only" in c and "--rm" in c and c[-1] == sandbox.image()
    assert not {"-v", "--volume", "--mount", "--privileged", "--device", "-e", "--env", "--pid", "-p"} & set(c)


def test_linux_run_needs_the_vm_confirmation(monkeypatch):
    monkeypatch.setattr(sandbox, "status", lambda: {"ready": True, "own_vm": False, "message": ""})
    monkeypatch.setattr(sandbox, "_call", lambda *a, **k: pytest.fail("must not start"))
    with pytest.raises(sandbox.SandboxError, match="isolated VM"):
        sandbox.run("trace", "a", b"x", 10)


@IN_LINUX_BOX
def test_guest_refuses_to_run_a_program_outside_the_container():
    import subprocess
    import sys
    r = subprocess.run([sys.executable, "-I", str(Path(sandbox.HERE) / "guest.py")], input=b'{"mode": "trace", "name": "a", "seconds": 5}\n\x7fELF', capture_output=True, timeout=30)
    if not Path("/.dockerenv").exists():
        assert "Refused" in json.loads(r.stdout)["error"] or "error" in json.loads(r.stdout)
        assert "strace" not in json.loads(r.stdout)


class _Done:
    def __init__(self, out, code=0):
        self.stdout, self.stderr, self.returncode = out, b"", code


def test_api_sandbox_run_is_explicit_and_changes_no_verdict(client, monkeypatch):  # noqa: F811
    aid = client.post("/api/files/upload", files={"file": ("bad.exe", tiny_pe())}).json()["analysis_id"]
    url = f"/api/analysis/{aid}/sandbox"
    light = client.get(f"/api/reports/{aid}").json()["sections"]["11_verdict_light"]
    seen = []
    monkeypatch.setattr(sandbox, "status", lambda: {"ready": True, "own_vm": False, "message": "Ready.", "running": True})
    out = {"speakeasy": rec("planted_windows.speakeasy.json"), "problem": None}

    def call(args, timeout, data=None):
        seen.append(args[0])
        if args[0] == "run":
            assert data.split(b"\n", 1)[1] == tiny_pe()  # the sample goes in as bytes, no folder is shared
            return _Done(json.dumps(out).encode())
        return _Done(b"")
    monkeypatch.setattr(sandbox, "_call", call)
    monkeypatch.setattr(sandbox, "_run_box", call)
    assert client.post(url).status_code == 400 and seen == []
    r = client.post(url, data={"confirm": "true", "seconds": "10"})
    assert r.status_code == 201 and seen == ["ps", "run", "rm"] and [i["kind"] for i in r.json()["items"]] == ["sandbox"]
    assert len(client.post(url, data={"confirm": "true"}).json()["items"]) == 1  # a second run replaces the first
    b = client.get(f"/api/analysis/{aid}/behavior").json()
    assert b["counts"]["seen"] == 6 and b["dynamic"]
    rep = client.get(f"/api/reports/{aid}").json()["sections"]
    assert rep["11_verdict_light"] == light and "SEEN T1547.001 Registry Run Keys / Startup Folder" in rep["9b_behavior_and_protection"]["techniques"]
    md = client.get(f"/api/reports/{aid}?format=markdown").text
    assert "hxxp://planted.example" in md and "http://planted" not in md
    assert client.get(f"/api/reports/{aid}?format=docx").status_code == 200
    csv = client.get(f"/api/analysis/{aid}/iocs.csv").text
    assert "host,planted.example,sandbox: used,no" in csv
    for bad in (b"[]", b"{}", b"nonsense", b'{"speakeasy": 5}', b'{"error": "x"}', b'{"speakeasy": {"runs": [1, {"events": [3, {"event": "api", "args": 4}]}]}}'):
        monkeypatch.setattr(sandbox, "_run_box", lambda a, t, data=None, bad=bad: _Done(bad))
        assert client.post(url, data={"confirm": "true"}).status_code in (201, 409, 502)


@pytest.mark.skipif(not sandbox.docker() or not sandbox.status()["ready"], reason="the sandbox image is not on this computer")
def test_real_container_runs_the_windows_program_in_the_emulator():
    out = sandbox.run("emulate", "tiny.exe", tiny_pe(), 10)
    assert "speakeasy" in out


# ---- ELF and code ----
def test_elf_facts_and_imports_without_section_headers():
    d = elf_parse.describe(tiny_elf())
    assert d["machine"] == "x64" and d["libraries"] == ["libc.so.6"] and d["linked"].startswith("dynamic") and [a["type"] for a in d["anomalies"]] == ["no_section_headers"]
    imp, ind, _ = elf_parse.imports_exports(tiny_elf())
    assert imp[0]["functions"] == ["connect", "execve"] and {i["category"] for i in ind} == {"network", "process_execution"}


def test_elf_goes_through_the_whole_api(client):  # noqa: F811
    r = client.post("/api/files/upload", files={"file": ("prog", tiny_elf())})
    assert r.status_code == 201
    aid = r.json()["analysis_id"]
    st = client.get(f"/api/analysis/{aid}/results").json()
    assert st["detected_type"] == "elf" and st["elf"]["libraries"] == ["libc.so.6"] and st["risk"]["verdict"]["label"] == "No verdict"
    assert client.get(f"/api/analysis/{aid}/disasm").json()["instructions"][0]["mnemonic"] == "xor"
    assert client.get(f"/api/analysis/{aid}/code").json()["supported"]
    for fmt in ("json", "markdown", "docx"):
        assert client.get(f"/api/reports/{aid}?format={fmt}").status_code == 200


def test_damaged_elf_and_code_never_crash():
    rnd, good = random.Random(5), tiny_elf()
    for _ in range(600):
        b = bytearray(good)
        for _ in range(rnd.randint(1, 5)):
            b[rnd.randrange(4, len(b))] = rnd.choice((0, 255, rnd.randrange(256)))
        b = bytes(b[:rnd.randrange(8, len(b))] if rnd.random() < .3 else b)
        pipeline.analyze_artifact("a", "a", "elf", b)
        codemap.build(b, "elf")


def test_code_map_finds_the_decode_loop_and_built_text():
    loop = bytes.fromhex("8a0c0680f1378 80c06 48ffc0 4839d0 75f0 c3".replace(" ", ""))  # mov cl,[rsi+rax]; xor cl,37h; mov [..],cl; inc; cmp; jne
    text = b"".join(b"\xc7\x45" + bytes([0xE0 + i * 4]) + w for i, w in enumerate((b"http", b"://e", b"vil.", b"test"))) + b"\xc3"
    c = codemap.build(tiny_elf(loop + b"\xcc" * 4 + text), "elf")
    assert [x["key"] for x in c["decode_loops"]] == ["0x37"] and c["stack_text"][0]["text"] == "http://evil.test"


def test_packed_code_is_left_out():
    c = codemap.build(tiny_elf(random.Random(1).randbytes(60000)), "elf")
    assert c["packed_parts"] == 1 and c["decode_loops"] == [] and "left out" in c["note"]


# ---- fusion ----
def test_levels_do_not_mix_and_one_letter_names_are_found():
    st = {"filename": "svch0st.exe", "heuristics": [{"rule_id": "C-INJECT", "name": "Inject", "strength": "strong", "techniques": ["T1055"], "evidence": [{"artifact": "a", "detail": "WriteProcessMemory"}]}]}
    b = behavior.build(st, [])
    assert {(t["id"], t["level"]) for t in b["techniques"]} == {("T1055", "can"), ("T1036.005", "hint")} and not b["dynamic"]
    assert behavior.imitates("C:\\x\\scvhost.exe") == "svchost.exe" and behavior.imitates("svchost.exe") is None and behavior.imitates("notepad.exe") is None


def test_failed_step_is_not_called_seen():
    e = {"ref": 1, "time": None, "pid": "1", "cat": "file", "act": "read", "target": "/etc/passwd", "detail": "", "failed": "EACCES"}
    assert behavior.event_techniques(e) == [] and behavior.event_techniques({**e, "failed": None}) == ["T1087.001"]


def test_one_time_line_from_capture_and_trace():
    from tests.test_evidence import CSV, REQ, RESP
    items = [{"id": "1", **evidence.analyze("c.pcap", pcap(talk(REQ, RESP)))}, {"id": "2", **evidence.analyze("t.csv", CSV, {"process": "bad.exe", "date": "2025-10-09", "utc_offset": 0.0})}]
    line = behavior.build({"filename": "a"}, items)["timeline"]
    assert {r["source"] for r in line} == {"c.pcap", "t.csv"} and [r["time"] for r in line] == sorted(r["time"] for r in line)


def test_value_in_the_file_is_not_called_hidden():
    d = dump([(0x1000, b"\0http://evil.example/a\0")])
    assert evidence.analyze("d", d, {}, sample=b"..evil.example..")["findings"]["urls"][0]["in_file"] is True
    assert evidence.analyze("d", d, {}, sample="evil.example".encode("utf-16-le"))["findings"]["urls"][0]["in_file"] is True
    assert evidence.analyze("d", d, {}, sample=b"other")["findings"]["urls"][0]["in_file"] is False
    assert evidence.analyze("d", d, {})["findings"]["urls"][0]["in_file"] is None


def test_csv_cannot_carry_a_formula():
    assert "'=cmd" in behavior.to_csv([["path", "=cmd|x", "a", ""]])


# ---- YARA and comparison ----
def test_yara_scan_own_set_user_rules_and_refusals():
    r = yara_scan.scan(b"MZ" + b"cmd /c vssadmin.exe delete shadows /all")
    assert [m["rule"] for m in r["matches"]] == ["MAMZO_deletes_shadow_copies"]
    assert yara_scan.scan(b"abc", 'rule a { strings: $x = "bc" condition: $x }')["matches"][0]["places"][0]["offset"] == "0x1"
    for bad in ("rule {", 'include "/etc/passwd"\nrule a { condition: true }'):
        with pytest.raises(yara_scan.YaraError):
            yara_scan.scan(b"abc", bad)


def test_comparison_names_the_changed_part():
    good = tiny_pe()
    assert reference.compare(good, good, "pe", "pe")["same"]
    bad = bytearray(good)
    bad[0x200] ^= 0xFF
    c = reference.compare(bytes(bad), good, "pe", "pe")
    assert not c["same"] and c["changes"][0]["what"] == "Section changed" and c["changes"][0]["notable"]
    assert "not two programs" in reference.compare(good, b"text", "pe", "other")["summary"]


def test_emulation_reader_ignores_memory_writes_into_itself():
    ev = {"event": "mem_write", "pos": {"tick": 1, "pid": 1}, "path": "a.exe", "base": "0x1", "size": 4, "pid": 1}
    rep = {"report_version": "7", "runs": [{"pid": 1, "type": "module_entry", "instruction_count": 5, "events": [ev, {**ev, "pid": 9, "path": "explorer.exe"}]}]}
    e = emulation.parse(rep)["events"]
    assert len(e) == 1 and e[0]["target"] == "explorer.exe" and behavior.event_techniques(e[0]) == ["T1055"]


def test_many_name_lookups_become_one_line():
    api = lambda i, n: {"event": "api", "api_name": "kernel32.GetProcAddress", "pos": {"tick": i}, "args": [{"name": "lpProcName", "type": "str", "display": n}]}  # noqa: E731
    e = emulation.parse({"report_version": "7", "runs": [{"instruction_count": 9, "events": [api(i, n) for i, n in enumerate(["WriteFile", "CreateMutexA", "Sleep", "WriteFile"])]}]})["events"]
    assert len(e) == 1 and e[0]["target"] == "3 functions" and "CreateMutexA" in e[0]["detail"]


def _api(name, **args):
    return {"report_version": "7", "runs": [{"pid": 4, "instruction_count": 9, "events": [{"event": "api", "api_name": name, "pos": {"tick": 1, "pid": 4}, "args": [{"name": k, "type": "int", "value": v, "display": str(v)} for k, v in args.items()]}]}]}


def _seen(rep):
    return [t for e in emulation.parse(rep)["events"] for t in behavior.event_techniques(e)]


def test_ordinary_window_code_is_not_called_spying_or_injection():
    assert _seen(_api("user32.SetWindowsHookExA", idHook=13)) == ["T1056.001"]
    assert _seen(_api("user32.SetWindowsHookExA", idHook=5)) == [] and _seen(_api("gdi32.BitBlt")) == []
    assert _seen(_api("ntdll.NtUnmapViewOfSection", ProcessHandle=0xFFFFFFFF)) == [] and _seen(_api("ntdll.NtUnmapViewOfSection", ProcessHandle="0x220")) == ["T1055"]


def test_a_host_in_capitals_in_the_file_is_not_hidden():
    f = {"indicators": [{"value": v, "type": "host", "seen": "used"} for v in ("evil-host.com", "other.com")]}
    findings.mark_hidden(f, b"xx Evil-Host.COM yy")
    assert [x["in_file"] for x in f["indicators"]] == [True, False]


def test_a_flood_from_the_sandbox_is_cut(monkeypatch):
    import sys

    monkeypatch.setattr(sandbox, "docker", lambda: sys.executable)
    monkeypatch.setattr(sandbox, "MAX_OUTPUT", 1 << 20)
    with pytest.raises(sandbox.SandboxError, match="too much data"):
        sandbox._run_box(["-c", "import sys\nwhile True: sys.stdout.write('A' * 65536)"], 30, b"x")
    assert sandbox._run_box(["-c", "import sys; sys.stdout.write(sys.stdin.read())"], 30, b"hello").stdout == b"hello"


def test_a_refused_write_is_kept_as_an_attempt():
    e = strace.parse('1 1700000000.1 openat(AT_FDCWD, "/etc/cron.d/x", O_WRONLY|O_CREAT, 0644) = -1 EROFS (Read-only file system)\n')["events"]
    assert [(x["act"], x["failed"]) for x in e] == [("try to write", "EROFS")] and behavior.event_techniques(e[0]) == ["T1053.003"]


# ---- faults found by the second review ----
def _ids(text, guest=None):
    f = findings.from_strace(text, guest)
    return {t["id"]: t["level"] for t in behavior.build({}, [{"kind": "sandbox", "name": "s", "findings": f}])["techniques"]}, f


def test_numbers_in_a_table_and_a_reused_descriptor_are_not_cron():
    assert "T1053.003" not in _ids('1 1700000000.1 openat(AT_FDCWD, "/work/d.txt", O_WRONLY|O_CREAT, 0644) = 3\n1 1700000000.2 write(3, "10 20 30 40 50 60\\n", 18) = 18\n')[0]
    assert "T1053.003" not in _ids('1 1700000000.1 openat(AT_FDCWD, "/etc/crontab", O_RDONLY) = 3\n1 1700000000.2 close(3) = 0\n1 1700000000.3 socket(AF_INET, SOCK_STREAM, 0) = 3\n1 1700000000.4 write(3, "* * * * * root /bin/x\\n", 22) = 22\n')[0]
    assert _ids('1 1700000000.1 openat(AT_FDCWD, "/etc/cron.d/x", O_WRONLY|O_CREAT, 0644) = 3\n1 1700000000.2 dup2(3, 7) = 7\n1 1700000000.3 write(7, "* * * * * root sh x\\n", 22) = 22\n')[0]["T1053.003"] == "seen"


def test_noise_does_not_push_out_what_matters():
    t = "".join(f'1 1700000000.1 openat(AT_FDCWD, "/work/{i}", O_RDONLY) = 3\n' for i in range(4000))
    ids, f = _ids(t + '1 1700000001.1 openat(AT_FDCWD, "/etc/cron.d/x", O_WRONLY|O_CREAT, 0644) = -1 EROFS (x)\n1 1700000001.2 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("45.77.12.9")}, 16) = -1 ENETUNREACH (x)\n')
    assert ids["T1053.003"] == "seen" and [x["value"] for x in f["indicators"]] == ["45.77.12.9"] and any("cut" in n for n in f["notes"])


def test_an_impossible_time_does_not_break_the_view():
    for when in ("999999999999.5", "9" * 400 + ".5"):
        f = findings.from_strace(f'1 {when} openat(AT_FDCWD, "/tmp/a", O_WRONLY|O_CREAT, 0644) = 3\n')
        json.dumps(f, allow_nan=False)
        assert behavior.build({}, [{"kind": "strace", "name": "s", "findings": f}])["timeline"] == []


def test_an_address_held_as_bytes_or_used_for_dns_is_not_called_hidden():
    f = {"indicators": [{"value": "45.77.12.9", "type": "ip", "seen": "used", "ref": 1}], "ips": [{"value": "45.77.12.9:4444"}]}
    findings.mark_hidden(f, b"zz" + bytes([45, 77, 12, 9]) + b"zz")
    assert f["indicators"][0]["in_file"] is True and f["ips"][0]["in_file"] is True
    assert _ids('1 1700000000.2 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.168.1.1")}, 16) = 0\n')[1]["indicators"] == []
    b = {"techniques": [], "hidden": [], "contacted": [{"value": v, "type": "ip"} for v in ("192.168.1.1", "45.77.12.9")]}
    assert behavior.action_list(b)["now"] == ["Block and search for: 45.77.12.9"]


def test_a_program_that_never_started_is_not_called_quiet():
    ids, f = _ids('9 1700000000.1 execve("/work/a", ["/work/a"], 0x1) = -1 ENOEXEC (Exec format error)\n', {"program": "/work/a", "exit_code": 1})
    assert f["how"] == "did not start" and "did NOT start" in f["notes"][0] and ids == {}
    assert not behavior.build({}, [{"kind": "sandbox", "name": "s", "findings": f}])["dynamic"]
    ids, f = _ids('9 1700000000.1 execve("/work/bash", ["/work/bash"], 0x1) = 0\n9 1700000000.2 clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, {tv_sec=86401, tv_nsec=0}, NULL) = 0\n', {"program": "/work/bash", "exit_code": 0})
    assert f["how"] == "ran in the sandbox" and ids == {}


def test_names_no_text_file_can_hold_are_cleaned():
    f = findings.from_guest("trace", {"strace": "", "program": "/work/a", "files_left": [{"path": "/work/\udcff", "size": 1, "sha256": "0" * 64}]})
    json.dumps(f, ensure_ascii=False).encode()


def test_hostile_sizes_stay_fast():
    t0 = time.monotonic()
    code = b"\x80\x30\x55" * 200000 + b"\x75\x00" * 19000
    e = bytearray(struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 1, 64, 0, 0)) + struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120 + len(code), 120 + len(code), 4096) + code
    codemap.build(bytes(e), "elf")
    n, body = 300, bytes(range(256)) * (4 << 12)
    head = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 2, 62, 1, 0, 0, 64, 0, 64, 56, 0, 64, n, 0)
    elf = head + b"".join(struct.pack("<IIQQQQIIQQ", 0, 1, 0, 0, 64 + 64 * n, len(body), 0, 0, 1, 0) for _ in range(n)) + body
    assert len(elf_parse.describe(elf)["sections"]) == n
    assert time.monotonic() - t0 < 25


def test_csv_leaves_empty_cells_empty():
    assert behavior.to_csv([["a", "=1", "", ""]]).splitlines()[1] == "a,'=1,,"


def _wait_build():
    import time
    for _ in range(100):
        if sandbox._build["state"] != "running":
            return sandbox._build
        time.sleep(0.05)
    pytest.fail("the build did not end")


@pytest.mark.parametrize("awake,ready,steps", [(True, True, []), (True, False, ["build"]), (False, True, ["wake"]), (False, False, ["wake", "build"])])
def test_one_request_makes_the_box_ready(monkeypatch, awake, ready, steps):
    did, st = [], {"running": awake, "ready": ready and awake, "platform": "linux/amd64", "message": "x"}
    monkeypatch.setattr(sandbox, "status", lambda: dict(st))
    monkeypatch.setattr(sandbox, "_wake", lambda: (did.append("wake"), st.update(running=True, ready=ready)))
    monkeypatch.setattr(sandbox, "_call", lambda a, *x, **k: did.append(a[0]) or _Done(b""))
    sandbox.prepare()
    assert _wait_build()["state"] == "idle" and did == steps


def test_a_box_that_cannot_be_made_says_why(monkeypatch, client):  # noqa: F811
    monkeypatch.setattr(sandbox, "status", lambda: {"running": False, "ready": False, "can_start": True, "message": "off"})
    monkeypatch.setattr(sandbox, "_wake", lambda: (_ for _ in ()).throw(sandbox.SandboxError("Docker Desktop was opened but did not become ready")))
    assert client.post("/api/sandbox/prepare").status_code == 202
    b = _wait_build()
    assert b["state"] == "failed" and "did not become ready" in b["log"]
    monkeypatch.setattr(sandbox, "status", lambda: {"running": False, "ready": False, "can_start": False, "message": "Docker is not installed."})
    r = client.post("/api/sandbox/prepare")
    assert r.status_code == 409 and "not installed" in r.json()["detail"]
    sandbox._build.update(state="idle", log="", step="")


# ---- Windows programs under Wine. The recordings are of two harmless programs of ours. ----
def _wine(name):
    out = rec(name)
    f = findings.from_guest("windows", out)
    return f, {(e["act"], e["target"]) for e in f["events"]}


def test_wine_recording_tells_what_the_program_did():
    f, did = _wine("actions_windows.wine.json")
    assert f["how"] == "ran in the sandbox" and f["engine"] == "Wine" and f["exit_code"] == 5
    run = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Upd"
    assert {("write a value", run), ("run", "cmd.exe"), ("write into another process", "WriteProcessMemory"), ("connect", "203.0.113.77:4444"), ("connect", "c2.test.example:443"), ("hook the keyboard", "hook 13"),
            ("delete", "C:\\users\\Public\\note.txt")} <= did
    b = behavior.build({"filename": "t32.exe", "heuristics": [], "iocs": {}}, [{"kind": "sandbox", "name": "sandbox", "findings": f}])
    assert {"T1055", "T1056.001", "T1547.001"} <= {a["id"] for a in b["alarm"]}
    assert any(x["path"].endswith("svch0st.exe") for x in f["files_left"]) and "made up" in f["caution"]


def test_wine_recording_of_the_planted_program_finds_the_hidden_address():
    f, did = _wine("planted_windows.wine.json")
    assert ("web request", "http://planted.example:8080/in.php") in did and ("create a mutex", "Global\\MAMZO_PLANTED") in did
    findings.mark_hidden(f, b"nothing in here")
    assert any(i["value"] == "planted.example" and i["seen"] == "used" and i["in_file"] is False for i in f["indicators"])


@IN_LINUX_BOX
def test_only_calls_of_the_program_itself_are_kept():
    from app.services.dynamic import guest

    c = guest.Calls()
    c.size["kernel32.dll", 0], c.size["x.exe", 0] = 0x100000, 0x20000
    for x in ('1.0:0010:0011:trace:loaddll:build_module Loaded L"C:\\\\x.exe" at 00400000: native', '1.0:0010:0011:trace:loaddll:build_module Loaded L"C:\\\\windows\\\\system32\\\\kernel32.dll" at 7B600000: builtin',
              '1.1:0010:0011:Call KERNEL32.DeleteFileA(00401000 "C:\\\\a \\"b\\".txt") ret=00401234', '1.1:0010:0011:Call KERNEL32.DeleteFileA(00401000 "C:\\\\wine.txt") ret=7b601234',
              '1.2:0010:0011:trace:reg:NtOpenKeyEx (0x20,L"Software\\\\A",20019,0x1)', "1.2:0010:0011:trace:reg:NtOpenKeyEx <- 0x44", '1.3:0010:0011:Call advapi32.RegSetValueExA(00000044,00401000 "v",0,1,0,2) ret=00401300',
              '1.4:0010:0011:Call KERNEL32.Sleep(00000064) ret=00a10010', "rubbish", "1.5:0010:0011:Call broken("):
        c.line(x)
    assert [e["api"] for e in c.events] == ["DeleteFileA", "RegSetValueExA", "Sleep"] and c.events[0]["args"] == ['C:\\a "b".txt'] and c.events[1]["key"] == "Software\\A" and c.events[2]["from_memory"] and not c.events[0]["from_memory"]


def test_damaged_wine_answers_never_raise():
    import random

    good = json.dumps(rec("actions_windows.wine.json"))
    rnd = random.Random(5)
    for bad in ("{}", '{"wine": 5}', '{"wine": {"events": [1, {"api": 3}, {"api": "CreateFileA", "args": [null, {}, []]}, {"api": "CreateProcessW", "args": []}], "names": [], "web": [{"port": "x"}], "programs": 3}, "errors": 7, "files_left": [4]}'):
        findings.from_guest("windows", json.loads(bad))
    for _ in range(150):
        o = json.loads(good)
        for e in rnd.sample(o["wine"]["events"], 6):
            e[rnd.choice(["api", "args", "key", "pid", "times", "n"])] = rnd.choice([None, -1, 1 << 70, "x" * 50, [], {}, [None] * 9, True])
        findings.from_guest("windows", o)


def test_windows_run_needs_a_wall_and_falls_back_to_the_emulator(client, monkeypatch):  # noqa: F811
    assert ("--dns", "127.0.0.1") in set(zip(sandbox.command("b", True), sandbox.command("b", True)[1:])) and "--dns" not in sandbox.command("b") and "none" in sandbox.command("b", True)
    aid = client.post("/api/files/upload", files={"file": ("bad.exe", tiny_pe())}).json()["analysis_id"]
    asked, answers = [], {}

    def run(mode, *a):
        asked.append(mode)
        if isinstance(answers[mode], Exception):
            raise answers[mode]
        return answers[mode]
    monkeypatch.setattr(sandbox, "run", run)
    go = lambda **d: client.post(f"/api/analysis/{aid}/sandbox", data={"confirm": "true", **d})  # noqa: E731
    answers.update(windows=rec("actions_windows.wine.json"), emulate={"speakeasy": rec("planted_windows.speakeasy.json"), "problem": None})
    monkeypatch.setattr(sandbox, "status", lambda: {"own_vm": False})
    assert go().json()["items"][0]["findings"]["engine"] == "Speakeasy" and asked == ["emulate"]
    assert go(isolated_vm="true").json()["items"][0]["findings"]["engine"] == "Wine" and asked[1:] == ["windows"]
    monkeypatch.setattr(sandbox, "status", lambda: {"own_vm": True})
    answers["windows"] = sandbox.SandboxError("Sandbox: Wine did not start in time.")
    f = go().json()["items"][0]["findings"]
    assert f["engine"] == "Speakeasy" and "emulator was used" in f["notes"][0]
    answers.update(windows={"wine": {"events": [], "programs": {"1": "C:\\x.exe"}}, "program": "C:\\x.exe", "exit_code": 53}, emulate=sandbox.SandboxError("Sandbox: NotSupportedError: .NET assemblies are not currently supported"))
    f = go().json()["items"][0]["findings"]
    assert f["how"] == "did not start" and ".NET" in f["notes"][0]
