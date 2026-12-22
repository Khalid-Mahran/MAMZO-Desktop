"""Faults of review round 6: the Windows emulator, ATT&CK levels, other compilers, damaged input."""
import os

for k, v in {"DATABASE_URL": "sqlite://", "REDIS_URL": "redis://127.0.0.1:1/0", "SECRET_KEY": "test"}.items():
    os.environ.setdefault(k, v)

from app.services import behavior
from app.services.dynamic import findings

ME = "C:\\Windows\\system32\\a.exe"


def api(tick, name, ret="0x1", calls=1, **args):
    return {"pos": {"tick": tick, "pid": 1240, "pc": "0x401000"}, "event": "api", "api_name": name, "calls": calls, "return_value": ret,
            "args": [{"name": k, "type": "str" if isinstance(v, str) and not v.startswith("0x") else "int", "value": v, "display": v} for k, v in args.items()]}


def ev(tick, event, **k):
    return {"pos": {"tick": tick, "pid": 1240, "pc": "0x401000"}, "event": event, "pid": None, **k}


def emu(*events, kind="module_entry", name=None, **run):
    f = findings.from_speakeasy({"report_version": "2", "arch": "x86", "processes": [{"pid": 1240, "path": ME}], "runs": [{"type": kind, "name": name, "pid": 1240, "instruction_count": 1000, "events": list(events), **run}]})
    b = behavior.build({"filename": "a.exe", "triage": {"hashes": {}}}, [{"kind": "sandbox", "name": "s", "findings": f}])
    return f, {t["id"]: t["level"] for t in b["techniques"]}, b


def test_a_path_without_a_slash_is_not_glued_to_the_host():
    f, _, b = emu(ev(1, "net_http", server="www.evil.net", port=80, proto="http", headers="GET gate.php HTTP/1.1"))
    assert f["events"][0]["target"] == "http://www.evil.net/gate.php" and "Block and search for: http://www.evil.net/gate.php" in behavior.action_list(b)["now"]


def test_what_an_export_does_is_called_can():
    f, t, _ = emu(api(1, "user32.SetWindowsHookExA", idHook="0xd"), kind="export", name="Go@4")
    assert t == {"T1056.001": "can"} and any("invented arguments" in n for n in f["notes"])
    assert emu(api(1, "user32.SetWindowsHookExA", idHook="0xd"))[1] == {"T1056.001": "seen"}


def test_commands_that_stay_after_a_restart():
    run = lambda c, p="x": set(emu(ev(1, "process_create", path=p, command_line=c))[1])  # noqa: E731
    assert run("schtasks /create /tn a /tr b") == {"T1053.005"} and run("cmd /c reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v a", "cmd.exe") == {"T1059.003", "T1547.001"}
    assert run("sc.exe create D binPath= x") == {"T1543.003"} and run("vssadmin delete shadows /all") == {"T1490"} and run("schtasks /query") == set()
    assert "T1059.003" in emu(api(1, "msvcrt.system", command="cmd /c echo hi"))[1]


def test_hollowing_apc_and_its_own_thread():
    note = "C:\\Windows\\System32\\notepad.exe"
    other = [ev(1, "process_create", path=note, command_line=note) | {"pid": 1444}, ev(2, "mem_write", path=note, size=1) | {"pid": 1444}]
    assert emu(*other, api(3, "kernel32.SetThreadContext", hThread="0xb0"))[1]["T1055.012"] == "seen" and emu(*other, api(3, "kernel32.QueueUserAPC", hThread="0xb0"))[1]["T1055.004"] == "seen"
    assert emu(api(3, "kernel32.QueueUserAPC", hThread="0xfffffffe"), ev(4, "thread_inject", path=ME))[1] == {}


def test_moves_copies_and_the_other_ways_to_write_a_value():
    f, t, _ = emu(ev(1, "file_create", path="C:\\b"), api(1, "kernel32.CopyFileA", lpExistingFileName="C:\\a", lpNewFileName="C:\\b"), api(2, "kernel32.MoveFileExA", lpExistingFileName="C:\\b", lpNewFileName="0x0"),
                  api(3, "advapi32.RegSetKeyValueA", hKey="0x80000001", lpSubKey="Software\\Microsoft\\Windows\\CurrentVersion\\Run", lpValueName="D"))
    assert [(e["act"], e["target"], e["detail"]) for e in f["events"][:2]] == [("copy", "C:\\a", "to C:\\b"), ("delete at the next start", "C:\\b", "")] and t == {"T1547.001": "seen"}


def test_waits_are_added_up():
    assert emu(api(1, "kernel32.Sleep", calls=900, dwMilliseconds="0x1f4"))[1] == {"T1678": "seen"} and emu(api(1, "kernel32.Sleep", dwMilliseconds="0x1f4"))[0]["events"] == []
    f, t, _ = emu(api(1, "ntdll.NtDelayExecution", DelayInterval="0xffffffff4d2fa200"))
    assert f["events"][0]["target"] == "300 s" and t == {"T1678": "seen"}


def test_ordinary_programs_stay_quiet():
    _, t, _ = emu(ev(1, "file_create", path="C:\\t.tmp"), ev(2, "file_delete", path="C:\\t.tmp"), ev(3, "reg_write_value", path="HKEY_CURRENT_USER\\Software\\Demo", value_name="Width"), api(4, "kernel32.CreateMutexA", lpName="0x0"))
    assert t == {}
    assert emu(ev(3, "reg_write_value", path="HKEY_LOCAL_MACHINE\\Software\\Demo", value_name="W"))[1] == {"T1112": "seen"}


def test_the_csv_names_both_places():
    f, _, _ = emu(ev(1, "net_traffic", server="45.77.12.9", port=4444, type="connect", method="winsock.connect"))
    rows = behavior.ioc_rows({"triage": {"hashes": {}}, "iocs": {"ipv4": ["45.77.12.9"]}}, [{"kind": "sandbox", "name": "s", "findings": f}])
    assert rows == [["ip", "45.77.12.9", "text in the file; s: used", "yes"]] and f["events"][0]["act"] == "connect"


# ---- other compilers ----
def test_go_addresses_get_their_real_end():
    from app.services.static_analysis import golang

    text = b"xxhttp://weather.lab/nowhttp2: more" + b"http://pair.lab/aNEXT" + b"http://chunkedCreatedIM"
    base, code_at, data_at = 0x400000, 0, 0x100
    one, two = data_at + 2, data_at + text.index(b"http://pair")
    code = b"\x48\x8d\x05" + (one - 7).to_bytes(4, "little") + b"\xbb" + (22).to_bytes(4, "little")
    pair = (base + two).to_bytes(8, "little") + (17).to_bytes(8, "little")
    raw = code.ljust(data_at, b"\0") + text + pair
    urls = ["http://weather.lab/nowhttp2:", "http://pair.lab/aNEXThttp://chunkedCreatedIM", "http://chunkedCreatedIM"]
    got, unsure = golang.true_urls(raw, urls, [(base, code_at, len(raw))], 64, True)
    assert got == ["http://weather.lab/now", "http://pair.lab/a"] and unsure == set()


def test_functions_that_dotnet_code_declares():
    import struct

    from app.services.static_analysis import dotnet, yara_gen

    names = b"\0VirtualAllocEx\0kernel32\0"
    rows = {26: struct.pack("<H", names.index(b"kernel32")), 28: struct.pack("<HHHH", 0, 3, 1, 1)}
    t = b"\0" * 6 + b"\0\1" + struct.pack("<QQ", sum(1 << k for k in rows), 0) + struct.pack("<II", 1, 1) + b"".join(rows.values())
    head = b"BSJB" + struct.pack("<HHII", 1, 1, 0, 4) + b"v4\0\0" + struct.pack("<HH", 0, 2)
    body = 16 + 4 + 4 + (8 + 4) + (8 + 12)
    md = head + struct.pack("<II", body, len(t)) + b"#~\0\0" + struct.pack("<II", body + len(t), len(names)) + b"#Strings\0\0\0\0" + t + names
    assert dotnet._read(md) == [{"dll": "kernel32.dll", "functions": ["VirtualAllocEx"], "managed": True}]
    assert dotnet._read(md[:-30]) == [] or dotnet._read(md[:60]) == []
    art = {"name": "a", "sha256": "0" * 64, "iocs": {"urls": ["http://a.evil.net/x/gate.php", "http://b.evil.net/y/drop.bin"], "registry_keys": [], "file_paths": []}, "import_indicators": [{"dll": "kernel32.dll", "function": "VirtualAllocEx", "category": "process_injection", "managed": True}]}
    assert "pe.imports" not in yara_gen._rule(art)


def test_programs_of_one_compiler_are_not_similar():
    from app.services import history

    go = {"triage": {"hashes": {"sha256": "1"}}, "made_with": "Go", "imports": [{"dll": "kernel32.dll", "functions": [f"F{i}" for i in range(40)]}]}
    a, b = history.build(go, "f" * 32), history.build({**go, "triage": {"hashes": {"sha256": "2"}}}, "f" * 32)
    assert history.compare(a, b)["reasons"] == []


def test_a_file_without_a_start_and_bytes_behind_the_end():
    from app.services.static_analysis import disasm, elf_parse, explain
    from test_dynamic import tiny_elf

    e = bytearray(tiny_elf())
    e[24:32] = b"\0" * 8
    e[16] = 3
    assert disasm.disassemble_entry(bytes(e))["reason"] == disasm.NO_ENTRY
    ov = elf_parse.describe(tiny_elf() + b"PK\x03\x04" + b"x" * 3000)["overlay"]
    assert ov["size"] == 3004 and ov["looks_like"] == "ZIP archive" and not elf_parse.describe(tiny_elf())["overlay"]["present"]
    say = explain.explain({"detected_type": "elf", "elf": {"overlay": ov}})
    assert any("3004 bytes stand behind" in x for x in say["reasons_en"]) and any("3004" in x for x in say["reasons_ar"])


# ---- damaged and hostile input ----
def test_comparing_programs_with_bytes_behind_the_end():
    from app.services.static_analysis import reference
    from test_robustness import tiny_pe

    a = tiny_pe()
    got = reference.compare(a + b"overlay" * 20, a, "pe", "pe")
    assert not got["same"] and any("end" in x["what"].lower() or "behind" in x["what"].lower() or "overlay" in x["what"].lower() for x in got["changes"])


def test_a_damaged_member_and_the_time_limit_keep_the_rest(monkeypatch):
    import io
    import zipfile

    from app.services.static_analysis import deadline, ecosystem, pipeline

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_LZMA) as z:
        z.writestr("bad.txt", "x" * 200)
    raw = bytearray(buf.getvalue())
    at = raw.index(b"\x5d\x00\x00")
    raw[at] = 0xFF  # impossible LZMA settings
    st = pipeline.analyze("1", "a.zip", "zip", bytes(raw))
    assert st["graph"]["truncated"][0]["reason"] == "unreadable_member"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i in range(5):
            z.writestr(f"{i}.txt", f"http://host{i}.evil.net/a.php")
    real, seen = ecosystem.extract_strings, []

    def slow(*a, **k):
        seen.append(1)
        if len(seen) == 3:
            raise deadline.AnalysisTimeout("x")
        return real(*a, **k)

    monkeypatch.setattr(ecosystem, "extract_strings", slow)
    st = pipeline.analyze("1", "a.zip", "zip", buf.getvalue())
    assert st["graph"]["unread"] == 3 and any(t["reason"] == "time_limit" for t in st["graph"]["truncated"]) and any("host0" in u for u in st["iocs"]["urls"])


def test_repeated_key_names_do_not_stall():
    import time

    from app.services.static_analysis import strings_iocs

    t = time.monotonic()
    strings_iocs.find_iocs({"ascii": ["HKEY_" * 12000] * 3, "utf16": []})
    assert time.monotonic() - t < 3


def test_evidence_with_odd_fields_is_not_kept():
    import pytest

    from app.services.evidence import EvidenceError, store

    f, _, _ = emu(api(1, "kernel32.Sleep", dwMilliseconds="0x7d0"))
    row = {"id": "1", "schema": store.SCHEMA, "kind": "sandbox", "kind_label": "x", "name": "s", "sha256": "0", "size_bytes": 1, "findings": f}
    assert store._whole(row)
    for k, v in (("odd_memory", 5), ("files_left", ["x"]), ("exit_code", float("nan")), ("events", 5)):
        assert not store._whole({**row, "findings": {**f, k: v}}), k
    with pytest.raises(EvidenceError):
        findings.parse_file("speakeasy", b'{"report_version":1,"runs":[],"x":' + b"[" * 1500 + b"]" * 1500 + b"}")


def test_a_name_cannot_pretend_to_be_a_hidden_secret():
    import io
    import zipfile

    from app.services.static_analysis import pipeline

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a\u27e6redacted:sha256-deadbeef\u27e7.txt", "x")
    assert "\u27e6redacted" not in str(pipeline.analyze("1", "a.zip", "zip", buf.getvalue()))


def test_console_rules_and_a_bad_request():
    from fastapi.testclient import TestClient

    from app.main import app
    from app.services.static_analysis import yara_scan

    assert yara_scan.scan(b"MZ", 'import "console"\nrule j { condition: console.log("x") }')["matches"][0]["rule"] == "j"
    r = TestClient(app, base_url="http://127.0.0.1").put("/api/settings", content=b"\xff", headers={"content-type": "text/plain"})
    assert r.status_code == 422 and "input" not in r.text


def test_segments_in_reverse_order():
    import time

    from test_evidence import C, S, _eth, _ip4, _tcp, pcap
    from test_review_round4 import read

    req = b"GET /long HTTP/1.1\r\nHost: a.example\r\nX: " + b"y" * 30000 + b"\r\n\r\n"
    parts = [_eth(_ip4(C, S, 6, _tcp(50000, 80, 1000 + i, 24, req[i:i + 2]))) for i in range(0, len(req), 2)]
    t = time.monotonic()
    assert read(pcap(parts[::-1]))["http"][0]["url"] == "http://a.example/long" and time.monotonic() - t < 5
