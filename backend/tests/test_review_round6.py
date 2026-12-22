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
