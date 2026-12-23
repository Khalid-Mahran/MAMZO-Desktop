"""The calls that a Windows program made while it really ran under Wine in our sandbox, as the same event list the other recordings give."""
import re

from app.services.dynamic.emulation import _SPLIT, CALLS, _s
from app.services.dynamic.strace import AUTOSTART, KEEP, MAX_EVENTS
from app.services.static_analysis import deadline

_SELF = (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF)
_OWN = "HKEY_CURRENT_USER\\Software\\Wine"


def _num(args, i):
    v = args[i] if i < len(args) else None
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


def _text(args, i):
    return args[i] if i < len(args) and isinstance(args[i], str) else ""


def _long(p: str) -> str:
    """\\\\?\\C:\\x and \\??\\C:\\x are C:\\x."""
    return re.sub(r"^\\(?:\\\?|\?\?|\\\.)\\(?=[A-Za-z]:\\)", "", p)


def _program(cmd: str) -> str:
    m = re.match(r'\s*"([^"]+)"|\s*(\S+)', cmd)
    return (m[1] or m[2]) if m else ""


def _one(api: str, a: list, key: str) -> tuple | None:
    """(category, action, target, detail) or None when the call says nothing by itself."""
    low = lambda i: _num(a, i) & 0xFFFFFFFF  # noqa: E731  the upper half of a 32-bit argument is rubbish on a 64-bit machine
    if api == "CreateFile":
        name, want, how = _long(_text(a, 0)), low(1), low(4)
        if not name or re.match(r"(?i)\\\\\.\\|\\\?\?\\unix|CON(?:IN|OUT)\$$|NUL$", name):
            dev = re.match(r"(?i)\\\\\.\\(physicaldrive\d+|[a-z]:)$", name)
            return ("file", "open the disk itself for writing" if want & 0x50000002 else "open the disk itself", name, "") if dev else None
        if not want & 0x50000116:  # GENERIC_WRITE, GENERIC_ALL, write data, append, write attributes
            return None
        return "file", {1: "create", 2: "create", 3: "write", 4: "create or open for writing", 5: "write"}.get(how, "write"), name, ""
    if api in ("CopyFile", "CopyFileEx", "MoveFile", "MoveFileEx", "MoveFileWithProgress"):
        src, dst = _long(_text(a, 0)), _long(_text(a, 1))
        act = "copy" if api.startswith("Copy") else "rename"
        return ("file", act, src, "to " + dst) if dst else ("file", "delete at the next start" if act == "rename" else act, src, "")
    if api in ("DeleteFile", "RemoveDirectory"):
        return "file", "delete" if api == "DeleteFile" else "delete a folder", _long(_text(a, 0)), ""
    if api == "CreateDirectory":
        return "file", "create a folder", _long(_text(a, 0)), ""
    if api == "SetFileAttributes":
        return ("file", "hide", _long(_text(a, 0)), "") if low(1) & 6 else None
    if api in ("CreateHardLink", "CreateSymbolicLink"):
        return "file", "create a link", _long(_text(a, 0)), "to " + _text(a, 1)
    if api.startswith("Reg") or api == "SHSetValue":
        if key.startswith(_OWN):
            return None
        at = lambda *p: "\\".join(x.strip("\\") for x in (key, *p) if x)  # noqa: E731
        if api in ("RegSetValueEx",):
            return "registry", "write a value", at(_text(a, 1) or "(default)"), ""
        if api in ("RegSetKeyValue", "SHSetValue"):
            return "registry", "write a value", at(_text(a, 1), _text(a, 2) or "(default)"), ""
        if api == "RegSetValue":
            return "registry", "write a value", at(_text(a, 1), "(default)"), ""
        if api in ("RegCreateKey", "RegCreateKeyEx"):
            return "registry", "create a key", at(_text(a, 1)), ""
        if api.startswith("RegDelete"):
            return "registry", "delete a value" if api == "RegDeleteValue" else "delete a key", at(_text(a, 1)), ""
        return None
    if api in ("CreateProcess", "CreateProcessAsUser", "CreateProcessWithLogon", "CreateProcessWithToken"):
        n = {"CreateProcess": 0, "CreateProcessAsUser": 1, "CreateProcessWithLogon": 4, "CreateProcessWithToken": 2}[api]
        cmd = _text(a, n + 1)
        halted = api == "CreateProcess" and low(5) & 4
        return "process", "run, halted at the start" if halted else "run", _text(a, n) or _program(cmd), cmd
    if api in ("ShellExecute", "WinExec", "system", "_wsystem", "_popen", "_wpopen", "_spawnl", "_spawnv", "_execl", "_execv"):
        if api == "ShellExecute":
            return "process", "run", _text(a, 2), " ".join(x for x in (_text(a, 2), _text(a, 3)) if x)
        cmd = _text(a, 1 if api.startswith(("_spawn",)) else 0)
        return ("process", "run", _program(cmd), cmd) if cmd else None
    if api in ("WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory"):
        return None if _num(a, 0) in _SELF else ("inject", "write into another process", api, f"{_num(a, 3)} bytes")
    if api == "VirtualAllocEx":
        return None if _num(a, 0) in _SELF else ("inject", "reserve memory in another process", api, f"{_num(a, 2)} bytes")
    if api in ("CreateRemoteThread", "CreateRemoteThreadEx", "RtlCreateUserThread"):
        return None if _num(a, 0) in _SELF else ("inject", "start a thread in another process", api, "")
    if api in ("NtCreateThreadEx", "ZwCreateThreadEx"):
        return None if _num(a, 3) in _SELF else ("inject", "start a thread in another process", api, "")
    if api in ("NtUnmapViewOfSection", "ZwUnmapViewOfSection"):
        return None if _num(a, 0) in _SELF else ("inject", "remove the image of a process", api, "")
    if api == "NtMapViewOfSection":
        return None if _num(a, 1) in _SELF else ("inject", "map memory into another process", api, "")
    if api in ("SetThreadContext", "Wow64SetThreadContext", "QueueUserAPC", "NtQueueApcThread"):
        return "inject?", "queue code in a thread of another process" if "A" in api else "change a thread of another process", api, ""
    if api in ("VirtualAlloc", "VirtualProtect"):
        return ("memory", "ask for write+execute memory", api, f"{_num(a, 1)} bytes") if low(3 if api == "VirtualAlloc" else 2) in (0x40, 0x80) else None
    if api in ("CreateMutex", "CreateMutexEx", "OpenMutex"):
        name = _text(a, 1 if api == "CreateMutexEx" else 2)
        return ("mutex", "look for a mutex" if api == "OpenMutex" else "create a mutex", name, "") if name else None
    if api in ("SetWindowsHook", "SetWindowsHookEx"):
        return "input", "hook the keyboard" if low(0) in (2, 13) else "hook window messages", f"hook {low(0)}", api
    if api in ("CreateService", "OpenService"):
        return ("persist", "install a service", _text(a, 1), next((x for x in a[3:] if isinstance(x, str)), "")) if api == "CreateService" else None
    if api == "InternetConnect" or api == "WinHttpConnect":
        port = low(2)
        return "network", "open a connection", _text(a, 1) + (f":{port}" if port else ""), api
    if api in ("HttpOpenRequest", "WinHttpOpenRequest"):
        return "network", "prepare a web request", _text(a, 2), _text(a, 1) or "GET"
    if api == "InternetOpenUrl":
        return "network", "open a web address", _text(a, 1), api
    if api in ("URLDownloadToFile", "URLDownloadToCacheFile"):
        return "network", "download to a file", _text(a, 1), "to " + _text(a, 2) if _text(a, 2) else ""
    if api in ("gethostbyname", "getaddrinfo", "GetAddrInfo", "GetAddrInfoEx", "DnsQuery", "DnsQuery_"):
        return ("network", "look up a name", _text(a, 0), "") if _text(a, 0) else None
    if api in ("Sleep", "SleepEx"):
        ms = low(0)
        return ("time", "sleep", "forever" if ms == 0xFFFFFFFF else f"{ms / 1000:g} s", api) if ms else None
    if api == "NtSetInformationThread":
        return ("evasion", "hide a thread from the debugger", api, "") if low(1) == 17 else None
    if api == "NtQueryInformationProcess":
        return ("evasion", "ask about its own process (can find a debugger)", api, "") if low(1) in (7, 30, 31) else None
    if api in ("ExitWindowsEx", "InitiateSystemShutdown"):
        return "process", "ask Windows to shut down", api, ""
    if api in ("MessageBox", "MessageBoxEx"):
        return "window", "show a message", _text(a, 1), _text(a, 2)
    if api in ("connect", "WSAConnect", "sendto", "WaitForSingleObject", "GetProcAddress", "LoadLibrary"):
        return None
    cat = CALLS.get(api) or CALLS.get(_SPLIT.sub("", api))
    if not cat or cat[0] in ("api", "time", "inject", "process", "file", "registry"):
        return None
    return cat[0], cat[1], ", ".join(x for x in a if isinstance(x, str)) or api, api


def parse(w: dict, program: str) -> dict:
    """`w` comes from a box that held a hostile program: nothing about its shape is trusted."""
    names = {str(k): str(v) for k, v in w["names"].items()} if isinstance(w.get("names"), dict) else {}
    programs = {str(k): str(v) for k, v in w["programs"].items()} if isinstance(w.get("programs"), dict) else {}
    helper = {p for p, n in programs.items() if n.lower().endswith("\\windows\\system32\\start.exe")}  # Wine's own starter for 64-bit programs
    events, counts, used, looked, at, foreign, own_code = [], {}, [0, 0], [], None, set(), set()
    zero = None

    def add(n, pid, cat, act, target, detail="", times=1):
        nonlocal at
        ev = {"ref": n, "time": None, "pid": pid, "address": "", "cat": cat, "act": act, "target": _s(target), "detail": _s(detail, 200), "failed": None}
        last = events[-1] if events else None
        counts[act] = counts.get(act, 0) + times
        if last and all(last[k] == ev[k] for k in ("cat", "act", "target", "detail", "pid")):
            last["times"] = last.get("times", 1) + times
            return
        k = int(cat in KEEP or bool(AUTOSTART.search(ev["target"])))
        used[k] += 1
        if used[k] <= MAX_EVENTS:
            events.append({**ev, **({"times": times} if times > 1 else {})})

    for n, e in enumerate(w["events"] if isinstance(w.get("events"), list) else []):
        if n % 2000 == 0:
            deadline.check()
        if not isinstance(e, dict) or not isinstance(e.get("args"), list) or not isinstance(e.get("api"), str) or str(e.get("pid")) in helper:
            continue
        pid, a, key = str(e.get("pid"))[:10], e["args"], e["key"] if isinstance(e.get("key"), str) else ""
        times = e["times"] if isinstance(e.get("times"), int) and 0 < e["times"] < 1 << 40 else 1
        ref = e["n"] if isinstance(e.get("n"), int) else n
        zero = ref if zero is None else zero
        ref = ref - zero + 1
        api = e["api"] if e["api"] in CALLS else re.sub(r"(?<=[a-z_])[AW]$", "", e["api"])
        if e.get("from_memory") and pid not in own_code:
            own_code.add(pid)
            add(ref, pid, "memory", "run code that it put into memory itself", _s(e["from_memory"], 30))
        if api == "address":
            host, port = _text(a, 1), _num(a, 2)
            host = names.get(host, host)
            if _text(a, 0) == "bind":
                if port:
                    add(ref, pid, "network", "listen on", f"{host}:{port}", "", times)
            else:
                add(ref, pid, "network", "connect", f"[{host}]:{port}" if ":" in host else f"{host}:{port}", "", times)
            continue
        if api in ("GetProcAddress", "LdrGetProcedureAddress"):
            f = next((x for x in a if isinstance(x, str)), "")
            if f and len(looked) < 2000 and f not in looked:
                if not looked:
                    add(ref, pid, "api", "look up functions by name", "")
                    at = events[-1] if events else None
                looked.append(f)
            continue
        try:
            got = _one(api, a, key)
        except (TypeError, ValueError, OverflowError):
            got = None
        if not got:
            continue
        cat, act, target, detail = got
        if cat == "inject":
            foreign.add(pid)
        elif cat == "inject?":  # many programs do this to their own threads
            if pid not in foreign:
                continue
            cat = "inject"
        if cat == "process" and act.startswith("run") and target == program and not events:
            continue
        add(ref, pid, cat, act, target, detail, times)
    if looked and at is not None:
        first = [x for x in looked if CALLS.get(x) or CALLS.get(_SPLIT.sub("", x))]
        at["target"], at["detail"] = f"{len(looked)} functions", _s("among them " + ", ".join(first[:12]) if first else ", ".join(looked[:12]), 300)
    for r in w["web"][:500] if isinstance(w.get("web"), list) else []:
        if isinstance(r, dict) and isinstance(r.get("port"), int) and r.get("method"):
            host = _s(r.get("host"), 200) or _s(r.get("to"), 200)
            path = str(r.get("path") or "/")
            url = path if "://" in path else "http://" + (host if ":" in host or r["port"] == 80 else f"{host}:{r['port']}") + path
            add(events[-1]["ref"] if events else 0, "", "network", "web request", url, _s(r["method"], 10) + (f", user agent {_s(r['agent'], 150)}" if r.get("agent") else ""))
    kids = list(dict.fromkeys(n for p, n in programs.items() if p not in helper and n.lower() != program.lower() and not n.lower().endswith("\\start.exe")))
    return {"events": events, "counts": counts, "truncated": max(used) > MAX_EVENTS or bool(w.get("cut")), "children": kids[:20], "calls": w["calls"] if isinstance(w.get("calls"), int) else len(events)}


