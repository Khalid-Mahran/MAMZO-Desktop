"""A Speakeasy report (from our sandbox, or added as a file) to the same event list the strace reader gives."""
import re

from app.services.dynamic.strace import AUTOSTART, KEEP, MAX_EVENTS
from app.services.static_analysis import deadline
from app.services.static_analysis.sanitize import scrub

# What an API call tells, when the emulator gives no event of its own. name (without A, W, Ex) -> (category, action)
CALLS = {
    "IsDebuggerPresent": ("evasion", "check for a debugger"), "CheckRemoteDebuggerPresent": ("evasion", "check for a debugger"), "NtQueryInformationProcess": ("evasion", "ask about its own process (can find a debugger)"),
    "OutputDebugString": ("evasion", "send debug text"), "CreateMutex": ("mutex", "create a mutex"), "OpenMutex": ("mutex", "look for a mutex"),
    "GetComputerName": ("discovery", "read the computer name"), "GetVersion": ("discovery", "read the Windows version"), "GetSystemInfo": ("discovery", "read system information"), "GetNativeSystemInfo": ("discovery", "read system information"),
    "GetUserName": ("discovery", "read the user name"), "GetVolumeInformation": ("discovery", "read the disk serial number"), "GetAdaptersInfo": ("discovery", "read the network cards"), "GetAdaptersAddresses": ("discovery", "read the network cards"),
    "CreateToolhelp32Snapshot": ("discovery", "list running processes"), "EnumProcesses": ("discovery", "list running processes"), "GetLogicalDrives": ("discovery", "list the drives"), "GetDriveType": ("discovery", "list the drives"),
    "FindFirstFile": ("file", "search files"), "GetKeyboardLayout": ("discovery", "read the keyboard language"), "GetUserDefaultLangID": ("discovery", "read the Windows language"), "GetSystemDefaultLangID": ("discovery", "read the Windows language"),
    "CreateService": ("persist", "install a service"), "StartService": ("persist", "start a service"), "SetWindowsHook": ("input", "hook keyboard or window messages"), "GetAsyncKeyState": ("input", "read the state of a key"),
    "GetClipboardData": ("input", "read the clipboard"), "BitBlt": ("input", "copy a picture (drawing or a screenshot)"), "URLDownloadToFile": ("network", "download to a file"), "InternetOpenUrl": ("network", "open a web address"),
    "InternetConnect": ("network", "open a connection"), "WinHttpConnect": ("network", "open a connection"), "gethostbyname": ("network", "look up a name"), "getaddrinfo": ("network", "look up a name"), "DnsQuery": ("network", "look up a name"),
    "connect": ("network", "connect"), "WSAConnect": ("network", "connect"), "CryptEncrypt": ("crypto", "encrypt data"), "BCryptEncrypt": ("crypto", "encrypt data"), "CryptDecrypt": ("crypto", "decrypt data"), "BCryptDecrypt": ("crypto", "decrypt data"),
    "Sleep": ("time", "sleep"), "GetTickCount": ("time", "read the clock"), "QueryPerformanceCounter": ("time", "read the clock"), "AdjustTokenPrivileges": ("privilege", "enable a privilege"), "CreateRemoteThread": ("inject", "start a thread in another process"),
    "NtUnmapViewOfSection": ("inject", "remove the image of a process"), "ZwUnmapViewOfSection": ("inject", "remove the image of a process"), "SetThreadContext": ("inject", "change a thread of another process"), "QueueUserAPC": ("inject", "queue code in a thread of another process"),
    "WriteProcessMemory": ("inject", "write into another process"), "VirtualAllocEx": ("inject", "reserve memory in another process"), "ShellExecute": ("process", "run"), "WinExec": ("process", "run"), "DeleteFile": ("file", "delete"),
    "MoveFile": ("file", "rename"), "MoveFileWithProgress": ("file", "rename"), "MoveFileTransacted": ("file", "rename"), "RegSetKeyValue": ("registry", "write a value"), "NtDelayExecution": ("time", "sleep"), "ZwDelayExecution": ("time", "sleep"), "WaitForSingleObject": ("time", "sleep"), "_wpopen": ("process", "run"), "CopyFile": ("file", "copy"), "GetProcAddress": ("api", "look up a function by name"), "system": ("process", "run"), "_wsystem": ("process", "run"), "_popen": ("process", "run"), "sendto": ("network", "send to"), "WSASendTo": ("network", "send to"),
}
_KINDS = {
    "file_create": ("file", "create"), "file_write": ("file", "write"), "file_read": ("file", "read"), "file_open": ("file", "open"), "file_delete": ("file", "delete"), "directory_create": ("file", "create a folder"),
    "reg_write_value": ("registry", "write a value"), "reg_create_key": ("registry", "create a key"), "reg_read_value": ("registry", "read a value"), "reg_open_key": ("registry", "open a key"), "reg_delete_key": ("registry", "delete a key"),
    "reg_delete_value": ("registry", "delete a value"), "process_create": ("process", "run"), "net_dns": ("network", "look up a name"), "net_http": ("network", "web request"), "net_traffic": ("network", "send or receive"),
    "mem_write": ("inject", "write into another process"), "thread_inject": ("inject", "start a thread in another process"), "module_load": ("module", "load a library"),
}
_TRAFFIC = {"connect": "connect", "bind": "listen on", "accept": "accept a connection from", "data_out": "send to", "data_in": "receive from"}
_PORTS = {"INTERNET_DEFAULT_HTTP_PORT": 80, "INTERNET_DEFAULT_HTTPS_PORT": 443, "INTERNET_DEFAULT_FTP_PORT": 21}
_ROOTS = {0x80000000: "HKEY_CLASSES_ROOT", 0x80000001: "HKEY_CURRENT_USER", 0x80000002: "HKEY_LOCAL_MACHINE", 0x80000003: "HKEY_USERS"}
MOST = 200_000  # events read from one report
_QUIET = {"file_open", "file_read", "reg_open_key", "reg_read_value", "module_load"}
_SPLIT = re.compile(r"(?:ExA|ExW|Ex|A|W)$")
_NOTE = re.compile(r"(?i)speakeasy_(?:user|host)|^10\.1\.2\.3$")


def looks_like(obj) -> bool:
    return isinstance(obj, dict) and isinstance(obj.get("runs"), list) and "report_version" in obj


def _s(v, n=300) -> str:
    v = scrub("".join(c if c.isprintable() else " " for c in str(v if v is not None else "")[:2000])).strip()
    return v if len(v) <= n else v[:n - 1] + "…"


def _args(e) -> list:
    return [a for a in e.get("args") or [] if isinstance(a, dict)] if isinstance(e.get("args"), list) else []


def _arg(e, *names):
    for a in _args(e):
        if str(a.get("name") or "").lower() in names:
            return str(a.get("display") or a.get("value") or "")
    return ""


def _number(e, name):
    for a in _args(e):
        if str(a.get("name") or "").lower() == name:
            try:
                return a["value"] if isinstance(a.get("value"), int) else int(str(a.get("value")), 0)
            except (KeyError, ValueError):
                return None
    return None


def _self(e) -> bool:
    """The process handle in this call means "myself"."""
    return any(_number(e, n) in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF) for n in ("hprocess", "processhandle"))


def _words(e) -> str:
    """The arguments that hold readable text."""
    return ", ".join(str(a.get("display")) for a in _args(e) if a.get("type") in ("str", "text", "wstr") and a.get("display") and not re.fullmatch(r"0x[0-9a-fA-F]+", str(a["display"])))


def _clean(e) -> dict:
    """An event with the types this module relies on. The report comes from a hostile file, so nothing about its shape is trusted."""
    p = e.get("pos") if isinstance(e.get("pos"), dict) else {}
    num = lambda v: v if isinstance(v, int) and not isinstance(v, bool) and abs(v) < 1 << 63 else None  # noqa: E731
    return {**e, "event": e["event"] if isinstance(e.get("event"), str) else "", "pid": num(e.get("pid")), "calls": max(1, num(e.get("calls")) or 1),
            "pos": {"tick": num(p.get("tick")) or 0, "pid": num(p.get("pid")), "pc": p.get("pc")}}


def parse(rep: dict) -> dict:
    events, counts, runs, ends = [], {}, [], []
    names, at, used = [], None, [0, 0]
    tick0 = 0

    origin = None

    def add(e, cat, act, target, detail=""):
        p = e.get("pos") if isinstance(e.get("pos"), dict) else {}
        ev = {"ref": tick0 + (p.get("tick") or 0) if isinstance(p.get("tick") or 0, int) else tick0, "time": None, "pid": str(p.get("pid") or ""), "address": _s(p.get("pc") or "", 30), "cat": cat, "act": act, "target": _s(target), "detail": _s(detail, 200), "failed": None, **({"origin": origin} if origin else {})}
        times = e.get("calls") if isinstance(e.get("calls"), int) else 1
        same = events and all(events[-1][k] == ev[k] for k in ("cat", "act", "target")) and events[-1].get("origin") == ev.get("origin")
        if same:
            events[-1]["times"] = events[-1].get("times", 1) + times
        else:
            k = int(cat in KEEP or bool(AUTOSTART.search(ev["target"])))
            used[k] += 1
            if used[k] <= MAX_EVENTS:
                events.append({**ev, **({"times": times} if times > 1 else {})})
        counts[act] = counts.get(act, 0) + times

    total = 0
    owners = {x.get("pid"): x.get("path") for x in rep.get("processes") if isinstance(x, dict) and isinstance(x.get("pid"), int)} if isinstance(rep.get("processes"), list) else {}
    for run in rep["runs"][:5000] if isinstance(rep.get("runs"), list) else []:
        if not isinstance(run, dict):
            continue
        n = run.get("instruction_count") if isinstance(run.get("instruction_count"), int) and 0 <= run["instruction_count"] < 1 << 53 else 0
        runs.append({"type": _s(run.get("type"), 40), "name": _s(run.get("name"), 80), "start": _s(run.get("start_address"), 30), "instructions": n, "api_calls": run.get("api_call_count") if isinstance(run.get("api_call_count"), int) else 0})
        err = run.get("error")
        if isinstance(err, dict):
            ends.append(_s(f"{run.get('type')} {run.get('name') or ''}: {err.get('type')}" + (f" at {err['api_name']}" if err.get("api_name") else "") + (f" ({err['message']})" if err.get("message") else ""), 250))
        if n and run.get("events_cut"):
            ends.append(f"only the first events of {run['events_cut']} were kept")
        evs = [_clean(e) for e in run["events"][:max(0, MOST - total)] if isinstance(e, dict) and e.get("event")] if isinstance(run.get("events"), list) else []
        if isinstance(run.get("events"), list) and len(run["events"]) > MOST - total and not any("this report holds" in x for x in ends):
            ends.append(f"this report holds more than {MOST} events, and the rest was not read")
        home = run.get("pid") if isinstance(run.get("pid"), int) else None
        # The emulator calls every export of a DLL by itself, with invented arguments. That says what the export can do, not that the DLL did it.
        origin = f"export {_s(run.get('name'), 80)}" if run.get("type") == "export" else None
        own, foreign = owners.get(home), False
        for c in run["dynamic_code"][:200] if isinstance(run.get("dynamic_code"), list) else []:
            first = (c.get("contents") or [{}])[0] if isinstance(c, dict) and isinstance(c.get("contents"), list) else {}
            if isinstance(c, dict) and isinstance(first, dict):
                x = _clean({"event": "own_code", **first, "base": c.get("region"), "size": c.get("size"), "pid": None})
                evs.insert(next((i for i, e in enumerate(evs) if e["pos"]["tick"] > x["pos"]["tick"]), len(evs)), x)
        shown = {}  # tick -> what the emulator already described, so the API call beside it is not told twice
        for e in evs:
            if e.get("event") in _KINDS:
                shown.setdefault((e.get("pos") or {}).get("tick") if isinstance(e.get("pos"), dict) else None, set()).add(_KINDS[e["event"]][0])
        exact = {(e["pos"] or {}).get("tick") for e in evs if e["event"] == "api" and _SPLIT.sub("", str(e.get("api_name") or "").split(".")[-1]) in ("URLDownloadToFile", "InternetOpenUrl")}
        moved = {(e["pos"] or {}).get("tick") for e in evs if e["event"] == "api" and re.match(r"(?:Copy|Move)File", str(e.get("api_name") or "").split(".")[-1])}
        for e in evs:
            total += 1
            if total % 2000 == 0:
                deadline.check()
            kind = e.get("event")
            tick = (e.get("pos") or {}).get("tick") if isinstance(e.get("pos"), dict) else None
            other = e.get("pid") is not None and e.get("pid") != home
            foreign = foreign or other and kind in ("mem_write", "mem_alloc", "process_create")
            if kind == "api":
                name = str(e.get("api_name") or "").split(".")[-1]
                cat, act = CALLS.get(name) or CALLS.get(_SPLIT.sub("", name)) or (None, None)
                if not cat or (cat in shown.get(tick, ()) and tick not in exact and tick not in moved):
                    continue
                if cat == "api":  # an unpacker looks up hundreds of names: one line for all of them
                    found = _words(e)
                    if found and len(names) < 2000:
                        if not names:
                            add(e, cat, act, "", name)
                            at = next((i for i in range(len(events) - 1, -1, -1) if events[i]["act"] == act), None)
                        if found not in names:
                            names.append(found)
                    continue
                if act == "list running processes" and _number(e, "dwflags") is not None and not _number(e, "dwflags") & 2:
                    continue  # a list of the modules or threads, not of the processes
                if act == "send to":
                    m = re.search(r"sa_data: 0x([0-9a-f]{4})([0-9a-f]{8})", _arg(e, "to", "lpto"))
                    if m and "sa_family: 0x2," in _arg(e, "to", "lpto"):  # the simulated Windows prints the bytes of the port in the order of the processor
                        raw = bytes.fromhex(m[1] + m[2])
                        add(e, cat, act, ".".join(map(str, raw[2:6])) + f":{int.from_bytes(raw[:2], 'big')}", name)
                    continue
                if tick in moved and cat == "file":
                    src, dst = _arg(e, "lpexistingfilename"), _arg(e, "lpnewfilename")
                    nowhere = not dst or dst == "0x0"
                    add(e, cat, ("delete at the next start" if act == "rename" else act) if nowhere else act, src, "" if nowhere else "to " + dst)
                    continue
                if act == "write a value":
                    root = _ROOTS.get((_number(e, "hkey") or 0) & 0xFFFFFFFF)
                    add(e, cat, act, "\\".join(x for x in (root, _arg(e, "lpsubkey"), _arg(e, "lpvaluename")) if x and x != "0x0"), name)
                    continue
                if cat == "mutex" and not _words(e):
                    continue  # without a name nobody else can look for it
                if name.startswith(("SetThreadContext", "QueueUserAPC")):
                    if foreign and _number(e, "hthread") not in (-2, 0xFFFFFFFE, 0xFFFFFFFFFFFFFFFE):
                        add(e, cat, act, name)
                    continue
                if cat == "inject" and _self(e):
                    continue  # an unpacker replaces its own image; no other process is touched
                if name.startswith("SetWindowsHook"):
                    act = "hook the keyboard" if _number(e, "idhook") in (2, 13) else "hook window messages"  # WH_KEYBOARD, WH_KEYBOARD_LL
                    add(e, cat, act, _arg(e, "idhook") or name, name)
                    continue
                if cat == "time" and act == "sleep":
                    try:
                        if "DelayExecution" in name:  # steps of 100 ns, negative: from now on
                            ms = -((int(_arg(e, "delayinterval"), 0) & (1 << 64) - 1) - (1 << 64)) // 10000
                        else:
                            ms = int(_arg(e, "dwmilliseconds", "timeout"), 0)
                    except ValueError:
                        ms = 0
                    if name.startswith("Wait") and (ms == 0xFFFFFFFF or str(e.get("return_value")) != "0x102"):
                        continue  # it waited for something that came
                    if ms != 0xFFFFFFFF and not 1000 <= ms * e["calls"] < 1 << 50:
                        continue
                    add(e, cat, act, "forever" if ms == 0xFFFFFFFF else f"{ms / 1000:g} s", name)
                elif act == "open a connection":
                    port = _arg(e, "nserverport")
                    try:
                        port = str(_PORTS.get(port) or int(port, 0))
                    except ValueError:
                        pass
                    add(e, cat, act, (_arg(e, "lpszservername", "pswzservername") or _words(e)) + (f":{port}" if port else ""), name)
                elif cat == "inject" and name.startswith(("VirtualAllocEx", "WriteProcessMemory")):
                    continue  # told by the emulator's own events only when the target is another process
                else:
                    add(e, cat, act, _words(e) or name, name)
            elif kind == "own_code":
                add(e, "memory", "run code that it put into memory itself", _s(e.get("base")), f"{e.get('size')} bytes")
            elif kind in ("mem_alloc", "mem_protect"):
                if {"w", "x"} <= set(str(e.get("permissions") or "").lower()):
                    add(e, "memory", "ask for write+execute memory" + (" in another process" if other else ""), _s(e.get("base")), f"{e.get('size')} bytes")
                elif kind == "mem_protect" and "x" in str(e.get("permissions") or "").lower() and not other:
                    add(e, "memory", "make memory executable", _s(e.get("base")), f"{e.get('size')} bytes")
                elif other and kind == "mem_alloc":
                    add(e, "inject", "reserve memory in another process", e.get("path"), f"{e.get('size')} bytes")
            elif kind == "mem_write" and not other or kind == "thread_inject" and not other and own and e.get("path") == own:
                continue
            elif tick in moved and kind in ("file_create", "file_write", "file_delete"):
                continue  # the call beside it names both files
            elif kind in ("net_dns", "net_http") and tick in exact:
                continue  # the call beside it holds the full address
            elif kind in _KINDS and kind not in _QUIET:
                cat, act = _KINDS[kind]
                if kind == "net_http":
                    head = str(e.get("headers") or "").splitlines()
                    req = head[0].split(" ") if head else []
                    uri = req[1] if len(req) > 1 else "/"
                    agent = next((x[12:] for x in head if x.lower().startswith("user-agent: ")), "")
                    uri = uri if "://" in uri or uri[:1] == "/" else "/" + uri
                    url = uri if "://" in uri else f"{e.get('proto') or 'http'}://{e.get('server')}" + ("" if e.get("port") in (80, 443, None) else f":{e['port']}") + uri
                    add(e, cat, act, url, (req[0] if req else "") + (f", user agent {agent}" if agent else ""))
                elif kind == "net_dns":
                    add(e, cat, act, e.get("query"))
                elif kind == "net_traffic":
                    add(e, cat, _TRAFFIC.get(str(e.get("type")), act), f"{e.get('server')}:{e.get('port')}", e.get("method") or "")
                elif kind == "process_create":
                    add(e, cat, act, e.get("path"), e.get("command_line"))
                elif kind in ("mem_write", "thread_inject"):
                    add(e, cat, act, e.get("path"), f"{e['size']} bytes" if e.get("size") else "")
                else:
                    add(e, cat, act, str(e.get("path") or "") + (f"\\{e['value_name']}" if e.get("value_name") else ""), f"{e['size']} bytes" if e.get("size") else "")
        tick0 += n
    if names and at is not None:
        first = [n for n in names if CALLS.get(n) or CALLS.get(_SPLIT.sub("", n))]
        events[at]["act"], events[at]["target"] = "look up functions by name", f"{len(names)} functions"
        events[at]["detail"] = _s("among them " + ", ".join(first[:12]) if first else ", ".join(names[:12]), 300)
        events[at].pop("times", None)
    texts = []
    mem = (rep.get("strings") or {}).get("in_memory") if isinstance(rep.get("strings"), dict) else None
    for vals in (mem or {}).values() if isinstance(mem, dict) else []:
        texts += [str(x)[:400] for x in vals if isinstance(x, str) and not _NOTE.search(x)] if isinstance(vals, list) else []
    return {"events": events, "counts": counts, "runs": runs[:60], "ends": ends[:60], "texts": texts[:8000], "instructions": tick0, "arch": _s(rep.get("arch"), 20), "truncated": max(used) > MAX_EVENTS}
