"""Runs INSIDE the sandbox container and nowhere else. It is not imported by the application.

stdin : one line of JSON {"mode": "emulate" | "trace" | "windows", "name": ..., "seconds": ...}, then the bytes of the sample.
stdout: one JSON object.

emulate: a Windows program is interpreted by an emulator (Speakeasy). Its instructions run on a simulated processor and its
         Windows calls are answered by a simulated Windows.
trace  : a Linux program really runs, under strace, in this container. The guest refuses unless it is in a container that has
         no network card and no privileges.
windows: a Windows program really runs, under Wine, behind the same walls. Wine writes down the calls that the program makes. A small
         made-up network inside the box answers name lookups and plain web requests, so that the program goes on.
"""
import base64
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time

MAX_TRACE = 12 * 1024 * 1024
MAX_EVENTS = 20000
TEXT = re.compile(rb"[\x20-\x7e]{6,400}")
WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,400}")
KEEP = re.compile(rb"(?i)https?://|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])|[a-z0-9-]{2,}\.[a-z]{2,}|\\run|/etc/|/tmp/|\.onion|cron")


END = [float("inf")]


def fence():
    """Runs in the child just before strace starts. A kernel filter refuses, to all that follow, the calls that hide a process from the recorder or harm it."""
    import ctypes
    import struct

    me, deny, fine, allow = os.getpid(), 0x50001, 0x50000, 0x7FFF0000
    J, SET, LD, RET, JA = 0x15, 0x45, 0x20, 0x06, 0x05

    def table(kills, limit, clone, clone3, prctl):
        code = []
        ins = lambda c, k, t=0, f=0: code.append(struct.pack("<HBBI", c, t, f, k & 0xFFFFFFFF))  # noqa: E731
        ins(LD, 0)
        if clone == 56:
            ins(0x35, 0x40000000, 0, 1), ins(RET, 0x50000 | 38)  # the same calls under other numbers (x32)
        ins(J, 424, 0, 1), ins(RET, deny)  # pidfd_send_signal: which process it reaches cannot be seen here
        for nr in kills:  # process 1 and the recorder are out of reach; a signal to "everybody" would hit them too, so it is answered and not sent
            ins(J, nr, 0, 9), ins(LD, 16)
            ins(J, 1, 5, 0), ins(J, me, 4, 0), ins(J, -me, 3, 0), ins(J, 0, 3, 0), ins(J, -1, 2, 0)
            ins(RET, allow), ins(RET, deny), ins(RET, fine)
        ins(J, limit, 0, 4), ins(LD, 16), ins(J, 0, 1, 0), ins(RET, deny), ins(RET, allow)  # limits of another process
        ins(J, clone, 0, 4), ins(LD, 16), ins(SET, 0x00800000, 0, 1), ins(RET, deny), ins(RET, allow)  # CLONE_UNTRACED
        ins(J, clone3, 0, 1), ins(RET, 0x50000 | 38)  # its flags are out of reach here; programs then use clone
        ins(J, prctl, 0, 4), ins(LD, 16), ins(J, 4, 0, 1), ins(RET, fine), ins(RET, allow)  # PR_SET_DUMPABLE: answered, not done
        ins(RET, allow)
        return code

    one = lambda c, k, t=0, f=0: struct.pack("<HBBI", c, t, f, k)  # noqa: E731
    code = [one(LD, 4)]
    for arch, t in ((0xC000003E, table((62, 200, 234, 129, 297), 302, 56, 435, 157)), (0x40000003, table((37, 238, 270, 178, 335), 340, 120, 435, 172)),
                    (0xC00000B7, table((129, 130, 131, 138, 240), 261, 220, 435, 167))):  # the last one: an Intel image translated on an ARM computer
        code += [one(J, arch, 1, 0), one(JA, len(t))] + t
    code.append(one(RET, allow))
    raw = ctypes.create_string_buffer(b"".join(code))
    prog = ctypes.create_string_buffer(struct.pack("<HxxxxxxQ", len(code), ctypes.addressof(raw)))
    if ctypes.CDLL(None, use_errno=True).prctl(22, 2, ctypes.c_void_p(ctypes.addressof(prog)), 0, 0):
        os.write(FENCE[1], b"n")


FENCE = [-1, -1]


def fail(text):
    print(json.dumps({"error": text}))
    raise SystemExit(0)


def safe_to_run():
    """A reason not to run a program here, or None."""
    if not os.path.exists("/.dockerenv"):
        return "not inside the sandbox container"
    if os.geteuid() == 0:
        return "the sandbox runs as root"
    for card in os.listdir("/sys/class/net"):  # Docker Desktop shows a few empty tunnel devices; they are off, and nothing here may switch them on
        if card != "lo" and os.path.isdir(f"/sys/class/net/{card}") and int(open(f"/sys/class/net/{card}/flags").read(), 16) & 1:
            return "the sandbox has a network card"
    if len(open("/proc/net/route").read().split("\n")) > 2:
        return "the sandbox has a way to a network"
    status = open("/proc/self/status").read()
    if int(re.search(r"CapEff:\s*(\w+)", status)[1], 16) or int(re.search(r"CapBnd:\s*(\w+)", status)[1], 16) or "NoNewPrivs:\t1" not in status:
        return "the sandbox has privileges"
    try:
        with open("/mamzo-write-test", "w"):
            return "the disk of the sandbox is writable"
    except OSError:
        return None


def protect_self():
    """The sample has the same user id as this script. Without this it could open our output and write its own report, or stop us."""
    import ctypes

    if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0):  # PR_SET_DUMPABLE = 0: /proc/1/fd and /proc/1/mem are closed to it
        return "the sandbox could not protect its own report"
    signal.signal(signal.SIGALRM, lambda *_: os._exit(3) if time.monotonic() >= END[0] else None)  # the box ends by itself even when MAMZO was closed meanwhile
    signal.signal(signal.SIGINT, lambda *_: None)  # the one signal Python would obey; the kernel drops the others for process 1
    return None


def emulate(job, data):
    import logging

    logging.disable(logging.CRITICAL)
    from speakeasy import Speakeasy

    secs = job["seconds"]
    se = Speakeasy(config={"config_version": "2.0", "limits": {"per_run_time": max(5, secs / 2), "total_time": secs, "api_calls": 20000, "api_loop_calls": 5000}}, auto_mount=False)
    problem = None
    try:
        mod = se.load_module(data=data, filename=job["name"])
        se.run_module(mod)
    except Exception as e:  # noqa: BLE001 - a hostile file may break the emulator; what was seen until then is still worth reporting
        problem = f"{type(e).__name__}: {str(e)[:300]}"
    try:
        rep = se.get_report().model_dump(mode="json")
    except Exception as e:  # noqa: BLE001
        return {"error": problem or f"no report: {type(e).__name__}: {str(e)[:200]}"}
    left = MAX_EVENTS
    for run in rep.get("runs") or []:
        for k in ("memory", "accesses", "coverage"):
            run.pop(k, None)
        ev = run.get("events") or []
        if len(ev) > left:
            run["events_cut"] = len(ev)
            run["events"] = ev[:left]
        left -= len(run.get("events") or [])
    mem = (rep.get("strings") or {}).get("in_memory") or {}
    return {"speakeasy": {**{k: rep.get(k) for k in ("report_version", "arch", "file_type", "sha256", "emulation_total_runtime", "errors", "processes", "runs")},
                          "strings": {"in_memory": {k: (v or [])[:4000] for k, v in mem.items()}}}, "problem": problem}


def read_memory(pid, seen, odd, until):
    """Text in the writable or odd parts of the program's memory. Only text that looks like an address, a path or a rule is kept."""
    try:
        maps = open(f"/proc/{pid}/maps", errors="replace").read().splitlines()
        mem = open(f"/proc/{pid}/mem", "rb", 0)
    except OSError:
        return
    with mem:
        for line in maps:
            if time.monotonic() > until:
                return True
            f = line.split(None, 5)
            path = f[5] if len(f) > 5 else ""
            a, b = (int(x, 16) for x in f[0].split("-"))
            if path in ("[vvar]", "[vsyscall]", "[vdso]", "[vvar_vclock]") or "/lib" in path or "r" not in f[1]:
                continue
            anon = not path or path.startswith("[heap") or path.startswith("[stack")
            if "x" in f[1] and ("w" in f[1] or not path):
                odd.setdefault(f[0], {"region": f[0], "rights": f[1][:3], "from": path or "no file"})
            if not (anon or "w" in f[1] or f[0] in odd or "/work/" in path):
                continue
            try:
                mem.seek(a)
                blob = mem.read(min(b - a, 32 * 1024 * 1024))
            except (OSError, ValueError, OverflowError):
                continue
            if f[0] in odd and blob[:4] == b"\x7fELF":
                odd[f[0]]["program_header"] = True
            for rx, wide in ((TEXT, False), (WIDE, True)):
                for k, m in enumerate(rx.finditer(blob)):
                    if k % 500 == 0 and time.monotonic() > until:
                        return True
                    t = m.group().replace(b"\0", b"") if wide else m.group()
                    if len(seen) < 6000 and KEEP.search(t) and t not in seen:
                        seen[t] = hex(a + m.start())


def children(pid):
    out = []
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                st = open(f"/proc/{d}/stat", errors="replace").read()
            except OSError:
                continue
            if int(st.rsplit(")", 1)[1].split()[1]) == pid:
                out += [int(d)] + children(int(d))
    return out


def programs(recorder):
    """Every process of the sample. One that lost its parent belongs to process 1, which is this script."""
    return [p for p in children(os.getpid()) if p != recorder]


def left_files(path, data):
    """What the sample left in the folders where it can write, and whether the list was cut. Its names and file types are not trusted, and the time is limited."""
    left, end, own = [], time.monotonic() + 12, hashlib.sha256(data).hexdigest()
    for top in ("/work", "/tmp", "/var/tmp", "/dev/shm"):
        for root, dirs, files in os.walk(top):
            for d in dirs:  # a folder can be closed even to its owner
                p = os.path.join(root, d)
                if not os.path.islink(p):
                    try:
                        os.chmod(p, 0o700)
                    except OSError:
                        pass
            for name in files:
                p = os.path.join(root, name)
                if len(left) >= 200 or time.monotonic() > end:
                    return left, True
                try:
                    if not stat.S_ISREG(os.lstat(p).st_mode):  # opening a pipe would wait for ever
                        continue
                    try:
                        fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
                    except PermissionError:
                        os.chmod(p, 0o600)
                        fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
                    h = hashlib.sha256()
                    with os.fdopen(fd, "rb") as f:
                        size = os.fstat(f.fileno()).st_size
                        while part := f.read(4 << 20):
                            h.update(part)
                            if time.monotonic() > end:
                                return left, True
                except OSError:
                    continue
                if p != path or h.hexdigest() != own:
                    left.append({"path": os.fsencode(p).decode("utf-8", "replace"), "size": size, "sha256": h.hexdigest(), "changed": p == path})
    return left, False


def trace(job, data):
    try:
        adj = os.open("/proc/self/oom_score_adj", os.O_WRONLY)  # opened now: later this file is closed to us as well
    except OSError:
        adj = None

    def oom(value):
        try:
            os.write(adj, value)
        except (OSError, TypeError):
            pass

    why = safe_to_run() or protect_self()
    if why:
        return {"error": f"Refused: {why}."}
    path = "/work/" + (re.sub(r"[^A-Za-z0-9._-]", "_", job["name"])[:60].lstrip(".-") or "sample")
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, 0o700)
    log = "/tmp/trace"  # a pipe, not a file: what strace has said is in our memory and the sample cannot take it back
    os.mkfifo(log, 0o600)
    pipe = os.open(log, os.O_RDONLY | os.O_NONBLOCK)
    record, size = [], 0

    def pull():
        nonlocal size
        while size <= MAX_TRACE:
            try:
                part = os.read(pipe, 1 << 20)
            except BlockingIOError:
                return
            if not part:
                return
            record.append(part)
            size += len(part)

    # The name of the pipe must be gone before the first instruction of the sample. A lease on the sample's file makes its start
    # wait: strace opens the pipe first and then starts the sample, which stops at the lease until we have removed the name.
    signal.signal(signal.SIGIO, signal.SIG_IGN)
    gate = os.open(path, os.O_RDONLY)
    try:
        fcntl.fcntl(gate, fcntl.F_SETLEASE, fcntl.F_WRLCK)
    except OSError:
        return {"error": "The recording cannot be protected on this system, so the sample was not started."}
    FENCE[:] = os.pipe()
    env = {"PATH": "/usr/bin:/bin", "HOME": "/work", "USER": "user", "LANG": "C"}
    oom(b"1000")  # the program inherits it: when memory runs out the kernel ends the program, not this script
    proc = subprocess.Popen(["strace", "-f", "-ttt", "-s", "256", "-e", "trace=!clock_gettime,gettimeofday,futex,rt_sigprocmask", "-o", log, path], cwd="/work", env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, preexec_fn=fence)
    oom(b"0")
    wait = time.monotonic() + 15
    while fcntl.fcntl(gate, fcntl.F_GETLEASE) == fcntl.F_WRLCK and proc.poll() is None and time.monotonic() < wait:
        time.sleep(0.002)
    os.unlink(log)  # strace holds it open; nobody else can open it any more
    fcntl.fcntl(gate, fcntl.F_SETLEASE, fcntl.F_UNLCK)
    os.close(gate)
    END[0] = time.monotonic() + job["seconds"] + 34
    signal.alarm(job["seconds"] + 35)
    os.set_blocking(FENCE[0], False)
    try:
        fenced = not os.read(FENCE[0], 1)
    except BlockingIOError:
        fenced = True
    os.set_blocking(proc.stdout.fileno(), False)
    end, seen, odd, out, looks = time.monotonic() + job["seconds"], {}, {}, b"", 0
    next_look = time.monotonic() + 0.4
    stopped, memory_cut = None, False
    while proc.poll() is None:
        now = time.monotonic()
        pull()
        if now > end:
            stopped = "time limit"
        elif size > MAX_TRACE:
            stopped = "the trace became too long"
        if stopped:
            break
        try:
            part = proc.stdout.read(65536)
            if part and len(out) < 20000:
                out += part
        except (BlockingIOError, OSError):
            pass
        if now > next_look and looks < 12:
            for pid in programs(proc.pid):
                try:
                    memory_cut = bool(read_memory(pid, seen, odd, min(end, now + 1.5))) or memory_cut
                except (OSError, ValueError, IndexError):
                    pass
            looks += 1
            next_look = time.monotonic() + max(1.0, job["seconds"] / 10)
        time.sleep(0.01)
    for _ in range(20):  # again until nothing is left: a program can start another one meanwhile
        alive = programs(proc.pid) + ([proc.pid] if proc.poll() is None else [])
        for pid in alive:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except OSError:
            break
        if not alive:
            break
        time.sleep(0.05)
    try:
        proc.wait(5)
        out += proc.stdout.read(20000) or b""
    except (subprocess.TimeoutExpired, BlockingIOError, OSError):
        pass
    pull()
    text = b"".join(record)[:MAX_TRACE]
    try:
        left, files_cut = left_files(path, data)
    except (OSError, ValueError):
        left, files_cut = [], True
    return {"strace": base64.b64encode(text).decode(), "program": path, "stopped": stopped, "exit_code": proc.returncode, "output": out[:4000].decode("latin-1"),
            "files_left": left, "files_cut": files_cut, "fenced": fenced, "memory_cut": memory_cut, "memory": [{"address": a, "text": t.decode("latin-1")} for t, a in seen.items()],
            "resolvers": re.findall(r"(?m)^\s*nameserver\s+(\S+)", open("/etc/resolv.conf", errors="replace").read())[:5] if os.path.exists("/etc/resolv.conf") else [],
            "odd_memory": list(odd.values())[:50], "memory_looks": looks}


# ---- Windows programs under Wine ----
WINE_READY = "/opt/windows"  # made when the box was built: registry, folders, and links to the files of Wine
CALLS = """CreateFile CopyFile CopyFileEx MoveFile MoveFileEx MoveFileWithProgress DeleteFile CreateDirectory RemoveDirectory SetFileAttributes FindFirstFile FindFirstFileEx CreateHardLink CreateSymbolicLink
RegCreateKey RegCreateKeyEx RegOpenKey RegOpenKeyEx RegSetValue RegSetValueEx RegSetKeyValue RegDeleteKey RegDeleteKeyEx RegDeleteValue RegDeleteTree SHSetValue
CreateProcess CreateProcessAsUser CreateProcessWithLogon CreateProcessWithToken WinExec ShellExecute ShellExecuteEx system _wsystem _popen _wpopen _spawnl _spawnv _execl _execv TerminateProcess ExitProcess
OpenProcess WriteProcessMemory ReadProcessMemory VirtualAlloc VirtualAllocEx VirtualProtect VirtualProtectEx CreateRemoteThread CreateRemoteThreadEx QueueUserAPC SetThreadContext Wow64SetThreadContext NtUnmapViewOfSection ZwUnmapViewOfSection
NtWriteVirtualMemory ZwWriteVirtualMemory NtCreateThreadEx ZwCreateThreadEx RtlCreateUserThread NtMapViewOfSection NtQueueApcThread
CreateMutex CreateMutexEx OpenMutex IsDebuggerPresent CheckRemoteDebuggerPresent NtQueryInformationProcess NtSetInformationThread OutputDebugString
GetComputerName GetComputerNameEx GetUserName GetUserNameEx GetVolumeInformation GetAdaptersInfo GetAdaptersAddresses CreateToolhelp32Snapshot Process32First EnumProcesses GetLogicalDrives GetDriveType GetSystemInfo GetNativeSystemInfo GetVersion GetVersionEx
GetKeyboardLayout GetUserDefaultLangID GetSystemDefaultLangID GetUserDefaultUILanguage GetUserDefaultLocaleName
CreateService OpenService StartService StartServiceCtrlDispatcher SetWindowsHook SetWindowsHookEx GetAsyncKeyState GetKeyState GetClipboardData BitBlt RegisterRawInputDevices
URLDownloadToFile URLDownloadToCacheFile InternetOpen InternetOpenUrl InternetConnect HttpOpenRequest HttpSendRequest WinHttpOpen WinHttpConnect WinHttpOpenRequest gethostbyname getaddrinfo GetAddrInfo GetAddrInfoEx DnsQuery DnsQuery_ connect WSAConnect sendto bind listen
CryptEncrypt CryptDecrypt BCryptEncrypt BCryptDecrypt CryptGenKey CryptImportKey CryptAcquireContext AdjustTokenPrivileges LoadLibrary LoadLibraryEx GetProcAddress LdrGetProcedureAddress Sleep SleepEx NtDelayExecution ZwDelayExecution
SetTimer ExitWindowsEx InitiateSystemShutdown LockWorkStation CoCreateInstance MessageBox MessageBoxEx FindResource FindResourceEx"""
WIDE_NAMES = [n + s for n in CALLS.split() for s in ("", "A", "W")]
LINE = re.compile(r"^(\d+\.\d+):([0-9a-f]+):([0-9a-f]+):(.*)$")
CALL = re.compile(r"^Call ([^\s(]+)\.([^\s(.]+)\((.*)\) ret=([0-9a-f]+)$")
LOAD = re.compile(r'^trace:loaddll:build_module Loaded L"(.*)" at ([0-9A-F]+): (builtin|native)')
KEYIN = re.compile(r'^trace:reg:(?:NtCreateKey|NtOpenKeyEx) \((\(nil\)|0x[0-9a-f]+),L"((?:[^"\\]|\\.)*)"')
KEYOUT = re.compile(r"^trace:reg:(?:NtCreateKey|NtOpenKeyEx) <- (\(nil\)|0x[0-9a-f]+)")
ADDRESS = re.compile(r"^trace:winsock:(connect|WSAConnect|bind) socket \S+, addr \{ family AF_INET6?, address ([0-9a-fA-F.:]+), .*?port (\d+)")
ARG = re.compile(r'([0-9a-f]+)(?: (L?)"((?:[^"\\]|\\.)*)"(\.\.\.)?)?(?:,|$)')
ROOT = {0x80000000: "HKEY_CLASSES_ROOT", 0x80000001: "HKEY_CURRENT_USER", 0x80000002: "HKEY_LOCAL_MACHINE", 0x80000003: "HKEY_USERS"}
OWN = ("wineserver", "services.exe", "winedevice.exe", "plugplay.exe", "svchost.exe", "rpcss.exe", "explorer.exe", "conhost.exe", "wineboot.exe", "start.exe")


def plain(s):
    """The text between the quotes of a Wine log."""
    return re.sub(r"\\(x[0-9a-f]{2,4}|[0-9a-f]{4}|.)", lambda m: {"n": "\n", "r": "\r", "t": "\t"}.get(m[1], m[1]) if len(m[1]) == 1 else chr(int(m[1].lstrip("x"), 16)), s)


class Calls:
    """Reads Wine's log while it is written. Keeps the calls made by the program itself, and not those that Wine makes for its own work."""

    def __init__(self):
        self.events, self.mods, self.keys, self.ask, self.size, self.cut, self.seen, self.main, self.names = [], {}, {}, {}, {}, False, 0, None, {}

    def length(self, name, base):
        if (name, base >> 32) not in self.size:
            n = 0x800000
            for d in ("/usr/lib/x86_64-linux-gnu/wine/x86_64-windows", "/usr/lib/i386-linux-gnu/wine/i386-windows")[::1 if base >> 32 else -1]:
                try:
                    with open(os.path.join(d, name), "rb") as f:
                        head = f.read(1024)
                    pe = int.from_bytes(head[60:64], "little")
                    n = int.from_bytes(head[pe + 80:pe + 84], "little")
                    break
                except OSError:
                    pass
            self.size[name, base >> 32] = n
        return self.size[name, base >> 32]

    def path(self, pid, handle):
        handle &= 0xFFFFFFFF
        return ROOT.get(handle) or self.keys.get((pid, handle), "")

    def line(self, text):
        m = LINE.match(text)
        if not m:
            return
        t, pid, tid, rest = float(m[1]), m[2], m[3], m[4]
        if rest.startswith("trace:loaddll"):
            m = LOAD.match(rest)
            if m:
                name = plain(m[1])
                self.mods.setdefault(pid, []).append((int(m[2], 16), name.split("\\")[-1].lower(), m[3] == "builtin"))
                if name.lower().endswith(".exe"):
                    self.names.setdefault(pid, name)
            return
        if rest.startswith("trace:reg"):
            m = KEYIN.match(rest)
            if m:
                up = "" if m[1] == "(nil)" else self.keys.get((pid, int(m[1], 16)), "")
                p = (up + "\\" if up else "") + plain(m[2])
                p = re.sub(r"(?i)^\\Registry\\Machine(?=\\|$)", "HKEY_LOCAL_MACHINE", re.sub(r"(?i)^\\Registry\\User\\S-1-5-21-[\d-]+(?=\\|$)", "HKEY_CURRENT_USER", p))
                self.ask[tid] = p[:1000]
                return
            m = KEYOUT.match(rest)
            if m and m[1] != "(nil)" and tid in self.ask and len(self.keys) < 200000:
                self.keys[pid, int(m[1], 16)] = self.ask.pop(tid)
            return
        if rest.startswith("trace:winsock"):
            m = ADDRESS.match(rest)
            if m:
                self.put(t, pid, "address", [m[1], m[2], int(m[3])], None)
            return
        m = CALL.match(rest)
        if not m:
            return
        ret, best = int(m[4], 16), None
        for base, name, builtin in self.mods.get(pid, ()):
            if base <= ret and (best is None or base > best[0]):
                best = (base, name, builtin)
        if best and best[2] and not best[1].endswith(".exe") and ret < best[0] + self.length(best[1], best[0]):
            return  # one Wine library calls another
        inside = bool(best) and (not best[2] or best[1].endswith(".exe")) and ret < best[0] + self.size.get((best[1], best[0] >> 32), 0x10000000)
        args = [plain(a[2])[:1000] + ("…" if a[3] else "") if a[1] or a[2] or f'{a[0]} "' in m[3] else int(a[0], 16) for a in ARG.findall(m[3])][:12]
        if m[2] == "GetProcAddress" and any(isinstance(a, str) and a.startswith("__wine") for a in args):
            return
        key = self.path(pid, args[0]) if args and isinstance(args[0], int) and m[2].startswith(("Reg", "SHSet")) else None
        self.put(t, pid, m[2], args, key, None if inside or not best else hex(ret))

    def put(self, t, pid, api, args, key, memory=None):
        self.seen += 1
        last = self.events[-1] if self.events else None
        if last and last["api"] == api and last["args"] == args and last["pid"] == pid:
            last["times"] += 1
        elif len(self.events) < 2 * MAX_EVENTS:
            self.events.append({"n": self.seen, "t": t, "pid": pid, "api": api, "args": args, "key": key, "from_memory": memory, "times": 1})
        else:
            self.cut = True


def small_network(found):
    """Names and plain web pages, made up, inside the box. Nothing leaves it: there is no network card."""
    import socket
    import threading

    names, lock = {}, threading.Lock()

    def dns():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 53))
        while True:
            q, who = s.recvfrom(1500)
            try:
                at, parts = 12, []
                while q[at]:
                    parts.append(q[at + 1:at + 1 + q[at]].decode("latin-1"))
                    at += 1 + q[at]
                name, kind, end = ".".join(parts).lower()[:253], int.from_bytes(q[at + 1:at + 3], "big"), at + 5
                with lock:
                    if name not in names and len(names) < 250:
                        names[name] = f"127.77.0.{len(names) + 2}"
                ip = names.get(name)
                yes = kind == 1 and ip
                s.sendto(q[:2] + b"\x81\x80\0\1" + (b"\0\1" if yes else b"\0\0") + b"\0\0\0\0" + q[12:end] + (b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(ip) if yes else b""), who)
            except (IndexError, OSError, ValueError):
                pass

    def page(c, port):
        try:
            c.settimeout(3)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 16384:
                part = c.recv(4096)
                if not part:
                    break
                data += part
            head = data.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
            m = re.match(r"([A-Z]{3,10}) (\S{1,2000}) HTTP/", head[0])
            far = c.getsockname()[0]
            field = {k.strip().lower(): v.strip()[:300] for k, _, v in (x.partition(":") for x in head[1:40])}
            if len(found) < 500:
                found.append({"t": time.monotonic(), "port": port, "to": next((n for n, i in names.items() if i == far), far), "method": m[1] if m else "", "path": m[2] if m else "", "host": field.get("host", ""), "agent": field.get("user-agent", ""),
                              "first": "" if m else data[:64].hex()})
            if m:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\nConnection: close\r\n\r\n<html></html>")
        except OSError:
            pass
        finally:
            c.close()

    def web(port):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(16)
        while True:
            c, _ = s.accept()
            threading.Thread(target=page, args=(c, port), daemon=True).start()

    def start(f, *a):
        def go():
            try:
                f(*a)
            except OSError:
                pass
        threading.Thread(target=go, daemon=True).start()

    start(dns)
    for p in (80, 443, 8000, 8080, 8888, 21, 25, 587):
        start(web, p)
    return names


def prepare_windows():
    """While the box is built: make the Windows folders and registry once, and replace every copy of a Wine file by a link to the original."""
    home = WINE_READY
    env = {"PATH": "/usr/bin:/bin:/usr/lib/wine", "HOME": home, "USER": "user", "LANG": "C.UTF-8", "WINEDEBUG": "-all", "WINEDLLOVERRIDES": "mscoree=;mshtml=;winemenubuilder.exe="}
    run = lambda *a: subprocess.run(a, env=env, cwd=home, timeout=600, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # noqa: E731
    run("wineboot", "-i")
    run("wineserver", "-w")
    keys = {r"HKEY_CURRENT_USER\Software\Wine\Debug": {"RelayInclude": ";".join(WIDE_NAMES)}, r"HKEY_CURRENT_USER\Software\Wine\Drivers": {"Graphics": "null", "Audio": ""}, r"HKEY_CURRENT_USER\Software\Wine\WineDbg": {}}
    with open(home + "/r.reg", "w") as f:
        f.write("REGEDIT4\n" + "".join(f"\n[{k}]\n" + "".join(f'"{n}"="{v}"\n' for n, v in vs.items()) for k, vs in keys.items()) + '\n[HKEY_CURRENT_USER\\Software\\Wine\\WineDbg]\n"ShowCrashDialog"=dword:00000000\n')
    run("wine", "regedit", "/S", home + "/r.reg")
    run("wineserver", "-w")
    os.unlink(home + "/r.reg")
    for root, dirs, _ in os.walk(home + "/.wine/drive_c"):  # some versions link Desktop and Documents to the folder of the Linux user, which is read-only later
        for d in dirs:
            p = os.path.join(root, d)
            if os.path.islink(p):
                os.unlink(p)
                os.mkdir(p)
    stock = {}
    for d in ("/usr/lib/x86_64-linux-gnu/wine/x86_64-windows", "/usr/lib/x86_64-linux-gnu/wine/i386-windows", "/usr/lib/i386-linux-gnu/wine/i386-windows", "/usr/share/wine/nls", "/usr/share/wine/fonts"):
        for name in os.listdir(d) if os.path.isdir(d) else []:
            stock.setdefault(name.lower(), []).append(os.path.join(d, name))
    linked = kept = 0
    for root, _, files in os.walk(home + "/.wine/drive_c"):
        for name in files:
            p = os.path.join(root, name)
            if os.path.islink(p):
                continue
            raw = open(p, "rb").read()
            same = next((s for s in stock.get(name.lower(), ()) if os.path.getsize(s) == len(raw) and open(s, "rb").read() == raw), None)
            if same:
                os.unlink(p)
                os.symlink(same, p)
                linked += 1
            else:
                kept += len(raw)
    ok = os.path.isfile(home + "/.wine/system.reg") and linked > 300
    print("windows folders:", linked, "links,", kept // 1024, "KB copied")
    raise SystemExit(0 if ok else 1)


def user_programs():
    """The Windows programs that belong to the sample: everything except Wine's own services."""
    out = []
    for pid in children(os.getpid()):
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")[0].decode("latin-1")
            state = open(f"/proc/{pid}/stat", errors="replace").read().rsplit(")", 1)[1].split()[0]
        except (OSError, IndexError):
            continue
        name = re.split(r"[\\/]", cmd.lower())[-1].split(" ")[0]
        if cmd and state != "Z" and not name.startswith("wineserver") and not (name in OWN and "windows\\system32" in cmd.lower()):
            out.append(pid)
    return out


def windows(job, data):
    """Really runs a Windows program under Wine."""
    import shutil
    import threading

    why = safe_to_run() or protect_self()
    if why:
        return {"error": "Refused: " + why + "."}
    def oom(value):
        try:
            with open("/proc/self/oom_score_adj", "wb", 0) as f:
                f.write(value)
        except OSError:
            pass

    if not os.path.isdir(WINE_READY):
        return {"error": "Wine is not part of this sandbox."}
    home = "/work/home"
    shutil.copytree(WINE_READY, home, symlinks=True)
    drive = home + "/.wine/drive_c"
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", job["name"])[-80:].strip(" .") or "sample"
    if not re.search(r"(?i)\.(?:exe|dll|scr|com|cpl|ocx)$", name):
        name += ".exe"
    dll = len(data) > 0x40 and bool(int.from_bytes(data[(pe := int.from_bytes(data[60:64], "little")) + 22:pe + 24], "little") & 0x2000)
    folder = drive + "/users/user/Desktop"
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, name)
    with open(path, "wb") as f:
        f.write(data)
    oom(b"1000")
    env = {"PATH": "/usr/bin:/bin:/usr/lib/wine", "HOME": home, "USER": "user", "LANG": "C.UTF-8", "WINEDEBUG": "-all", "WINEDLLOVERRIDES": "mscoree=;mshtml=;winemenubuilder.exe="}
    quiet = {"cwd": folder, "env": env, "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "start_new_session": True}
    signal.alarm(job["seconds"] + 75)
    END[0] = time.monotonic() + job["seconds"] + 74
    try:
        subprocess.run(["wine", "cmd", "/c", "exit"], timeout=40, **quiet)  # Wine's own services start here, without a log
    except subprocess.TimeoutExpired:
        return {"error": "Wine did not start in time."}
    before = {os.path.relpath(os.path.join(r, f), drive) for r, _, fs in os.walk(drive) for f in fs}
    web = []
    names, calls, raw = small_network(web), Calls(), [0]
    pe = int.from_bytes(data[60:64], "little")
    for hi in (0, 1):
        calls.size[name.lower(), hi] = int.from_bytes(data[pe + 80:pe + 84], "little") or 0x10000000
    zero, began = time.monotonic(), time.clock_gettime(time.CLOCK_MONOTONIC)
    win = "C:\\users\\user\\Desktop\\" + name
    proc = subprocess.Popen(["wine", *(["rundll32.exe", win + ",DllMain"] if dll else [win])], cwd=folder, env={**env, "WINEDEBUG": "-all,+relay,+loaddll,+reg,+winsock,+timestamp,+pid"}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, start_new_session=True)
    oom(b"0")
    other = []

    def read():
        for part in proc.stderr:
            raw[0] += len(part)
            if raw[0] > 1500 * 1024 * 1024:
                calls.cut = True
                break
            text = part.decode("utf-8", "replace").rstrip("\r\n")
            if len(text) < 20000:
                calls.line(text)
                if len(other) < 60 and re.search(r":err:|:fixme:.*(?:not implemented|unimplemented)|wine: ", text):
                    other.append(text[:300])
    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    end, stopped, none_since, seen, odd, looks, next_look = zero + job["seconds"], None, None, {}, {}, 0, zero + 1.5
    while True:
        now = time.monotonic()
        alive = user_programs()
        none_since = None if alive or proc.poll() is None else none_since or now
        if none_since and now - none_since > 1.0:
            break
        if now > end or calls.cut:
            stopped = "time limit" if now > end else "it made too many calls"
            break
        if now > next_look and looks < 8:
            for pid in alive[:6]:
                try:
                    read_memory(pid, seen, odd, min(end, now + 1.5))
                except (OSError, ValueError, IndexError):
                    pass
            looks += 1
            next_look = time.monotonic() + max(1.5, job["seconds"] / 8)
        time.sleep(0.05)
    for _ in range(20):
        alive = children(os.getpid())
        for pid in alive:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except OSError:
            pass
        if not alive:
            break
        time.sleep(0.05)
    reader.join(5)
    left, own, late = [], hashlib.sha256(data).hexdigest(), time.monotonic() + 10
    for r, _, fs in os.walk(drive):
        for f in fs:
            p = os.path.join(r, f)
            rel = os.path.relpath(p, drive)
            try:
                if rel in before and p != path or not stat.S_ISREG(os.lstat(p).st_mode) or len(left) >= 200 or time.monotonic() > late:
                    continue
                size = os.path.getsize(p)
                h = hashlib.sha256()
                with open(p, "rb") as fh:
                    first = fh.read(2)
                    h.update(first)
                    for block in iter(lambda: fh.read(1 << 20), b""):
                        h.update(block)
            except OSError:
                continue
            if h.hexdigest() != own or p != path:
                left.append({"path": "C:\\" + rel.replace("/", "\\"), "size": size, "sha256": h.hexdigest(), "changed": p == path, "program": first == b"MZ"})
    for text, at in list(seen.items()):  # text inside Wine's own libraries says nothing about the program
        a = int(at, 16)
        if any(b and base <= a < base + calls.length(n, base) for ms in calls.mods.values() for base, n, b in ms):
            del seen[text]
    return {"wine": {"events": calls.events, "names": {v: k for k, v in names.items()}, "web": [{**w, "t": w["t"] - zero} for w in web], "programs": calls.names, "cut": calls.cut, "start": began, "calls": calls.seen},
            "program": win, "sample_gone": not os.path.exists(path), "stopped": stopped, "exit_code": proc.returncode, "files_left": left, "errors": other, "dll": dll,
            "memory": [{"address": a, "text": x.decode("latin-1")} for x, a in seen.items()], "odd_memory": []}


def main():
    raw = sys.stdin.buffer
    job = json.loads(raw.readline(4096))
    data = raw.read()
    job = {"mode": job["mode"], "name": str(job.get("name") or "sample")[:100], "seconds": min(120, max(5, int(job.get("seconds") or 30)))}
    out = emulate(job, data) if job["mode"] == "emulate" else trace(job, data) if job["mode"] == "trace" else windows(job, data) if job["mode"] == "windows" else {"error": "unknown mode"}
    sys.stdout.write(json.dumps(out))
    sys.stdout.flush()


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--prepare-windows"]:
            prepare_windows()
        main()
    except SystemExit:
        raise
    except MemoryError:
        fail("the sample used too much memory")
    except Exception as e:  # noqa: BLE001
        fail(f"{type(e).__name__}: {str(e)[:300]}")
