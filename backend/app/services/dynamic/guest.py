"""Runs INSIDE the sandbox container and nowhere else. It is not imported by the application.

stdin : one line of JSON {"mode": "emulate" | "trace", "name": ..., "seconds": ...}, then the bytes of the sample.
stdout: one JSON object.

emulate: a Windows program is interpreted by an emulator (Speakeasy). Its instructions run on a simulated processor and its
         Windows calls are answered by a simulated Windows.
trace  : a Linux program really runs, under strace, in this container. The guest refuses unless it is in a container that has
         no network card and no privileges.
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


def main():
    raw = sys.stdin.buffer
    job = json.loads(raw.readline(4096))
    data = raw.read()
    job = {"mode": job["mode"], "name": str(job.get("name") or "sample")[:100], "seconds": min(120, max(5, int(job.get("seconds") or 30)))}
    out = emulate(job, data) if job["mode"] == "emulate" else trace(job, data) if job["mode"] == "trace" else {"error": "unknown mode"}
    sys.stdout.write(json.dumps(out))
    sys.stdout.flush()


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except MemoryError:
        fail("the sample used too much memory")
    except Exception as e:  # noqa: BLE001
        fail(f"{type(e).__name__}: {str(e)[:300]}")
