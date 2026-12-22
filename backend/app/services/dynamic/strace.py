"""strace output (-f, with -t, -tt, -ttt or -r times) to a short list of events. Every event keeps the line it came from."""
import re

from app.services.static_analysis import deadline
from app.services.static_analysis.sanitize import scrub

MAX_EVENTS = 1500
_HEAD = re.compile(r"^(?:\[pid\s+(\d+)\]\s+|(\d+)\s+)?(?:(\d{9,}\.\d+|\d{1,2}:\d{2}:\d{2}(?:\.\d+)?|\d+\.\d+)\s+)?(.*)$")
_CALL = re.compile(r"^([a-z_][a-z0-9_]{1,40})\((.*)$")
_RET = re.compile(r"\)\s*=\s*(-?\d+|0x[0-9a-f]+|\?)(?:<[^>]*>)?(?:\s+([A-Z][A-Z0-9]{1,20})\b.*|\s+\(.*)?\s*$")
_STR = re.compile(r'"((?:[^"\\]|\\.)*)"')
_FAMILY = re.compile(r"sin6?_port=htons\((\d+)\)")
_ADDR = re.compile(r'inet_addr\("([\d.]+)"\)|inet_pton\(AF_INET6, "([0-9a-fA-F:.]+)"')
_NOISE = re.compile(r"^/(?:etc/ld\.so|lib|usr/lib|usr/share/(?:locale|zoneinfo)|usr/local/lib|proc/self/maps$|dev/(?:null|urandom|tty)$|etc/localtime$|etc/nsswitch\.conf$|sys/devices/system/cpu)")
_CRON = re.compile(r"(?m)^\s*(?:@(?:reboot|hourly|daily|weekly)|[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+)\s+(?:root\s+)?/?\S")


def looks_like(head: bytes) -> bool:
    lines = [x for x in head[:65536].decode("latin-1").splitlines()[:60] if x.strip()][:40]
    good = 0
    for x in lines:
        m = _CALL.match(_HEAD.match(x[:2000])[4])
        good += bool(m and ("= " in x or "unfinished" in x))
    return len(lines) >= 3 and good >= len(lines) * 0.6


def _unescape(s: str) -> str:
    return re.sub(r"\\([0-7]{1,3}|x[0-9a-f]{2}|.)", lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m[1]) or (chr(int(m[1], 8) & 255) if m[1][0] in "01234567" else chr(int(m[1][1:], 16)) if m[1][0] == "x" and len(m[1]) == 3 else m[1]), s)


def _clip(s, n=300) -> str:
    s = scrub("".join(c if c.isprintable() else " " for c in s[:2000])).strip()
    return s if len(s) <= n else s[:n - 1] + "…"


def parse(text: str) -> dict:
    """{events, counts, lines, first, last, truncated}. Event: {ref, time, pid, cat, act, target, detail, failed}."""
    events, counts, waiting, fds, wrote = [], {}, {}, {}, {}
    first = last = None
    total = 0
    root = None

    def add(n, t, pid, cat, act, target, detail="", err=None):
        ev = {"ref": n, "time": t, "pid": pid, "cat": cat, "act": act, "target": _clip(target), "detail": _clip(detail, 200), "failed": err}
        if events and all(events[-1][k] == ev[k] for k in ("pid", "cat", "act", "target", "failed")):
            events[-1]["times"] = events[-1].get("times", 1) + 1
        elif len(events) < MAX_EVENTS:
            events.append(ev)
        counts[act] = counts.get(act, 0) + 1

    for n, line in enumerate(text.splitlines(), 1):
        total = n
        if n % 5000 == 0:
            deadline.check()
        h = _HEAD.match(line[:6000])
        pid, t, rest = h[1] or h[2] or "", h[3], h[4]
        root = root or pid
        if t and "." in t and ":" not in t and len(t.split(".")[0]) >= 9:
            t = float(t)
            first = t if first is None else first
            last = t
        if rest.startswith("<... "):
            m = re.match(r"<\.\.\. ([a-z0-9_]+) resumed>\s?(.*)$", rest)
            begin = waiting.pop((pid, m[1]), None) if m else None
            if begin is None:
                continue
            rest = begin[0] + m[2]
            t = begin[1]
        elif rest.endswith("<unfinished ...>"):
            m = _CALL.match(rest)
            if m and len(waiting) < 5000:
                waiting[(pid, m[1])] = (rest[:-len("<unfinished ...>")].rstrip(), t)
            continue
        m = _CALL.match(rest)
        if not m:
            continue
        call, args = m[1], m[2]
        r = _RET.search(args[-400:])
        ret, err = (r[1], r[2]) if r else (None, None)
        strs = [_unescape(x) for x in _STR.findall(args)]
        path = strs[0] if strs else ""
        if call in ("open", "openat", "creat"):
            write = call == "creat" or re.search(r"O_(?:WRONLY|RDWR|CREAT|TRUNC|APPEND)", args)
            if ret and ret.isdecimal() and not err:
                if len(fds) < 20000:
                    fds[(pid, ret)] = path
                if write and not path.startswith("/dev/"):
                    wrote[path] = n
                    add(n, t, pid, "file", "create or open for writing", path)
            elif write and err and err != "ENOENT" and not path.startswith("/dev/"):
                add(n, t, pid, "file", "try to write", path, err=err)  # the disk of the sandbox is read-only, so an attempt is all there can be
            if not write and not _NOISE.match(path):
                add(n, t, pid, "file", "read", path, err=err)
        elif call in ("write", "pwrite64") and not err:
            fd = re.match(r"(\d+)", args)
            where = fds.get((pid, fd[1])) or fds.get((root, fd[1])) if fd else None
            body = path
            if where and _CRON.search(body):
                add(n, t, pid, "persist", "write a scheduled-job line", where, body)
            elif where:
                add(n, t, pid, "file", "write", where)
        elif call in ("unlink", "unlinkat", "rmdir"):
            add(n, t, pid, "file", "delete", path, err=err)
        elif call in ("rename", "renameat", "renameat2") and len(strs) > 1:
            add(n, t, pid, "file", "rename", strs[0], "to " + strs[1], err)
        elif call in ("chmod", "fchmodat"):
            mode = re.search(r",\s*(0[0-7]+)", args)
            add(n, t, pid, "file", "make executable" if mode and int(mode[1], 8) & 0o111 else "change rights", path, mode[1] if mode else "", err)
        elif call in ("execve", "execveat"):
            argv = re.search(r"\[(.*?)\]", args)
            line_args = " ".join(_unescape(x) for x in _STR.findall(argv[1])) if argv else ""
            own = path in wrote
            add(n, t, pid, "process", "run a file it wrote" if own else "run", path, line_args, err)
        elif call in ("fork", "vfork", "clone", "clone3") and ret and ret.isdecimal() and "CLONE_THREAD" not in args:
            add(n, t, pid, "process", "start a child process", ret)
        elif call in ("connect", "sendto", "bind"):
            a, p = _ADDR.search(args), _FAMILY.search(args)
            if a and p:
                add(n, t, pid, "network", {"connect": "connect", "sendto": "send to", "bind": "listen on"}[call], f"{a[1] or '[' + a[2] + ']'}:{p[1]}", err=None if err == "EINPROGRESS" else err)
        elif call == "ptrace":
            me = "TRACEME" in args
            add(n, t, pid, "evasion" if me else "inject", "ask to be traced (finds a debugger)" if me else "ptrace another process", re.sub(r"\).*", "", args)[:80], err=err)
        elif call == "process_vm_writev" or (call == "pwrite64" and "/mem" in str(fds.get((pid, args.split(",")[0])))):
            add(n, t, pid, "inject", "write into another process", args[:60], err=err)
        elif call in ("mmap", "mmap2", "mprotect", "pkey_mprotect") and "PROT_WRITE" in args and "PROT_EXEC" in args:
            add(n, t, pid, "memory", "ask for write+execute memory", args[:90], err=err)
        elif call == "memfd_create":
            add(n, t, pid, "memory", "create a file that exists only in memory", path, err=err)
        elif call in ("nanosleep", "clock_nanosleep"):
            s = re.search(r"tv_sec=(\d+)", args)
            if s and int(s[1]) >= 1:
                add(n, t, pid, "time", "sleep", f"{int(s[1])} s")
        elif call in ("uname", "sysinfo"):
            add(n, t, pid, "discovery", "read system information", call)
        elif call in ("getuid", "geteuid") and pid == root:
            add(n, t, pid, "discovery", "read own user id", call)
        elif call == "prctl" and "PR_SET_NAME" in args:
            add(n, t, pid, "evasion", "change its process name", path)
        elif call in ("setuid", "setresuid", "capset", "setns", "unshare", "mount", "init_module", "finit_module", "bpf"):
            add(n, t, pid, "privilege", call, args[:80], err=err)
        elif call == "kill" and re.match(r"-?\d+", args):
            add(n, t, pid, "process", "send a signal", args[:40], err=err)
    # Reading its own status file only matters as an anti-debug step; reading many other processes is process listing.
    others = {e["target"] for e in events if e["act"] == "read" and re.match(r"/proc/\d+/", e["target"])}
    if len(others) >= 5:
        e0 = next(e for e in events if e["target"] in others)
        events.append({"ref": e0["ref"], "time": e0["time"], "pid": e0["pid"], "cat": "discovery", "act": "list running processes", "target": f"{len(others)} files under /proc", "detail": "", "failed": None})
    return {"events": events, "counts": counts, "lines": total, "first": first, "last": last, "truncated": sum(counts.values()) > MAX_EVENTS}
