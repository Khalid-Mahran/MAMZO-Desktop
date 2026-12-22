"""strace output (-f, with -t, -tt, -ttt or -r times) to a short list of events. Every event keeps the line it came from."""
import posixpath
import re

from app.services.static_analysis import deadline
from app.services.static_analysis.sanitize import scrub

MAX_EVENTS = 1500  # of ordinary events, and as many again of those that matter: noise must not push them out
KEEP = {"persist", "network", "inject", "process", "evasion", "privilege", "memory", "input", "mutex"}
AUTOSTART = re.compile(r"(?i)/etc/cron|/var/spool/cron|/etc/crontab|systemd/(?:system|user)/|/etc/rc\.local|/etc/ld\.so\.preload|\.bashrc|\.profile|/autostart/|\\currentversion\\run|\\start menu\\programs\\startup\\")
_JOB = re.compile(r"(?m)^[ \t]*(?:@(?:reboot|hourly|daily|weekly)|(?=[^\n/A-Za-z]*\*)(?:[\d*/,-]+\s+){4}[\d*/,-]+)\s+(?:root\s+)?/[A-Za-z]")  # in any other file: with a star and a full path, or numbers in a table would match
_CRONFILE = re.compile(r"/etc/cron|/var/spool/cron")
_NEWFD = {"socket", "accept", "accept4", "eventfd", "eventfd2", "epoll_create", "epoll_create1", "memfd_create", "inotify_init", "inotify_init1", "timerfd_create", "signalfd", "signalfd4", "pidfd_open", "userfaultfd"}
_HEAD = re.compile(r"^\s*(?:\[pid\s+(\d+)\]\s+|(\d+)\s+)?(?:(\d{9,}\.\d+|\d{1,2}:\d{2}:\d{2}(?:\.\d+)?|\d+\.\d+)\s+)?(.*)$")
_CALL = re.compile(r"^([a-z_][a-z0-9_]{1,40})\((.*)$")
_RET = re.compile(r"\)\s*=\s*(-?\d+|0x[0-9a-f]+|\?)(?:<[^>]*>)?(?:\s+([A-Z][A-Z0-9]{1,20})\b.*|\s+\(.*|\s+<\d+\.\d+>)?\s*$")
_STR = re.compile(r'"((?:[^"\\]|\\.)*)(?:"|\\?$)')  # a text that is cut ends with the line, or every quote would start a new search
_FAMILY = re.compile(r"sin6?_port=htons\((\d+)\)")
_ADDR = re.compile(r'inet_addr\("([\d.]+)"\)|inet_pton\(AF_INET6, "([0-9a-fA-F:.]+)"')
_NOISE = re.compile(r"^/(?:etc/ld\.so|lib|usr/lib|usr/share/(?:locale|zoneinfo)|usr/local/lib|proc/self/maps$|dev/(?:null|urandom|tty)$|etc/localtime$|etc/nsswitch\.conf$|sys/devices/system/cpu)")
_CRON = re.compile(r"(?m)^[ \t]*(?:@(?:reboot|hourly|daily|weekly)|[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+)\s+(?:root\s+)?[/A-Za-z]")


def looks_like(head: bytes) -> bool:
    lines = [x for x in head[:65536].decode("latin-1").splitlines()[:60] if x.strip()][:40]
    good = 0
    for x in lines:
        m = _CALL.match(_HEAD.match(x[:2000])[4])
        good += bool(m and ("= " in x or "unfinished" in x))
    return len(lines) >= 3 and good >= len(lines) * 0.6


def _unescape(s: str) -> str:
    out = _plain_text(s)
    try:
        return out.encode("latin-1").decode("utf-8") if not out.isascii() else out  # strace prints the bytes; most names are UTF-8
    except UnicodeError:
        return out


def _plain_text(s: str) -> str:
    return re.sub(r"\\([0-7]{1,3}|x[0-9a-f]{2}|.)", lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m[1]) or (chr(int(m[1], 8) & 255) if m[1][0] in "01234567" else chr(int(m[1][1:], 16)) if m[1][0] == "x" and len(m[1]) == 3 else m[1]), s)


def _clip(s, n=300) -> str:
    s = scrub("".join(c if c.isprintable() else " " for c in s[:2000])).strip()
    return s if len(s) <= n else s[:n - 1] + "…"


_MEMFD = "\0memfd:"  # no path can hold a zero byte, so no file name can pretend to be one
_AT = re.compile(r'(\d+|AT_FDCWD)(?:<([^>]*)>)?, ""')  # with strace -y the folder is written beside its number
_SPAWN = ("fork", "vfork", "clone", "clone3")
_NAMED = {"open", "openat", "openat2", "creat", "execve", "execveat", "connect", "unlink", "unlinkat", "rmdir", "rename", "renameat", "renameat2", "chmod", "fchmodat", "truncate"}


def parse(text: str, folder: str = "") -> dict:
    """{events, counts, lines, first, last, truncated}. Event: {ref, time, pid, cat, act, target, detail, failed}. `folder`: where the program was started, when it is known."""
    events, counts, waiting, tables, base, links, wrote, used = [], {}, {}, {}, {}, {}, {}, [0, 0]
    seen, starting = set(), []
    up, same = {}, {}  # process -> the one that started it; thread -> the process whose files it shares
    in_proc = blind = room = 0
    ended = None

    def files(p):
        """[files the process opened or closed itself, its own folder]"""
        return tables.setdefault(p, [{}, None])

    def held(p, fd):
        """(path, opened for writing) of a file number: its own, or the one it had from its parent when it was started."""
        own = files(p)[0]
        return own[fd] if fd in own else base.get(p, ({}, ""))[0].get(fd)

    def keep(p, fd, value):
        if len(files(p)[0]) < 20000 or fd in files(p)[0]:
            files(p)[0][fd] = value

    def where_is(p):
        return files(p)[1] or base.get(p, ({}, folder if p == root or not base else ""))[1]

    def born(child, parent):
        """A child starts with a copy of the open files of its parent. What the parent does later does not change the copy."""
        nonlocal room
        have = {**base.get(parent, ({}, ""))[0], **files(parent)[0]}
        room += len(have)
        base[child] = (have if room < 1_000_000 else {}, where_is(parent))

    def full(p, name, at=None):
        """The whole path of a relative name, when the folder is known from the recording. `at`: the folder argument of the call."""
        if not name or name[0] in "/\0":
            return name
        top = at and at[2] or ((held(p, at[1]) or ("",))[0] if at and at[1].isdecimal() else where_is(p))
        return posixpath.normpath(top + "/" + name) if top[:1] == "/" else name
    first = last = None
    total = 0
    root = None

    def add(n, t, pid, cat, act, target, detail="", err=None):
        if target.startswith(_MEMFD):
            target = "memory:" + target[len(_MEMFD):]
        ev = {"ref": n, "time": t, "pid": pid, "cat": cat, "act": act, "target": _clip(target), "detail": _clip(detail, 200), "failed": err}
        if events and all(events[-1][k] == ev[k] for k in ("pid", "cat", "act", "target", "failed")):
            events[-1]["times"] = events[-1].get("times", 1) + 1
        else:
            k = int(cat in KEEP or bool(AUTOSTART.search(ev["target"])))
            used[k] += 1
            if used[k] <= MAX_EVENTS:
                events.append(ev)
        counts[act] = counts.get(act, 0) + 1

    for n, line in enumerate(text.splitlines(), 1):
        total = n
        if n % 100 == 0:
            deadline.check()
        elif len(line) > 6000:
            deadline.check()
        h = _HEAD.match(line[:80000])
        pid, t, rest = h[1] or h[2] or "", h[3], h[4]
        root = root or pid
        if pid not in seen:  # vfork and posix_spawn: the child works before the line of its parent ends
            seen.add(pid)
            if pid != root and pid not in up and pid not in same:
                by, shares = starting[-1][:2] if starting else (root, False)
                (same if shares else up)[pid] = by
                if not shares:
                    born(pid, by)
        if t and "." in t and ":" not in t and len(t.split(".")[0]) >= 9:
            t = float(t) if 0 < float(t) < 4102444800 else None  # a damaged or invented time is no time
            if t:
                first = t if first is None else first
                last = t
        if rest.startswith("<... "):
            m = re.match(r"<\.\.\. ([a-z0-9_]+) resumed>\s?(.*)$", rest)
            begin = waiting.pop((pid, m[1]), None) if m else None
            if m and m[1] in _SPAWN:
                starting[:] = [x for x in starting if x[2] != pid]
            if begin is None:
                continue
            rest = begin[0] + m[2]
            t = begin[1]
        elif rest.endswith("<unfinished ...>"):
            m = _CALL.match(rest)
            if m and m[1] in _SPAWN and len(starting) < 1000:
                starting.append((same.get(pid, pid), "CLONE_FILES" in m[2], pid))
            if m and len(waiting) < 5000:
                waiting[(pid, m[1])] = (rest[:-len("<unfinished ...>")].rstrip(), t)
            continue
        m = _CALL.match(rest)
        if not m:
            if rest.startswith("+++ "):
                if pid == root:
                    ended = rest.strip("+ ")
                else:  # the number can be used again by a new process
                    for x in (seen, tables, base, up, same):
                        x.discard(pid) if isinstance(x, set) else x.pop(pid, None)
            continue
        call, args = m[1], m[2]
        me, pid = pid, same.get(pid, pid)
        bare = _STR.sub('""', args)  # without the texts, which the program chooses: they must not be read as a result or a flag
        r = _RET.search(bare[-400:])
        ret, err = (r[1], r[2]) if r else (None, None)
        strs = [_unescape(x) for x in _STR.findall(args)]
        path = strs[0] if strs else ""
        num = ret if ret and ret.isdecimal() and not err else None
        if not strs and n > 1 and call in _NAMED and err != "EFAULT" and re.match(r"(?:(?:AT_FDCWD|\d+), )?0x[0-9a-f]+", args) and (call != "connect" or "{" not in args):
            blind += 1
        if call in _NAMED and call != "connect":
            at = _AT.match(bare)
            path = full(pid, path, at)
            for _ in range(5):
                if call in ("unlink", "unlinkat", "rename", "renameat", "renameat2") or path not in links:
                    break
                path = links[path]
        if call == "chdir" and ret == "0" and full(pid, path)[:1] == "/":
            files(pid)[1] = full(pid, path)
        elif call == "fchdir" and ret == "0" and (fd := re.match(r"(\d+)", args)):
            to = (held(pid, fd[1]) or ("",))[0]
            files(pid)[1] = to if to[:1] == "/" else "?"  # an unknown folder: names in it stay as they are
        if call == "close":
            fd = re.match(r"(\d+)", args)
            if fd:
                keep(pid, fd[1], None)  # the number is free; the next socket often gets it
        elif call in ("dup", "dup2", "dup3") or (call == "fcntl" and "F_DUPFD" in args):
            fd = re.match(r"(\d+)", args)
            if fd and num:
                keep(pid, num, held(pid, fd[1]))
        elif call in ("pipe", "pipe2", "socketpair"):
            for x in re.findall(r"\[(\d+), (\d+)\]", args)[:1]:
                keep(pid, x[0], None), keep(pid, x[1], None)
        if num and call in _NEWFD:
            keep(pid, num, None)
        if call in _SPAWN and "CLONE_UNTRACED" in args:
            add(n, t, pid, "evasion", "try to start a child that a recorder cannot follow" if err else "start a child that a recorder cannot follow", num or "", err=err)
        if num and call in _SPAWN and len(up) < 20000:
            known = up.pop(num, None)
            same.pop(num, None)
            if "CLONE_FILES" in args:
                same[num] = pid
            else:
                up[num] = pid
                if known != pid:
                    born(num, pid)
        if path in ("/proc", "/proc/") and call in ("open", "openat", "openat2") and num:
            in_proc = n
        if re.match(r"/proc/1/(?:fd|mem|maps|environ|root|cwd|exe)(?:/|$)|/tmp/trace", path) or re.match(r"/proc/\d+/(?:fd|mem)", path) and call in ("open", "openat", "openat2") and re.search(r"O_(?:WRONLY|RDWR)", bare):
            add(n, t, pid, "evasion" if not path.endswith("/mem") else "inject", "try to reach the recorder" if not path.endswith("/mem") else "open the memory of another process for writing", path, err=err)
        if call in ("open", "openat", "openat2", "creat"):
            write = call == "creat" or re.search(r"O_(?:WRONLY|RDWR|CREAT|TRUNC|APPEND)", bare)
            if num:
                keep(pid, num, (path, bool(write)))
                if write and not (path.startswith("/dev/") and not path.startswith("/dev/shm/")):
                    wrote[path] = n
                    add(n, t, pid, "file", "create or open for writing", path)
            elif write and err and err != "ENOENT" and not (path.startswith("/dev/") and not path.startswith("/dev/shm/")):
                add(n, t, pid, "file", "try to write", path, err=err)  # the disk of the sandbox is read-only, so an attempt is all there can be
            if not write and not _NOISE.match(path):
                add(n, t, pid, "file", "read", path, err=err)
        elif call in ("write", "pwrite64", "writev", "pwritev", "pwritev2") and not err:
            fd = re.match(r"(\d+)", args)
            where, may = (fd and held(pid, fd[1])) or (None, False)
            where = where if may else None  # a number left over from a file that was only read
            body = "".join(strs)
            if where and re.match(r"/proc/\d+/mem$", where):
                add(n, t, pid, "inject", "write into another process", where)
            elif where and (_CRON if _CRONFILE.search(where) else _JOB).search(body):
                add(n, t, pid, "persist", "write a scheduled-job line", where, body)
            elif where:
                add(n, t, pid, "file", "write", where)
        elif call in ("unlink", "unlinkat", "rmdir"):
            if not err:
                links.pop(path, None)
            add(n, t, pid, "file", "delete", path, err=err)
        elif call in ("rename", "renameat", "renameat2") and len(strs) > 1:
            at = _AT.search(bare, bare.find('""') + 2)
            to = full(pid, strs[1], at)
            if path in wrote and not err:
                wrote[to] = n
            if not err:
                links.pop(to, None)
                if path in links:
                    links[to] = links.pop(path)
            add(n, t, pid, "file", "rename", path, "to " + to, err)
        elif call in ("symlink", "symlinkat", "link", "linkat") and len(strs) > 1:
            at = _AT.search(bare, bare.find('""') + 2)
            to = full(pid, strs[1], at)
            what = strs[0] if strs[0][:1] == "/" else posixpath.normpath(posixpath.dirname(to) + "/" + strs[0]) if to[:1] == "/" and call.startswith("sym") else strs[0]
            if not err and len(links) < 5000:
                if call.startswith("sym"):
                    links[to] = what
                elif what in wrote:
                    wrote[to] = n
            add(n, t, pid, "file", "create a link", to, "to " + what, err)
        elif call == "truncate":
            add(n, t, pid, "file", "write" if not err else "try to write", path, err=err)
        elif call == "fchmod":
            fd, mode = re.match(r"(\d+)", args), re.search(r",\s*(0[0-7]+)", args)
            where = fd and held(pid, fd[1])
            if where:
                add(n, t, pid, "file", "make executable" if mode and int(mode[1], 8) & 0o111 else "change rights", where[0], mode[1] if mode else "", err)
        elif call in ("chmod", "fchmodat"):
            mode = re.search(r",\s*(0[0-7]+)", bare)
            add(n, t, pid, "file", "make executable" if mode and int(mode[1], 8) & 0o111 else "change rights", path, mode[1] if mode else "", err)
        elif call in ("execve", "execveat"):
            a, z = bare.find("["), bare.find("]")
            skip = bare[:a].count('""')
            line_args = " ".join(strs[skip:skip + bare[a:z].count('""')]) if 0 <= a < z else ""
            own = path in wrote
            fd = re.match(r"(\d+)", args) if call == "execveat" and not path else re.match(r"/proc/(?:self|\d+)/fd/(\d+)$", path)
            where = fd and held(pid, fd[1])
            if where:
                path = where[0]
                own = path in wrote
            add(n, t, pid, "process", "run a program that exists only in memory" if path.startswith(_MEMFD) else "run a file it wrote" if own else "run", path, line_args, err)
        elif call in ("fork", "vfork", "clone", "clone3") and ret and ret.isdecimal() and "CLONE_THREAD" not in args:
            add(n, t, pid, "process", "start a child process", ret)
        elif call in ("connect", "sendto", "sendmsg", "sendmmsg", "bind"):
            a, p = _ADDR.search(args), _FAMILY.search(args)
            if a and p:
                add(n, t, pid, "network", {"connect": "connect", "bind": "listen on"}.get(call, "send to"), f"{a[1] or '[' + a[2] + ']'}:{p[1]}", err=None if err == "EINPROGRESS" else err)
        elif call == "ptrace":
            itself = "TRACEME" in args
            add(n, t, pid, "evasion" if itself else "inject", "ask to be traced (finds a debugger)" if itself else "ptrace another process", re.sub(r"\).*", "", args)[:80], err=err)
        elif call == "process_vm_writev":
            add(n, t, pid, "inject", "write into another process", args[:60], err=err)
        elif call in ("mmap", "mmap2", "mprotect", "pkey_mprotect") and "PROT_WRITE" in args and "PROT_EXEC" in args:
            add(n, t, pid, "memory", "ask for write+execute memory", args[:90], err=err)
        elif call == "memfd_create":
            add(n, t, pid, "memory", "create a file that exists only in memory", path, err=err)
            if num:
                keep(pid, num, (_MEMFD + path, True))
        elif call in ("nanosleep", "clock_nanosleep") and "TIMER_ABSTIME" not in args:  # an absolute time is not a length
            s = re.search(r"tv_sec=(\d{1,12})\b", args)
            if s and int(s[1]) >= 1:
                add(n, t, pid, "time", "sleep", f"{int(s[1])} s")
        elif call in ("uname", "sysinfo"):
            add(n, t, pid, "discovery", "read system information", call)
        elif call in ("getuid", "geteuid") and pid == root:
            add(n, t, pid, "discovery", "read own user id", call)
        elif call == "prctl" and re.search(r"PR_SET_DUMPABLE, (?:0|SUID_DUMP_DISABLE)", bare):
            add(n, t, pid, "evasion", "try to close its memory to a recorder", "PR_SET_DUMPABLE")
        elif call == "prctl" and "PR_SET_NAME" in args:
            add(n, t, pid, "evasion", "change its process name", path)
        elif call in ("setuid", "setresuid", "capset", "setns", "unshare", "mount", "init_module", "finit_module", "bpf"):
            add(n, t, pid, "privilege", call, re.sub(r"\)\s*=.*", "", args)[:80], err=err)
        elif call in ("kill", "pidfd_send_signal") and re.match(r"-?\d+", args):
            add(n, t, pid, "process", "send a signal", re.sub(r"\)\s*=.*", "", args)[:40], err=err)
    # Reading its own status file only matters as an anti-debug step; reading many other processes is process listing.
    others = {e["target"] for e in events if e["act"] == "read" and re.match(r"/proc/\d+/", e["target"])}
    if len(others) >= 5 or (in_proc and len(others) >= 2):
        e0 = next(e for e in events if e["target"] in others)
        events.append({"ref": e0["ref"], "time": e0["time"], "pid": e0["pid"], "cat": "discovery", "act": "list running processes", "target": f"{len(others)} files under /proc", "detail": "", "failed": None})
    return {"events": events, "counts": counts, "lines": total, "first": first, "last": last, "blind": blind, "ended": ended, "truncated": max(used) > MAX_EVENTS}
