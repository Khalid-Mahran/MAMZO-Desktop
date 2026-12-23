"""One shape for every recording of behaviour: events, addresses contacted or found in memory, and what was hidden from the file."""
import base64
import json
import ipaddress
import re
import socket

from app.services.dynamic import emulation, strace, wine
from app.services.static_analysis import deadline
from app.services.static_analysis.pipeline import _redact_tree
from app.services.static_analysis.strings_iocs import _boring_ip, _boring_url, _trim, _valid_ip, plain_host

_URL = re.compile(r"https?://[^\s\"'<>\\|]{4,300}", re.I)
_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_HOST = re.compile(r"(?i)^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:com|net|org|info|biz|ru|cn|top|xyz|site|online|club|io|co|me|su|cc|pw|tk|ws|in|br|de|uk|fr|nl|pl|ir|kr|jp|ua|eu|us|eg|to|onion|example|test)$")
CAUTION_EMU = ("The program ran on a simulated processor with a simulated Windows. Answers from the network were made up. A program can notice this and behave differently, or stop at a call the emulator does not know, "
               "so what is missing here was not proved absent.")
CAUTION_RUN = "The program really ran, in a box without a network, so every connection fails by design and what would follow a successful one is not seen. A program can notice strace and behave differently."

CAUTION_WINE = ("The program really ran, under Wine, in a box without a network. Wine is not a complete Windows: a program can need parts that are missing, or notice it and stay quiet. Name lookups and plain web pages were answered by the box itself, "
                "so every answer from the network was made up. What is missing here was not proved absent.")


_ANYHOST = re.compile(r"(?i)^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,23}$")
_IP6 = re.compile(r"^\[([0-9a-f:.]+)\]:\d+$", re.I)


def _indicators(events: list, texts: list, resolvers=()) -> list:
    """[{value, type, seen}]. seen = used (in an event) or memory (only text in memory)."""
    out = {}

    def put(value, typ, seen, ref=None):
        if value and value not in out and len(out) < 400:
            out[value] = {"value": value, "type": typ, "seen": seen, "ref": ref}

    def scan(text, seen, ref=None):
        for u in _URL.findall(text):
            u = _trim(u)
            if not _boring_url(u):
                put(u, "url", seen, ref)
        for ip in _IP.findall(text):
            if _valid_ip(ip) and not (seen == "memory" and ip in resolvers) and not _boring_ip(ip) and not ip.startswith("127.") and ip != "10.1.2.3":
                put(ip, "ip", seen, ref)
        if _HOST.match(text.strip()) and (seen == "used" or plain_host(text.strip())):
            put(text.strip().lower(), "host", seen, ref)

    for e in events:
        if e["cat"] == "network" and e["act"] not in ("listen on", "accept a connection from"):
            at, _, port = e["target"].rpartition(":")
            if port == "53" and (at.strip("[]") in resolvers or re.match(r"(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.", at)):
                continue  # the name server of the machine, not an address of the program
            six = _IP6.match(e["target"])
            if six:
                try:
                    a = ipaddress.ip_address(six[1])
                    a = getattr(a, "ipv4_mapped", None) or a  # ::ffff:192.0.2.1 is the IPv4 address
                    if not a.is_loopback and not a.is_unspecified:
                        put(str(a), "ip", "used", e["ref"])
                except ValueError:
                    pass
                continue
            scan(e["target"], "used", e["ref"])
            host = re.sub(r":\d+$", "", e["target"])
            if "://" not in host and (_ANYHOST if e["act"] in ("look up a name", "open a connection", "connect", "send to") else _HOST).match(host):
                put(host.lower(), "host", "used", e["ref"])
        elif e["cat"] == "process" and e["act"].startswith("run") and e["detail"]:
            scan(e["detail"], "used", e["ref"])  # a shell command that names its server
        elif e["cat"] == "mutex" and e["target"]:
            put(e["target"], "mutex", "used", e["ref"])
    for t in texts:
        scan(t, "memory")
    return list(out.values())


def _alone(low: bytes, value: str) -> bool | None:
    """True: the value stands in the file by itself. None: only as a part of something longer (192.0.2.1 in 192.0.2.10), which proves nothing. False: not there."""
    seen = False
    for raw, step in ((value.encode("utf-8", "replace"), 1), (value.encode("utf-16-le", "replace"), 2)):
        at = low.find(raw)
        for _ in range(2000):
            if at < 0:
                break
            seen = True
            before = low[at - step:at - step + 1] if at >= step else b""
            after, after2 = low[at + len(raw):at + len(raw) + 1], low[at + len(raw) + step:at + len(raw) + step + 1]
            if not (before.isalnum() or before == b"-" or after.isalnum() or after == b"-" or (after == b"." and after2.isalnum())):
                return True
            at = low.find(raw, at + 1)
    return None if seen else False


def mark_hidden(found: dict, sample) -> None:
    """in_file: is the value written in the sample as plain text (ASCII or UTF-16)? None when the sample is not at hand."""
    if sample is not None and len(sample) > 64 << 20:
        sample = None  # too large to search for every value: "not known" is honest, and the memory stays free
    sample = None if sample is None else bytes(sample)
    low = None if sample is None else sample.lower()  # host names are the same in any case
    rows = found.get("indicators", []) + found.get("urls", []) + found.get("ips", [])
    most = 400 if sample is None or len(sample) < 8 << 20 else 80
    if len(rows) > most:
        for x in rows[most:]:
            x["in_file"] = None  # searching a large file for hundreds of values takes minutes
        rows = rows[:most]
    for x in rows:
        deadline.check()
        v = x["value"]
        if sample is None:
            x["in_file"] = None
        elif "⟦" in v:
            x["in_file"] = None  # a hashed secret cannot be searched
        else:
            has = lambda s: low.find(s.lower().encode("utf-8", "replace")) >= 0 or low.find(s.lower().encode("utf-16-le", "replace")) >= 0  # noqa: E731
            host = re.sub(r":\d+$", "", v.split("://", 1)[1].split("/", 1)[0]) if "://" in v else None
            ip = re.fullmatch(r"((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?", v)
            if ip:
                host = ip[1]
                try:
                    raw = socket.inet_aton(host)  # a program can hold an address as four bytes
                    if sample.find(raw) >= 0 or sample.find(raw[::-1]) >= 0:
                        x["in_file"] = True
                        continue
                except OSError:
                    pass
            if x.get("type") == "ip" and ":" in v and not ip:
                x["in_file"] = has(v) or sample.find(socket.inet_pton(socket.AF_INET6, v)) >= 0
            elif x.get("type") == "mutex":
                x["in_file"] = has(v)
            else:
                x["in_file"] = True if "://" in v and has(v) else _alone(low, host or v.lower())  # programs build an address from a host and a path: the host decides


def from_speakeasy(rep: dict) -> dict:
    p = emulation.parse(rep)
    notes = [f"A part of the program stopped early: {x}." for x in p["ends"][:12]]
    if not p["events"]:
        notes.append("The emulator saw no notable action. Small ordinary programs end like this, and so do packed, .NET and very new ones.")
    if any(e.get("origin") for e in p["events"]):
        notes.append("The emulator called the exports of this DLL by itself, with invented arguments. What they did shows what they can do; another program has to call them first.")
    if p["truncated"]:
        notes.append("The list of events is cut; the counts are complete.")
    return _redact_tree({"how": "emulated", "engine": "Speakeasy", "arch": p["arch"], "events": p["events"], "counts": p["counts"], "runs": p["runs"], "instructions": p["instructions"],
                         "indicators": _indicators(p["events"], p["texts"]), "odd_memory": [], "files_left": [], "notes": notes, "caution": CAUTION_EMU})


def from_strace(text: str, guest: dict | None = None) -> dict:
    p = strace.parse(text, "/work" if guest else "")
    g = guest or {}
    resolvers = {str(x) for x in g.get("resolvers") or []} | {"127.0.0.1", "127.0.0.53", "::1"}
    notes = []
    if g.get("stopped"):
        notes.append(f"The program was stopped: {g['stopped']}. It may do more later.")
    code = g.get("exit_code")
    if code in (-9, 137) and not g.get("stopped"):
        notes.append("The program was killed: it used too much memory, it ended itself, or it stopped the recorder. The list below ends there.")
    elif isinstance(code, int) and code < 0 and not g.get("stopped") and "killed by" not in str(p["ended"]):
        notes.append("The recorder was stopped before the program ended. What the program did after that is missing.")
    if p["blind"]:
        notes.append(f"The program hid its memory from the recorder. In {p['blind']} call(s) the name or the address is missing.")
    if g.get("fenced") is False:
        notes.append("This computer could not switch on the filter that protects the recorder, so a program made to hide could hide actions from this list.")
    if g.get("files_cut"):
        notes.append("The list of files it left is not complete.")
    if g.get("memory_cut"):
        notes.append("The search of its memory was cut by the time limit.")
    elif g and g.get("memory_looks") == 0:
        notes.append("The program ended before its memory could be searched.")
    if p["truncated"]:
        notes.append("The list of events is cut; the counts are complete.")
    if not p["events"]:
        notes.append("No notable action was recorded.")
    started = True
    if guest:
        first = next((e for e in p["events"] if e["cat"] == "process" and e["target"] in ("", strace._clip(str(g.get("program") or "")))), None)  # the closed recorder cannot read the name in the first line
        started = bool(first and not first["failed"])
        if first:
            first["act"] = "start the sample"
            first["target"] = strace._clip(str(g.get("program") or ""))
        if not started:
            notes = ["The program did NOT start" + (f" ({first['failed']})" if first else "") + ", so nothing is known about its behaviour. It may be made for another processor or need libraries that the sandbox does not have."] + [n for n in notes if "No notable" not in n]
            if "PTRACE_TRACEME" in str(g.get("output")) and "not implemented" in str(g.get("output")):
                notes = ["The program did NOT start: Docker on this computer translates Intel programs in a way that cannot be recorded. The fault is not in the program. A Linux VM on an Intel or AMD computer can run it."]
            if g.get("output"):
                notes.append("Message: " + strace._clip(str(g["output"]), 250))
    texts = [str(m.get("text"))[:400] for m in g.get("memory") or [] if isinstance(m, dict)]
    asked = 0
    for e in p["events"]:  # a sandbox without a network shows only the question to the name server, not the name in it
        at, _, port = e["target"].rpartition(":")
        if e["cat"] == "network" and port == "53" and at.strip("[]") in resolvers:
            e["act"], asked = "try to look up a name", asked + e.get("times", 1)
    asked = asked or (guest and any(e["act"] == "read" and e["target"] == "/etc/resolv.conf" for e in p["events"]))
    if asked:
        notes.append("The program tried to look up a name on the internet. The name itself is not visible without a network; look for it in the strings and in the memory text.")
    ind = _indicators(p["events"], texts, resolvers)
    where = {str(m.get("text")): m.get("address") for m in g.get("memory") or [] if isinstance(m, dict)}
    for x in ind:
        if x["seen"] == "memory":
            x["ref"] = next((a for t, a in where.items() if x["value"] in t), None)
    return _redact_tree({"how": ("ran in the sandbox" if started else "did not start") if guest else "recorded elsewhere", "engine": "strace", "arch": None, "events": p["events"], "counts": p["counts"], "runs": [], "instructions": None, "lines": p["lines"],
                         "indicators": ind, "odd_memory": g.get("odd_memory") or [], "files_left": g.get("files_left") or [], "output": strace._clip(g.get("output") or "", 1500), "exit_code": g.get("exit_code"),
                         "notes": notes, "caution": (CAUTION_RUN if started else "The program did not start.") if guest else "Recorded with strace on another machine. MAMZO only reads the file."})


def from_wine(out: dict) -> dict:
    prog = str(out.get("program") or "")
    w = out["wine"] if isinstance(out.get("wine"), dict) else {}
    p = wine.parse(w, prog)
    rows = lambda k: [x for x in out[k] if isinstance(x, dict)] if isinstance(out.get(k), list) else []  # noqa: E731
    errors = [strace._clip(str(x), 200) for x in out["errors"][:60]] if isinstance(out.get("errors"), list) else []
    started = prog.split("\\")[-1].lower() in {str(x).split("\\")[-1].lower() for x in (w["programs"].values() if isinstance(w.get("programs"), dict) else ())} if not out.get("dll") else True
    if out.get("exit_code") == 53 and not p["events"]:  # 0xC0000135: a library is missing, so not one line of it ran
        started = False
    notes = []
    if out.get("stopped"):
        notes.append(f"The program was stopped: {strace._clip(str(out['stopped']), 60)}. It may do more later.")
    lost = sorted({m[1] for x in errors for m in [re.search(r"Library (\S+) .*not found", x)] if m})
    if lost:
        notes.append(f"It needs {', '.join(lost[:6])}, which Wine does not have, so it could not go on.")
    if any("unimplemented function" in x or "Unhandled" in x for x in errors):
        notes.append("The program was stopped by a fault: it used something that Wine does not know, or it crashed by itself.")
    if out.get("dll"):
        notes.append("This is a library. Windows only loaded it, which runs its start code; its other functions were not called.")
    if p["children"]:
        notes.append("It started: " + ", ".join(_strip(x) for x in p["children"][:8]) + ".")
    if p["truncated"]:
        notes.append("The list of events is cut.")
    if not p["events"]:
        notes.append("No notable action was recorded.")
    if not started:
        notes = ["The program did NOT start under Wine, so nothing is known about its behaviour. It may need parts of Windows that Wine does not have."] + [n for n in notes if "No notable" not in n]
    left = [{"path": strace._clip(str(x.get("path") or "")), "size": x["size"] if isinstance(x.get("size"), int) else 0, "sha256": strace._clip(str(x.get("sha256") or ""), 64), "changed": bool(x.get("changed"))} for x in rows("files_left")[:200]
            if not re.search(r"(?i)\\INetCache\\|\\INetCookies\\|\\Content\.IE5\\|\\History\\", str(x.get("path") or ""))]
    texts = [str(m.get("text"))[:400] for m in rows("memory")]
    ind = _indicators(p["events"], texts, {"127.0.0.1"})
    where = {str(m.get("text")): m.get("address") for m in rows("memory")}
    for x in ind:
        if x["seen"] == "memory":
            x["ref"] = next((a for t, a in where.items() if x["value"] in t), None)
    return _redact_tree({"how": "ran in the sandbox" if started else "did not start", "engine": "Wine", "arch": None, "events": p["events"], "counts": p["counts"], "runs": [], "instructions": None, "lines": p["calls"], "indicators": ind,
                         "odd_memory": [], "files_left": left, "output": "", "exit_code": out["exit_code"] if isinstance(out.get("exit_code"), int) else None, "notes": notes, "caution": CAUTION_WINE if started else "The program did not start."})


def _strip(path: str) -> str:
    return strace._clip(path.split("\\")[-1], 60)


def _plain(o):
    """Names from the sample can hold characters that no text file can store."""
    if isinstance(o, str):
        return o.encode("utf-8", "replace").decode("utf-8")
    if isinstance(o, list):
        return [_plain(x) for x in o]
    return {_plain(k) if isinstance(k, str) else k: _plain(v) for k, v in o.items()} if isinstance(o, dict) else o


def from_guest(mode: str, out: dict) -> dict:
    out = _plain(out)
    if mode == "emulate":
        f = from_speakeasy(out.get("speakeasy") or {})
        if out.get("problem"):
            f["notes"].insert(0, "The emulator reported a problem: " + strace._clip(str(out["problem"]), 250))
        return f
    if mode == "windows":
        return from_wine(out)
    return from_strace(base64.b64decode(out.get("strace") or "").decode("latin-1"), out)


def parse_file(kind: str, buf) -> dict:
    from app.services.evidence import EvidenceError

    if len(buf) > 60 * 1024 * 1024:
        raise EvidenceError("This recording is larger than 60 MB.")
    if kind == "strace":
        return from_strace(bytes(buf).decode("latin-1"))
    try:
        rep = _plain(json.loads(bytes(buf)))
    except (ValueError, RecursionError):
        raise EvidenceError("The JSON file is damaged.")
    if not emulation.looks_like(rep):
        raise EvidenceError("This JSON is not a Speakeasy report.")
    return from_speakeasy(rep)
