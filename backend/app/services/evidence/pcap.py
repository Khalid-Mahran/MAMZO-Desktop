"""Packet captures (.pcap and .pcapng), read offline in plain Python: HTTP exchanges, DNS names, TLS server names, conversations.

Every finding keeps the frame number, so it can be checked in Wireshark. Nothing is sent anywhere and no body is kept.
"""
import ipaddress
import re
import struct
from datetime import datetime, timezone

from app.services.static_analysis import deadline
from app.services.static_analysis.sanitize import scrub

MAX_FRAMES = 2_000_000
MAX_STREAMS = 20_000
MAX_STREAM_BYTES = 8 * 1024 * 1024  # kept per direction
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_ROWS = 500
MAX_HTTP = 20_000
MAX_NAMES = 5_000
_PCAP = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6), b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
_NG = b"\x0a\x0d\x0d\x0a"
_REQ = re.compile(rb"([A-Z]{3,10}) (\S{1,8192}) HTTP/1\.[01]\r?\n")
_RESP = re.compile(rb"HTTP/1\.[01] (\d{3})[^\r\n]{0,200}\r?\n")


def looks_like(head: bytes) -> bool:
    return head[:4] in _PCAP or head[:4] == _NG


def iso(t: float | None) -> str | None:
    if t is None:
        return None
    try:
        return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    except (OverflowError, OSError, ValueError):
        return None


def _frames(buf, state):
    """Yields (frame number, time in seconds or None, link type, bytes). `state["cut"]` tells that the file ends inside a record."""
    n = 0
    if buf[:4] in _PCAP:
        e, unit = _PCAP[bytes(buf[:4])]
        if len(buf) < 24:
            return
        link = struct.unpack_from(e + "I", buf, 20)[0] & 0xFFFF
        pos = 24
        while pos + 16 <= len(buf):
            sec, frac, cap, _ = struct.unpack_from(e + "IIII", buf, pos)
            pos += 16
            if cap > 0x4000000 or pos + cap > len(buf):
                state["cut"] = True
                return
            n += 1
            yield n, sec + frac / unit, link, buf[pos:pos + cap]
            pos += cap
        state["cut"] = pos < len(buf)
        return
    pos, e, ifs = 0, "<", []
    while pos + 12 <= len(buf):
        if buf[pos:pos + 4] == _NG:
            e = "<" if buf[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            ifs = []
        kind, size = struct.unpack_from(e + "II", buf, pos)
        if size < 12 or size % 4 or pos + size > len(buf):
            state["cut"] = True
            return
        body = pos + 8
        end = pos + size - 4
        if kind == 1 and size >= 20:
            link = struct.unpack_from(e + "H", buf, body)[0]
            unit, off, p = 1e6, 0, body + 8
            while p + 4 <= end:
                code, ln = struct.unpack_from(e + "HH", buf, p)
                if code == 0 or p + 4 + ln > end:
                    break
                if code == 9 and ln >= 1:
                    v = buf[p + 4]
                    unit = float(2 ** (v & 0x7F)) if v & 0x80 else 10.0 ** v
                elif code == 14 and ln == 8:
                    off = struct.unpack_from(e + "q", buf, p + 4)[0]
                p += 4 + ln + (-ln % 4)
            ifs.append((link, unit, off))
        elif kind == 6 and size >= 32:
            i, hi, lo, cap, _ = struct.unpack_from(e + "IIIII", buf, body)
            n += 1
            if i < len(ifs) and body + 20 + cap <= end:
                link, unit, off = ifs[i]
                yield n, ((hi << 32) | lo) / unit + off, link, buf[body + 20:body + 20 + cap]
        elif kind == 3 and size >= 16:
            n += 1
            if ifs:
                full = struct.unpack_from(e + "I", buf, body)[0]
                yield n, None, ifs[0][0], buf[body + 4:min(end, body + 4 + full)]
        pos += size
    state["cut"] = pos < len(buf)


def _ppp(d: bytes):
    if d[:2] == b"\xff\x03":
        d = d[2:]
    if d[:1] in (b"\x21", b"\x57"):
        return d[1:]
    return d[2:] if d[:2] in (b"\x00\x21", b"\x00\x57") else None


_LINKS = {0, 1, 9, 12, 14, 50, 101, 108, 113, 228, 229, 276}


def _ip(link: int, d: bytes):
    """The IP packet inside a link-layer frame, or None."""
    if link == 1:
        if len(d) < 14:
            return None
        t, p = int.from_bytes(d[12:14], "big"), 14
        while t in (0x8100, 0x88A8, 0x9100) and len(d) >= p + 4:
            t, p = int.from_bytes(d[p + 2:p + 4], "big"), p + 4
        if t == 0x8864 and len(d) >= p + 8:  # PPPoE
            return _ppp(d[p + 6:])
        return d[p:] if t in (0x0800, 0x86DD) else None
    if link in (9, 50):
        return _ppp(d)
    if link in (0, 108):
        return d[4:]
    if link == 113:
        return d[16:] if d[14:16] in (b"\x08\x00", b"\x86\xdd") else None
    if link == 276:
        return d[20:] if d[:2] in (b"\x08\x00", b"\x86\xdd") else None
    if link in (12, 14, 101, 228, 229):
        return d
    return None


def _transport(p: bytes):
    """(protocol, source, destination, payload) or None. Fragments are not joined."""
    if not p:
        return None
    if p[0] >> 4 == 4:
        h = (p[0] & 15) * 4
        if len(p) < 20 or h < 20:
            return None
        total = int.from_bytes(p[2:4], "big") or len(p)  # 0 = segmentation offload
        if int.from_bytes(p[6:8], "big") & 0x3FFF:
            return "fragment", None, None, b""
        return p[9], str(ipaddress.IPv4Address(p[12:16])), str(ipaddress.IPv4Address(p[16:20])), p[h:total]
    if p[0] >> 4 == 6 and len(p) >= 40:
        nxt, pos = p[6], 40
        end = 40 + int.from_bytes(p[4:6], "big") if p[4:6] != b"\0\0" else len(p)
        while nxt in (0, 43, 60) and pos + 8 <= len(p):
            nxt, pos = p[pos], pos + (p[pos + 1] + 1) * 8
        if nxt == 44:
            return "fragment", None, None, b""
        return nxt, str(ipaddress.IPv6Address(p[8:24])), str(ipaddress.IPv6Address(p[24:40])), p[pos:end]
    return None


class _Side:
    """One direction of a TCP connection: segments by sequence number."""
    __slots__ = ("base", "segs", "size", "cut", "fin", "low")

    def __init__(self):
        self.base, self.segs, self.size, self.cut, self.fin, self.low = None, [], 0, False, False, 0

    def join(self):
        """Bytes in order plus [(offset, frame, time)]. Stops at the first hole (a lost packet)."""
        out, marks = bytearray(), []
        for rel, frame, t, data in sorted(self.segs, key=lambda s: (s[0], s[1])):
            rel -= self.low  # segments from before the first one we saw have negative places
            if rel > len(out):
                return bytes(out), marks, True
            new = data[len(out) - rel:]
            if new:
                marks.append((len(out), frame, t))
                out += new
        return bytes(out), marks, self.cut


def _at(marks, off):
    lo, hi = 0, len(marks)
    while lo < hi:
        mid = (lo + hi) // 2
        if marks[mid][0] <= off:
            lo = mid + 1
        else:
            hi = mid
    return marks[lo - 1][1:] if lo else (None, None)


def _headers(data: bytes, pos: int):
    """`pos` is just after the first line. The search starts at that line's own end, so a message without headers is seen."""
    ends = [(i, n) for i, n in ((data.find(b"\r\n\r\n", pos - 2, pos + 65536), 4), (data.find(b"\n\n", pos - 1, pos + 65536), 2)) if i >= 0]
    if not ends:
        return None, None
    i, n = min(ends)
    h = {}
    for line in data[pos:max(pos, i)].split(b"\n")[:200]:
        k, sep, v = line.partition(b":")
        if sep:
            h.setdefault(k.strip().lower(), v.strip())
    return h, i + n


def _body_end(data: bytes, pos: int, h: dict, to_close: bool):
    """(end of body, body size or None when it is not fully in the capture). The end is past the data when the rest is missing."""
    if b"chunked" in h.get(b"transfer-encoding", b"").lower():
        size = 0
        while True:
            nl = data.find(b"\n", pos, pos + 200)
            try:
                n = int(data[pos:nl].split(b";")[0].strip(), 16) if nl >= 0 else -1
            except ValueError:
                n = -1
            if n < 0:
                return len(data), None
            pos = nl + 1
            if n == 0:
                while True:  # trailers
                    nl = data.find(b"\n", pos)
                    if nl < 0:
                        return len(data), size
                    line, pos = data[pos:nl].strip(), nl + 1
                    if not line:
                        return pos, size
            size += n
            pos += n
            if pos > len(data):
                return pos, None
            pos += 2 if data[pos:pos + 2] == b"\r\n" else 1
    cl = h.get(b"content-length")
    if cl is not None and cl.isdigit() and len(cl) < 13:
        n = int(cl)
        return pos + n, n if pos + n <= len(data) else None
    return (len(data), len(data) - pos) if to_close else (pos, 0)


def _text(b: bytes, limit: int) -> str:
    t = scrub(b.decode("latin-1"))
    return t if len(t) <= limit else t[:limit - 1] + "…"


def _url(host: bytes, uri: bytes, server) -> str:
    """Full address with secrets hashed. The host must be there when the text is checked: a webhook is recognised by host and path."""
    if re.match(rb"(?i)[a-z][a-z0-9+.-]*://", uri):
        return _text(uri, 500)  # request to a proxy: the line already holds the whole address
    return _text(b"http://" + (host or _ep(server).encode()) + (uri if uri[:1] == b"/" else b"/" + uri), 500)


def _requests(side, server, room: int):
    data, marks, gap = side.join()
    pos, out = 0, []
    while pos < len(data) and len(out) < room:
        if len(out) % 1000 == 0:
            deadline.check()
        m = _REQ.match(data, pos)
        if not m:
            break
        h, body = _headers(data, m.end())
        if h is None:
            break
        tunnel = m.group(1) == b"CONNECT"
        end, size = (body, 0) if tunnel else _body_end(data, body, h, False)
        f, t = _at(marks, pos)
        lf, lt = _at(marks, max(pos, min(end, len(data)) - 1))
        host = h.get(b"host", b"")
        out.append({"method": m.group(1).decode(), "url": _url(host, m.group(2), server) if not tunnel else _text(m.group(2), 300), "host": _text(host, 200),
                    "user_agent": _text(h.get(b"user-agent", b""), 200), "body_bytes": size, "frame": f, "last_frame": lf, "t": t, "tl": lt})
        pos = end
        if tunnel and not data.startswith(b"CONNECT ", pos):  # a proxy that asked for a password gets a second CONNECT
            break
    return out, gap


def _responses(side, requests, late):
    """The answers in order, each as (number of its request, answer), whether packets are missing, and whether something that is not HTTP follows.
    `late`: the capture began in the middle of the connection, so the first answers can belong to requests that are not in it."""
    data, marks, gap = side.join()
    pos, out, k, n = 0, [], 0, 0
    while pos < len(data) and k < len(requests):
        n += 1
        if n % 200 == 0:
            deadline.check()
        m = _RESP.match(data, pos)
        if not m:
            break
        h, body = _headers(data, m.end())
        if h is None:
            break
        code = int(m.group(1))
        if 100 <= code < 200 and code != 101:
            pos = body  # interim answer, the real one follows
            continue
        f, t = _at(marks, pos)
        early = late and k == 0 and f is not None and f < requests[0]["frame"]
        method = "GET" if early else requests[k]["method"]
        whole = method == "HEAD" or code in (101, 204, 304) or method == "CONNECT" and code < 300
        closing = b"content-length" not in h and b"chunked" not in h.get(b"transfer-encoding", b"").lower()
        end, size = (body, 0) if whole else _body_end(data, body, h, True)
        if not whole and closing and (gap or not side.fin):
            size = None  # the body ends when the connection closes, and that is not in the capture
        lf, _ = _at(marks, max(pos, min(end, len(data)) - 1))
        if not early:
            out.append((k, {"status": code, "frame": f, "last_frame": lf, "t": t, "content_type": _text(h.get(b"content-type", b""), 100), "body_bytes": size}))
            k += 1
        pos = end
        if code == 101 or method == "CONNECT" and code < 300:
            break
    rest, begun = pos < len(data) and k < len(requests), data[pos:pos + 5] == b"HTTP/"
    return dict(out), gap or rest and (late or begun), rest and not begun


def _sni(data: bytes) -> str | None:
    """Server name from a TLS ClientHello, which may be split over several records."""
    try:
        if data[0] == 22 and data[5] == 1:
            need, joined, p = 9 + int.from_bytes(data[6:9], "big"), bytearray(data[:5]), 0
            while p + 5 <= len(data) and data[p] == 22 and len(joined) < need:
                n = int.from_bytes(data[p + 3:p + 5], "big")
                joined += data[p + 5:p + 5 + n]
                p += 5 + n
            data = bytes(joined)
        if data[0] != 22 or data[5] != 1:
            return None
        p = 43
        p += 1 + data[p]
        p += 2 + int.from_bytes(data[p:p + 2], "big")
        p += 1 + data[p]
        end = p + 2 + int.from_bytes(data[p:p + 2], "big")
        p += 2
        while p + 4 <= min(end, len(data)):
            t, n = int.from_bytes(data[p:p + 2], "big"), int.from_bytes(data[p + 2:p + 4], "big")
            if t == 0:
                ln = int.from_bytes(data[p + 7:p + 9], "big")
                return _text(data[p + 9:p + 9 + ln], 253) or None
            p += 4 + n
    except IndexError:
        pass
    return None


def _dns(d: bytes):
    """(is response, name, type, [addresses]) of a DNS message with one question."""
    def name(p):
        out, jumps, after = [], 0, None
        while True:
            n = d[p]
            if n >= 0xC0:
                after = after or p + 2
                p = int.from_bytes(d[p:p + 2], "big") & 0x3FFF
                jumps += 1
                if jumps > 20:
                    raise ValueError
                continue
            if n > 63:
                raise ValueError
            p += 1
            if n == 0:
                return b".".join(out), after or p
            out.append(d[p:p + n])
            p += n
            if len(out) > 127:
                raise ValueError

    try:
        flags, qd, an = struct.unpack_from(">HHH", d, 2)
        if qd != 1 or an > 200:
            return None
        q, p = name(12)
        qt = int.from_bytes(d[p:p + 2], "big")
        p += 4
        ips = []
        for _ in range(an):
            _, p = name(p)
            t, _, _, ln = struct.unpack_from(">HHIH", d, p)
            p += 10
            if t == 1 and ln == 4:
                ips.append(str(ipaddress.IPv4Address(d[p:p + 4])))
            elif t == 28 and ln == 16:
                ips.append(str(ipaddress.IPv6Address(d[p:p + 16])))
            p += ln
        return bool(flags & 0x8000), _text(q, 253), {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 65: "HTTPS"}.get(qt, str(qt)), ips
    except (IndexError, ValueError, struct.error):
        return None


def parse(buf, opts: dict) -> dict:
    streams, order, live, dns, udp = [], {}, {}, {}, {}
    frames = other = fragments = total = 0
    state, unknown, dns_tcp = {"cut": False}, {}, []

    def dns_seen(r, frame, t):
        if len(dns) < MAX_NAMES or (r[1], r[2]) in dns:
            e = dns.setdefault((r[1], r[2]), {"name": r[1], "type": r[2], "queries": 0, "first_frame": frame, "time_utc": iso(t), "answers": []})
            e["queries"] += not r[0]
            e["answers"] = sorted(set(e["answers"]) | set(r[3]))[:20]
            return True
        return False
    first = last = None
    notes = []
    for frame, t, link, raw in _frames(buf, state):
        if frame > MAX_FRAMES:
            notes.append(f"Only the first {MAX_FRAMES} frames were read.")
            break
        if frame % 2000 == 0:
            deadline.check()
        frames = frame
        if t is not None:
            first = t if first is None else min(first, t)
            last = t if last is None else max(last, t)
        ip = _ip(link, raw)
        tr = _transport(ip) if ip else None
        if tr is None:
            other += 1
            if link not in _LINKS:
                unknown[link] = unknown.get(link, 0) + 1
            continue
        proto, src, dst, seg = tr
        if proto == "fragment":
            fragments += 1
            continue
        if proto == 17 and len(seg) >= 8:
            sp, dp = struct.unpack_from(">HH", seg)
            if 53 in (sp, dp):
                r = _dns(bytes(seg[8:]))
                if r and dns_seen(r, frame, t):
                    continue
            a, b = (src, sp), (dst, dp)
            back = (b, a) in udp
            k = (b, a) if back else (a, b)
            if k in udp or len(udp) < MAX_STREAMS:
                e = udp.setdefault(k, {"t": t, "packets": 0, "bytes": 0, "answered": False})
                e["packets"] += 1
                e["bytes"] += len(seg) - 8
                e["answered"] |= back
            continue
        if proto != 6 or len(seg) < 20:
            continue
        sp, dp, seq = struct.unpack_from(">HHI", seg)
        hl, flags = (seg[12] >> 4) * 4, seg[13]
        a, b = (src, sp), (dst, dp)
        key = (a, b) if a <= b else (b, a)
        s = live.get(key)
        syn = flags & 2
        if s is None or (syn and not flags & 16 and s["sides"].get(a) and s["sides"][a].base not in (None, (seq + 1) & 0xFFFFFFFF)):
            if len(streams) >= MAX_STREAMS:
                if not any("connections" in n for n in notes):
                    notes.append(f"Only the first {MAX_STREAMS} TCP connections were read.")
                continue
            client = b if syn and flags & 16 else a
            if not syn and sp < 1024 <= dp:
                client = b  # capture started in the middle: the low port is the server
            s = live[key] = {"id": len(streams), "client": client, "server": b if client == a else a, "sides": {a: _Side(), b: _Side()},
                             "packets": 0, "bytes": 0, "frame": frame, "t0": t, "t1": t}
            streams.append(s)
        s["packets"] += 1
        s["t1"] = t
        if syn:
            s["syn"] = True
        if a == s["server"] and not flags & 4:
            s["up"] = True  # the server answered with something else than a refusal
        elif a == s["server"]:
            s["refused"] = True
        side = s["sides"][a]
        side.fin |= bool(flags & 1)
        data = bytes(seg[hl:]) if 20 <= hl <= len(seg) else b""
        if side.base is None:
            side.base = (seq + 1) & 0xFFFFFFFF if syn else seq
        s["bytes"] += len(data)
        if data:
            rel = (seq + (1 if syn else 0) - side.base) & 0xFFFFFFFF
            if rel > 0x7FFFFFFF:
                if side.segs and not (rel == 0xFFFFFFFF and len(data) <= 1):
                    shift = 0x100000000 - rel
                    if shift + side.low < 1 << 20:  # an earlier segment arrived late, before the first one we saw
                        rel = side.low = -(0x100000000 - rel)
                    else:
                        continue
                else:
                    continue  # keep-alive probe
            if side.size + len(data) > MAX_STREAM_BYTES or total + len(data) > MAX_TOTAL_BYTES:
                side.cut = True
                continue
            side.size += len(data)
            total += len(data)
            side.segs.append((rel, frame, t, data))
    if not frames:
        from app.services.evidence import EvidenceError
        raise EvidenceError("The capture holds no readable packets.")
    http, tls, convs, holes, lost = [], [], {}, 0, 0
    for s in streams:
        deadline.check()
        c, v = s["sides"][s["client"]], s["sides"][s["server"]]
        room = MAX_HTTP - len(http)
        reqs, gap = _requests(c, s["server"], room)
        if not reqs and v.segs:  # the direction was guessed wrong
            r2, g2 = _requests(v, s["client"], room)
            if r2:
                reqs, gap, c, v = r2, g2, v, c
                s["client"], s["server"] = s["server"], s["client"]
        if reqs:
            holes += gap
            resps, unsure, other_talk = _responses(v, reqs, not s.get("syn"))
            for i, r in enumerate(reqs):
                a = resps.get(i)
                lost += bool(unsure and not a)
                http.append({"stream": s["id"], "client": _ep(s["client"]), "server": _ep(s["server"]), "method": r["method"], "host": r["host"], "url": r["url"],
                             "user_agent": r["user_agent"], "request_utc": iso(r["t"]), "request_frame": r["frame"], "request_last_frame": r["last_frame"], "request_body_bytes": r["body_bytes"],
                             "status": a and a["status"], "response_utc": a and iso(a["t"]), "response_frame": a and a["frame"], "response_last_frame": a and a["last_frame"],
                             "response_type": a and a["content_type"], "response_body_bytes": a and a["body_bytes"], "answer": "yes" if a else "other" if other_talk and not unsure else "unknown" if unsure or not v.segs and v.base is None else "none",
                             "seconds": round(a["t"] - r["t"], 3) if a and a["t"] is not None and r["t"] is not None else None, "_t": r["t"] or 0})
        elif 53 in (s["client"][1], s["server"][1]):  # DNS over TCP: every message has its length in front
            for side in (c, v):
                data, marks, _ = side.join()
                p = 0
                while p + 2 <= len(data):
                    n = int.from_bytes(data[p:p + 2], "big")
                    r = _dns(data[p + 2:p + 2 + n]) if p + 2 + n <= len(data) else None
                    if not r:
                        break
                    dns_seen(r, *_at(marks, p))
                    p += 2 + n
        else:
            name = _sni(c.join()[0][:65536])
            if name:
                tls.append({"stream": s["id"], "server": _ep(s["server"]), "server_name": name, "time_utc": iso(s["t0"]), "first_frame": s["frame"]})
        k = (s["client"][0], s["server"])
        e = convs.setdefault(k, {"client": k[0], "server": k[1][0], "port": k[1][1], "connections": 0, "packets": 0, "payload_bytes": 0, "_t": []})
        e["connections"] += 1
        e["answered"] = e.get("answered", False) or bool(s.get("up"))
        e["refused"] = e.get("refused", False) or bool(s.get("refused"))
        e["packets"] += s["packets"]
        e["payload_bytes"] += s["bytes"]
        if s["t0"] is not None:
            e["_t"].append(s["t0"])
    http.sort(key=lambda r: (r.pop("_t"), r["request_frame"] or 0))
    for (a, b), u in udp.items():
        e = convs.setdefault((a[0], b, "UDP"), {"client": a[0], "server": b[0], "port": b[1], "proto": "UDP", "connections": 0, "packets": 0, "payload_bytes": 0, "answered": False, "_t": []})
        e["connections"] += 1
        e["packets"] += u["packets"]
        e["payload_bytes"] += u["bytes"]
        e["answered"] |= u["answered"]
        if u["t"] is not None:
            e["_t"].append(u["t"])
    rows = sorted(convs.values(), key=lambda e: (-e["connections"], -e["payload_bytes"]))
    for e in rows:
        e["repeats"] = _repeat(sorted(e.pop("_t")))
    by_ip = {}
    for d in dns.values():
        for a in d["answers"]:
            by_ip.setdefault(a, d["name"])
    for e in rows:
        e["name"] = by_ip.get(e["server"])
    if state["cut"]:
        notes.append("The capture file is cut: it ends in the middle of a record. What came after that is missing.")
    for k, n in sorted(unknown.items()):
        notes.append(f"{n} packet(s) use a link type this reader does not know ({k}), so nothing was read from them.")
    if lost:
        notes.append(f"{lost} HTTP request(s) have no answer listed because packets are missing; that does not mean the server was silent.")
    if fragments:
        notes.append(f"{fragments} fragmented IP packets were not joined.")
    if holes:
        notes.append(f"{holes} HTTP connection(s) have missing packets or were too long; exchanges after the hole are not listed.")
    if len(http) >= MAX_HTTP:
        notes.append(f"Reading stopped at {MAX_HTTP} HTTP requests; the capture holds more.")
    if len(dns) >= MAX_NAMES:
        notes.append(f"Only the first {MAX_NAMES} DNS names were kept.")
    if len(http) > MAX_ROWS:
        notes.append(f"{len(http)} HTTP exchanges found, the first {MAX_ROWS} are listed.")
    return {
        "frames": frames, "first_packet_utc": iso(first), "last_packet_utc": iso(last), "tcp_connections": len(streams), "non_ip_frames": other,
        "http_total": len(http), "http_answered": sum(1 for r in http if r["status"] is not None), "http_posts": sum(1 for r in http if r["method"] == "POST"),
        "http": http[:MAX_ROWS], "dns": list(dns.values())[:MAX_ROWS], "tls": tls[:MAX_ROWS], "conversations": rows[:200], "notes": notes,
        "caution": "A capture shows which machine talked to which server. It does not say which program did it, and an HTTP status does not say what was stolen. "
                   "HTTP inside TLS is not readable here.",
    }


def _ep(x) -> str:
    return f"[{x[0]}]:{x[1]}" if ":" in x[0] else f"{x[0]}:{x[1]}"


def _repeat(ts: list):
    """Regular repeated connections to one server: median gap and how far the gaps spread around it."""
    if len(ts) < 5:
        return None
    gaps = sorted(b - a for a, b in zip(ts, ts[1:]))
    med = gaps[len(gaps) // 2]
    if med < 1:
        return None
    dev = sorted(abs(g - med) for g in gaps)[len(gaps) // 2]
    return {"median_seconds": round(med, 1), "spread_seconds": round(dev, 1), "regular": dev <= 0.2 * med}


def to_everybody(address: str) -> bool:
    """Broadcast and multicast (DHCP, mDNS, SSDP, NetBIOS): shown as conversations, never as indicators."""
    try:
        a = ipaddress.ip_address(address)
    except ValueError:
        return False
    return a.is_multicast or a.is_unspecified or address == "255.255.255.255" or (a.version == 4 and a.is_private and address.endswith(".255"))
