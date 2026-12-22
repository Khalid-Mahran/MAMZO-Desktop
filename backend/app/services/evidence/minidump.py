"""Windows process dumps (MDMP, made by ProcDump or Task Manager): PID, modules, and text or programs found in memory with their address."""
import re
import struct
from bisect import bisect_right
from datetime import datetime, timezone

from app.services.static_analysis import deadline
from app.services.static_analysis.sanitize import scrub
from app.services.static_analysis.strings_iocs import _boring_ip, _boring_url, _trim, _valid_ip

MAX_REGIONS = 500_000
MAX_VALUES = 200
CHUNK = 16 * 1024 * 1024
OVERLAP = 4096
_URL_A = re.compile(rb"https?://[\x21\x23-\x26\x28-\x3b\x3d\x3f-\x5b\x5d-\x7e]{4,300}", re.I)
_URL_W = re.compile(rb"h\0t\0t\0p\0(?:s\0)?:\0/\0/\0(?:[\x21\x23-\x26\x28-\x3b\x3d\x3f-\x5b\x5d-\x7e]\0){4,300}", re.I)
_IP_A = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])")
_ARCH = {0: "x86", 5: "ARM", 9: "x64", 12: "ARM64"}


def looks_like(head: bytes) -> bool:
    return head[:4] == b"MDMP"


class _Regions:
    def __init__(self, items, size):
        self.items = sorted((off, va, n) for off, va, n in items if n and off + n <= size)
        self.starts = [x[0] for x in self.items]
        self.bytes = sum(x[2] for x in self.items)

    def va(self, off, length=1):
        """(process address of a file offset, how many of `length` bytes follow it without a jump in addresses)."""
        i = bisect_right(self.starts, off) - 1
        if i < 0 or off >= self.items[i][0] + self.items[i][2]:
            return None, 0
        o, va, n = self.items[i]
        at, got = va + off - o, o + n - off
        while got < length and i + 1 < len(self.items):
            i += 1
            o2, va2, n2 = self.items[i]
            if o2 != o + n or va2 != va + n:
                break
            o, va, n = o2, va2, n2
            got += n2
        return at, min(got, length)


def _runs(regions):
    """File ranges that hold memory, joined where they touch."""
    out = []
    for o, _, n in regions.items:
        if out and out[-1][1] >= o:
            out[-1][1] = max(out[-1][1], o + n)
        else:
            out.append([o, o + n])
    return out


def _search(buf, runs, patterns):
    """Yields (pattern index, file offset, bytes)."""
    for a, b in runs:
        pos = a
        while pos < b:
            deadline.check()
            end = min(b, pos + CHUNK)
            part = bytes(buf[max(a, pos - 1):min(b, end + OVERLAP)])
            base = max(a, pos - 1)
            for i, rx in enumerate(patterns):
                for m in rx.finditer(part):
                    off = base + m.start()
                    if pos <= off < end:
                        yield i, off, m.group()
            pos = end


def _wide(buf, rva):
    try:
        n = struct.unpack_from("<I", buf, rva)[0]
        return bytes(buf[rva + 4:rva + 4 + min(n, 2048)]).decode("utf-16-le", "replace")
    except struct.error:
        return ""


def _hex(v) -> str:
    return f"0x{v:x}"


def _pe_at(head: bytes):
    """Facts from a PE header that sits in memory, or None."""
    if head[:2] != b"MZ" or len(head) < 64:
        return None
    lfa = int.from_bytes(head[60:64], "little")
    if not 64 <= lfa <= 1024 or head[lfa:lfa + 4] != b"PE\0\0" or len(head) < lfa + 96:
        return None
    mach, nsec, stamp = struct.unpack_from("<HHI", head, lfa + 4)
    opt = lfa + 24
    if mach not in (0x14C, 0x8664, 0xAA64, 0x1C0, 0x1C4) or not 1 <= nsec <= 96 or head[opt:opt + 2] not in (b"\x0b\x01", b"\x0b\x02"):
        return None
    return {"timestamp": stamp, "image_size": struct.unpack_from("<I", head, opt + 56)[0], "sections": nsec,
            "dll": bool(struct.unpack_from("<H", head, lfa + 22)[0] & 0x2000)}


def parse(buf, opts: dict) -> dict:
    from app.services.evidence import EvidenceError

    if len(buf) < 32:
        raise EvidenceError("The dump is cut short.")
    _, _, count, dir_rva, _, stamp = struct.unpack_from("<IIIIII", buf, 0)
    if count > 4096 or dir_rva + count * 12 > len(buf):
        raise EvidenceError("The dump directory is damaged or the file is cut short.")
    st = {}
    for i in range(count):
        t, size, rva = struct.unpack_from("<III", buf, dir_rva + i * 12)
        if t and rva + size <= len(buf):
            st.setdefault(t, (rva, size))
    pid, created, arch, modules, regs, notes, lost = None, None, None, [], [], [], 0
    try:
        if 15 in st and st[15][1] >= 12:
            _, flags, p = struct.unpack_from("<III", buf, st[15][0])
            pid = p if flags & 1 else None
            if flags & 2 and st[15][1] >= 16:
                created = struct.unpack_from("<I", buf, st[15][0] + 12)[0] or None
        if 7 in st:
            arch = _ARCH.get(struct.unpack_from("<H", buf, st[7][0])[0], "unknown")
        if 4 in st:
            r, size = st[4]
            n = min(struct.unpack_from("<I", buf, r)[0], (size - 4) // 108, 5000)
            for i in range(n):
                base, img, _, ts, name = struct.unpack_from("<QIIII", buf, r + 4 + i * 108)
                modules.append({"base": base, "size": img, "timestamp": ts, "path": scrub(_wide(buf, name))[:400]})
        if 9 in st:
            r, size = st[9]
            n, off = struct.unpack_from("<QQ", buf, r)
            if n > MAX_REGIONS or 16 + n * 16 > size:
                raise EvidenceError("The memory list of the dump is damaged.")
            for i in range(n):
                va, ln = struct.unpack_from("<QQ", buf, r + 16 + i * 16)
                lost += off + ln > len(buf)
                regs.append((off, va, ln))
                off += ln
        elif 5 in st:
            r, size = st[5]
            n = struct.unpack_from("<I", buf, r)[0]
            if n > MAX_REGIONS or 4 + n * 16 > size:
                raise EvidenceError("The memory list of the dump is damaged.")
            for i in range(n):
                va, ln, off = struct.unpack_from("<QII", buf, r + 4 + i * 16)
                lost += off + ln > len(buf)
                regs.append((off, va, ln))
            notes.append("This is a small dump: it holds only part of the memory. Use procdump -ma for a full one.")
    except struct.error:
        raise EvidenceError("The dump is damaged.")
    R = _Regions(regs, len(buf))
    if not R.items:
        raise EvidenceError("The dump holds no memory. Record it again with procdump -ma.")
    if lost:
        notes.append(f"{lost} memory region(s) lie outside the file (the dump is cut short) and were not read.")
    want_pid = opts.get("pid")
    if want_pid and pid and int(want_pid) != pid:
        notes.append(f"PID MISMATCH: the dump is from PID {pid}, you gave {want_pid}. It may be another process.")

    marker = (opts.get("marker") or "").strip()
    pats = [_URL_A, _URL_W, _IP_A, re.compile(rb"MZ")]
    if marker:
        pats += [re.compile(re.escape(marker.encode("utf-8"))), re.compile(re.escape(marker.encode("utf-16-le")))]
    urls, ips, images, marks, seen_img = {}, {}, [], [], 0
    bases = {m["base"] for m in modules}
    spans = sorted((m["base"], m["base"] + m["size"]) for m in modules)
    for i, off, raw in _search(buf, _runs(R), pats):
        if i == 3:
            va, _ = R.va(off)
            if va is None or va & 0xFFF or va in bases:  # images start on a page; listed modules are not news
                continue
            pe = _pe_at(bytes(buf[off:off + 2048]))
            if pe:
                k = bisect_right(spans, (va, 1 << 65)) - 1
                if k >= 0 and spans[k][0] <= va < spans[k][1]:
                    continue  # part of a loaded module, for example a program stored in its resources
                seen_img += 1
                if len(images) < 50:
                    images.append({"address": _hex(va), **pe})
            continue
        va, usable = R.va(off, len(raw))
        if va is None or (usable < len(raw) and i in (2, 4, 5)):  # half of it belongs to another part of memory
            continue
        raw = raw[:usable]
        if i >= 4:
            if len(marks) < 50:
                marks.append({"address": _hex(va), "encoding": "UTF-16LE" if i == 5 else "ASCII/UTF-8"})
            continue
        text = raw.decode("utf-16-le" if i == 1 else "latin-1", "replace")
        if i < 2 and len(text) < 12:
            continue
        if i == 2:
            ip = text.split(":")[0]
            if not _valid_ip(ip) or _boring_ip(ip):
                continue
            box = ips
        else:
            text = scrub(_trim(text))
            if _boring_url(text):
                continue
            box = urls
        if text in box:
            box[text]["count"] += 1
        elif len(box) < 5000:
            box[text] = {"value": text, "address": _hex(va), "encoding": "UTF-16LE" if i == 1 else "ASCII", "count": 1}
    if not modules:
        notes.append("The dump has no module list, so program images in memory cannot be compared with it.")
    for name, box in (("URLs", urls), ("IP-like values", ips)):
        if len(box) > MAX_VALUES:
            notes.append(f"{len(box)} different {name} were found, the first {MAX_VALUES} are listed.")
    out_of = lambda ts: datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None
    return {
        "pid": pid, "architecture": arch, "dump_time_utc": out_of(stamp), "process_started_utc": out_of(created),
        "memory_regions": len(R.items), "memory_bytes": R.bytes, "module_count": len(modules),
        "main_module": modules[0]["path"] if modules else None,
        "modules": [{**m, "base": _hex(m["base"])} for m in modules[:300]],
        "marker": {"text": scrub(marker)[:200], "found": bool(marks), "hits": marks} if marker else None,
        "urls": list(urls.values())[:MAX_VALUES], "ips": list(ips.values())[:MAX_VALUES],
        "unlisted_images": images, "unlisted_images_total": seen_img,
        "notes": notes,
        "caution": "Memory holds text the program never used, and text from Windows itself: a URL here is a lead, not a contact. A program image that is not in the module list "
                   "can be injected or unpacked code, but some normal software does this too. Addresses are valid for this run only. A dump can hold passwords: only the values listed here are kept.",
    }
