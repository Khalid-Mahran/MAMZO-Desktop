"""Go programs keep all their texts in one long block without separators, so the end of an address runs into the next text.
The real length stands beside the address of the text: in a (pointer, length) pair in the data, or in the instructions that load it."""
import re
import struct

MARK = b"\xff Go buildinf:"
_LEA = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
_LEN = re.compile(rb"\xb8(....)|[\xb9-\xbf](....)|\x48\xc7\x44\x24.(....)|\x48\xc7.\x08(....)", re.S)


def is_go(data) -> bool:
    return data.find(MARK) >= 0


def lengths(data, spots: list, maps: list, bits: int, x64: bool) -> dict:
    """file offset of a text -> its length, for those that can be told. `maps`: [(address, file offset, size)] of the loaded parts."""
    va_of = {}
    for off in spots:
        for va, at, size in maps:
            if at <= off < at + size:
                va_of[off] = va + off - at
                break
    out = {}
    width, form = (8, "<Q") if bits == 64 else (4, "<I")
    for off, va in va_of.items():
        key, at = struct.pack(form, va), -1
        for _ in range(200):
            at = data.find(key, at + 1)
            if at < 0:
                break
            n = int.from_bytes(data[at + width:at + 2 * width], "little")
            if 4 <= n <= 2000:
                out[off] = n
                break
    todo = {va: off for off, va in va_of.items() if off not in out}
    if x64 and todo:
        for base, at, size in maps:
            code = bytes(data[at:at + min(size, 64 << 20)])
            for m in _LEA.finditer(code):
                p = m.start()
                off = todo.get(base + p + 7 + int.from_bytes(code[p + 3:p + 7], "little", signed=True))
                if off is None or off in out:
                    continue
                k = _LEN.search(code, p + 7, p + 40)
                n = int.from_bytes(next(x for x in k.groups() if x), "little") if k else 0
                if 4 <= n <= 2000:
                    out[off] = n
    return out


def true_urls(data, urls: list, maps: list, bits: int, x64: bool) -> tuple[list, set]:
    """(the addresses with their real end, those whose end is not known)."""
    at = {}
    for u in urls[:200]:
        i = data.find(u.encode("latin-1", "replace"))
        if i >= 0:
            at[u] = i
    known = lengths(data, list(at.values()), maps, bits, x64)
    out, unsure = [], set()
    for u in urls:
        n = known.get(at.get(u))
        if n is not None and n < len(u):
            u = u[:n]
        elif n is None and u in at:
            if u.startswith("http://chunked") or re.match(r"https?://(?:go\.dev|golang\.org)/", u):
                continue  # from the library of Go itself
            unsure.add(u)
        if u.split("://", 1)[-1] and len(u) > 10 and u not in out:
            out.append(u)
    return out, unsure & set(out)
