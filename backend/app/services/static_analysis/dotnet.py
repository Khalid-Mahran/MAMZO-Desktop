"""The Windows functions that a .NET program declares with DllImport (P/Invoke). They stand in its metadata tables, not in the import table.

Only the tables up to ImplMap are measured; nothing of the byte code is read. Layout: ECMA-335, partition II.24.
"""
import struct

import pefile

_CODED = {  # name -> (bits of the tag, tables it can point to)
    "TypeDefOrRef": (2, (2, 1, 27)), "HasConstant": (2, (4, 8, 23)), "HasCustomAttribute": (5, (6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)),
    "HasFieldMarshal": (1, (4, 8)), "HasDeclSecurity": (2, (2, 6, 32)), "MemberRefParent": (3, (2, 1, 26, 6, 27)), "HasSemantics": (1, (20, 23)), "MethodDefOrRef": (1, (6, 10)),
    "MemberForwarded": (1, (4, 6)), "CustomAttributeType": (3, (6, 10)), "ResolutionScope": (2, (0, 26, 35, 1)),
}
# Columns of each table: a number = bytes, S/G/B = index into the strings, GUIDs or blobs, "#n" = row of table n, a name = coded index.
_ROWS = {0: (2, "S", "G", "G", "G"), 1: ("ResolutionScope", "S", "S"), 2: (4, "S", "S", "TypeDefOrRef", "#4", "#6"), 3: ("#4",), 4: (2, "S", "B"), 5: ("#6",), 6: (4, 2, 2, "S", "B", "#8"), 7: ("#8",), 8: (2, 2, "S"),
         9: ("#2", "TypeDefOrRef"), 10: ("MemberRefParent", "S", "B"), 11: (2, "HasConstant", "B"), 12: ("HasCustomAttribute", "CustomAttributeType", "B"), 13: ("HasFieldMarshal", "B"), 14: (2, "HasDeclSecurity", "B"),
         15: (2, 4, "#2"), 16: (4, "#4"), 17: ("B",), 18: ("#2", "#20"), 19: ("#20",), 20: (2, "S", "TypeDefOrRef"), 21: ("#2", "#23"), 22: ("#23",), 23: (2, "S", "B"), 24: (2, "#6", "HasSemantics"),
         25: ("#2", "MethodDefOrRef", "MethodDefOrRef"), 26: ("S",), 27: ("B",), 28: (2, "MemberForwarded", "S", "#26")}


def byte_code_only(pe: pefile.PE) -> bool:
    """True when the file holds .NET byte code and no code for the processor."""
    try:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        return bool(d.VirtualAddress and d.Size and struct.unpack("<I", pe.get_data(d.VirtualAddress + 16, 4))[0] & 1)
    except (IndexError, struct.error, pefile.PEFormatError):
        return False


def native_functions(pe: pefile.PE) -> list:
    """[{dll, functions, managed}] in the shape of the import list. An unreadable table gives an empty list."""
    try:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        if not d.VirtualAddress or not d.Size:
            return []
        rva, size = struct.unpack("<II", pe.get_data(d.VirtualAddress + 8, 8))
        md = pe.get_data(rva, min(size, 64 << 20))
        return _read(md)
    except (IndexError, KeyError, ValueError, struct.error, pefile.PEFormatError):
        return []


def _read(md: bytes) -> list:
    if md[:4] != b"BSJB":
        return []
    at = 16 + struct.unpack_from("<I", md, 12)[0]
    streams = {}
    count = struct.unpack_from("<H", md, at + 2)[0]
    at += 4
    for _ in range(min(count, 16)):
        off, size = struct.unpack_from("<II", md, at)
        end = md.index(b"\0", at + 8)
        streams.setdefault(md[at + 8:end], md[off:off + size])
        at = (end + 4) & ~3
    t = streams.get(b"#~") or streams.get(b"#-")
    names = streams.get(b"#Strings", b"")
    if not t:
        return []
    heaps, valid = t[6], struct.unpack_from("<Q", t, 8)[0]
    at, rows = 24, {}
    for i in range(64):
        if valid >> i & 1:
            rows[i] = struct.unpack_from("<I", t, at)[0]
            at += 4
    if heaps & 0x40:
        at += 4
    wide = {"S": 4 if heaps & 1 else 2, "G": 4 if heaps & 2 else 2, "B": 4 if heaps & 4 else 2}

    def width(c) -> int:
        if isinstance(c, int):
            return c
        if c in wide:
            return wide[c]
        if c[0] == "#":
            return 4 if rows.get(int(c[1:]), 0) > 0xFFFF else 2
        bits, tabs = _CODED[c]
        return 4 if max(rows.get(x, 0) for x in tabs) >= 1 << 16 - bits else 2

    def text(i: int) -> str:
        return names[i:names.find(b"\0", i, i + 512)].decode("utf-8", "replace") if 0 < i < len(names) else ""

    where = {}
    for i in range(29):
        if i in rows:
            where[i] = at
            at += rows[i] * sum(width(c) for c in _ROWS[i])
    if 28 not in where or 26 not in where or at > len(t):
        return []
    libs = [text(int.from_bytes(t[where[26] + k * wide["S"]:where[26] + (k + 1) * wide["S"]], "little")) for k in range(min(rows[26], 5000))]
    out: dict = {}
    w = [width(c) for c in _ROWS[28]]
    for k in range(min(rows[28], 20000)):
        p = where[28] + k * sum(w) + w[0] + w[1]
        fn = text(int.from_bytes(t[p:p + w[2]], "little"))
        lib = int.from_bytes(t[p + w[2]:p + w[2] + w[3]], "little")
        if fn and 0 < lib <= len(libs):
            dll = libs[lib - 1] or "?"
            dll = dll if "." in dll.rsplit("\\", 1)[-1] else dll + ".dll"
            if fn not in out.setdefault(dll, []):
                out[dll].append(fn)
    return [{"dll": k, "functions": v, "managed": True} for k, v in out.items()]
