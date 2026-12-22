"""ELF (Linux) programs: header, sections, segments, libraries, imported and exported names, odd things. Plain Python, bytes only."""
import struct

from app.services.static_analysis import deadline
from app.services.static_analysis.entropy import shannon, shannon_range

MACHINES = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 42: "SuperH", 2: "SPARC", 62: "x64", 183: "ARM64", 243: "RISC-V"}
TYPES = {1: "object file", 2: "program", 3: "program or library (position independent)", 4: "core dump"}
MAX_SECTIONS, MAX_SEGMENTS, MAX_SYMBOLS, SAMPLE = 500, 200, 20000, 4 * 1024 * 1024
# name -> (category, note). The categories are the ones the Windows watch-list uses, so the same rules read them.
WATCH = {
    **dict.fromkeys(("socket", "connect", "getaddrinfo", "gethostbyname", "curl_easy_perform", "SSL_connect"), ("network", "Can open a network connection")),
    **dict.fromkeys(("bind", "listen", "accept", "accept4"), ("network", "Can wait for connections")),
    **dict.fromkeys(("execve", "execv", "execvp", "execl", "execlp", "system", "popen", "posix_spawn", "fexecve"), ("process_execution", "Can start another program")),
    "ptrace": ("anti_analysis", "Can check for a debugger, or control another process"),
    **dict.fromkeys(("process_vm_writev", "process_vm_readv"), ("process_injection", "Reads or writes the memory of another process")),
    **dict.fromkeys(("dlopen", "dlsym"), ("dynamic_api_resolution", "Finds functions while running")),
    **dict.fromkeys(("mprotect", "memfd_create"), ("memory", "Can make memory executable or hide a file in memory")),
    **dict.fromkeys(("EVP_EncryptInit_ex", "AES_encrypt", "EVP_CipherInit_ex"), ("crypto", "Encrypts data")),
    **dict.fromkeys(("setuid", "setreuid", "setresuid", "capset"), ("privilege", "Changes its rights")),
}


class ElfError(ValueError):
    pass


def _str(tab: bytes, off: int) -> str:
    if not 0 <= off < len(tab):
        return ""
    end = tab.find(b"\0", off, off + 512)
    return tab[off:end if end >= 0 else off + 512].decode("latin-1")


def load(data) -> dict:
    """Raw facts for the other modules. Sizes that point outside the file are cut, never trusted."""
    if data[:4] != b"\x7fELF" or len(data) < 52:
        raise ElfError("not a complete ELF file")
    bits, e = {1: 32, 2: 64}.get(data[4]), {1: "<", 2: ">"}.get(data[5])
    if not bits or not e:
        raise ElfError("unknown ELF class or byte order")
    if bits == 64 and len(data) < 64:
        raise ElfError("not a complete ELF file")
    big = bits == 64
    typ, mach, _, entry, phoff, shoff, flags, _, phsz, phn, shsz, shn, shstr = struct.unpack_from(e + ("HHIQQQIHHHHHH" if big else "HHIIIIIHHHHHH"), data, 16)
    segs, secs, notes = [], [], []
    for i in range(min(phn, MAX_SEGMENTS)):
        p = phoff + i * phsz
        if phsz < (56 if big else 32) or p + phsz > len(data):
            notes.append("the segment table is cut short")
            break
        if big:
            t, fl, off, va, _, fs, ms, _ = struct.unpack_from(e + "IIQQQQQQ", data, p)
        else:
            t, off, va, _, fs, ms, fl, _ = struct.unpack_from(e + "IIIIIIII", data, p)
        if off + fs > len(data):
            notes.append(f"segment {i} claims more bytes than the file has")
            fs = max(0, len(data) - off)
        segs.append({"type": t, "flags": fl, "offset": off, "va": va, "file_size": fs, "mem_size": ms})
    raw = []
    for i in range(min(shn, MAX_SECTIONS)):
        p = shoff + i * shsz
        if shsz < (64 if big else 40) or not shoff or p + shsz > len(data):
            if shoff:
                notes.append("the section table is cut short")
            break
        v = struct.unpack_from(e + ("IIQQQQIIQQ" if big else "IIIIIIIIII"), data, p)
        raw.append(v)
    names = b""
    if shstr < len(raw):
        names = bytes(data[raw[shstr][4]:raw[shstr][4] + min(raw[shstr][5], 1 << 20)])
    for v in raw:
        size = v[5]
        if v[1] != 8 and v[4] + size > len(data):
            notes.append("a section claims more bytes than the file has")
            size = max(0, len(data) - v[4])
        secs.append({"name": _str(names, v[0]), "type": v[1], "flags": v[2], "va": v[3], "offset": v[4], "size": size, "link": v[6], "info": v[7], "ent": v[9]})
    return {"bits": bits, "e": e, "type": typ, "machine": mach, "entry": entry, "segments": segs, "sections": secs, "notes": notes, "flags": flags,
            "end": min(len(data), max([64 if big else 52, phoff + phn * phsz, shoff + shn * shsz if shoff else 0] + [s["offset"] + s["file_size"] for s in segs] + [s["offset"] + s["size"] for s in secs if s["type"] not in (0, 8)]))}


def to_offset(elf: dict, va: int):
    for s in elf["segments"]:
        if s["type"] == 1 and s["va"] <= va < s["va"] + s["file_size"]:
            return s["offset"] + va - s["va"]
    return None


def _dynamic(data, elf) -> list:
    seg = next((s for s in elf["segments"] if s["type"] == 2), None)
    if not seg:
        return []
    out, sz = [], 16 if elf["bits"] == 64 else 8
    for p in range(seg["offset"], min(seg["offset"] + seg["file_size"], len(data)) - sz + 1, sz):
        t, v = struct.unpack_from(elf["e"] + ("qQ" if sz == 16 else "iI"), data, p)
        if t == 0:
            break
        out.append((t, v))
        if len(out) > 5000:
            break
    return out


def _read_symbols(data, elf, tab: bytes, start: int, count: int, size: int) -> list:
    syms = []
    for i in range(count):
        p = start + i * size
        if p + size > len(data):
            break
        if size == 24:
            n, info, _, shndx, val, _ = struct.unpack_from(elf["e"] + "IBBHQQ", data, p)
        else:
            n, val, _, info, _, shndx = struct.unpack_from(elf["e"] + "IIIBBH", data, p)
        if n >= max(1, len(tab)):
            break  # past the end of the table
        syms.append((_str(tab, n) if n else "", info & 15, shndx, val))
    return syms


def _symbol_count(data, elf, tags):
    """The hash tables know how long the symbol table is. None when there is none or it is damaged."""
    e = elf["e"]
    try:
        if 4 in tags and (off := to_offset(elf, tags[4])) is not None:
            return struct.unpack_from(e + "II", data, off)[1]
        if 0x6FFFFEF5 in tags and (off := to_offset(elf, tags[0x6FFFFEF5])) is not None:
            nb, first, bloom, _ = struct.unpack_from(e + "IIII", data, off)
            if nb > 1 << 20 or bloom > 1 << 20:
                return None
            at = off + 16 + bloom * (elf["bits"] // 8)
            top = max(struct.unpack_from(f"{e}{nb}I", data, at), default=0)
            if top < first:
                return first
            chain = at + 4 * nb
            while top - first < MAX_SYMBOLS and not struct.unpack_from(e + "I", data, chain + 4 * (top - first))[0] & 1:
                top += 1
            return top + 1
    except struct.error:
        pass
    return None


def symbols(data, elf) -> dict:
    """Dynamic symbols through the DYNAMIC segment, so a file without section headers is read too."""
    dyn = _dynamic(data, elf)
    tags = {}
    for t, v in dyn:
        tags.setdefault(t, v)
    stroff = to_offset(elf, tags[5]) if 5 in tags else None
    tab = bytes(data[stroff:stroff + min(tags.get(10, 0), 8 << 20)]) if stroff is not None else b""
    needed = [_str(tab, v) for t, v in dyn if t == 1][:200]
    syms = []
    symoff = to_offset(elf, tags[6]) if 6 in tags else None
    size = 24 if elf["bits"] == 64 else 16
    if symoff is not None:
        count = MAX_SYMBOLS
        sec = next((s for s in elf["sections"] if s["type"] == 11), None)
        if sec:
            count = min(count, sec["size"] // size)
        elif (n := _symbol_count(data, elf, tags)) is not None:
            count = min(count, n)
        elif stroff is not None and stroff > symoff:
            count = min(count, (stroff - symoff) // size)  # the names normally follow the table
        syms = _read_symbols(data, elf, tab, symoff, count, size)
    if elf["type"] == 1:  # an object file has no dynamic part: its names are in the ordinary symbol table
        sec = next((s for s in elf["sections"] if s["type"] == 2), None)
        names = elf["sections"][sec["link"]] if sec and sec["link"] < len(elf["sections"]) else None
        if names:
            tab = bytes(data[names["offset"]:names["offset"] + min(names["size"], 8 << 20)])
            syms = _read_symbols(data, elf, tab, sec["offset"], min(MAX_SYMBOLS, sec["size"] // size), size)
    return {"needed": needed, "soname": _str(tab, tags[14]) if 14 in tags else None, "runpath": _str(tab, tags.get(29, tags.get(15, -1))) or None, "syms": syms, "tags": tags}


def plt_names(data, elf, sym: dict) -> dict:
    """GOT slot address -> imported name, from the relocation tables."""
    out = {}
    big, tags = elf["bits"] == 64, sym["tags"]
    for tab, size, rela in ((23, 2, tags.get(20) == 7), (7, 8, True), (17, 18, False)):
        off = to_offset(elf, tags[tab]) if tab in tags else None
        if off is None:
            continue
        ent = (24 if rela else 16) if big else (12 if rela else 8)
        for p in range(off, min(off + min(tags.get(size, 0), 4 << 20), len(data) - ent + 1), ent):
            slot, info = struct.unpack_from(elf["e"] + ("QQ" if big else "II"), data, p)
            i = info >> 32 if big else info >> 8
            if 0 < i < len(sym["syms"]) and sym["syms"][i][0]:
                out[slot] = sym["syms"][i][0]
    return out


def describe(data) -> dict:
    elf = load(data)
    sym = symbols(data, elf)
    secs, known, budget = [], {}, [96 << 20]

    def entropy(off, size):  # many sections can point at the same bytes
        size = min(size, SAMPLE)
        if (off, size) not in known:
            deadline.check()
            budget[0] -= size
            known[(off, size)] = round(shannon(bytes(data[off:off + size])), 2) if budget[0] >= 0 else None
        return known[(off, size)]

    for s in elf["sections"]:
        if s["type"] in (0, 8) or not s["size"]:
            ent = None
        else:
            ent = entropy(s["offset"], s["size"])
        secs.append({"name": s["name"], "address": hex(s["va"]), "size": s["size"], "offset": s["offset"], "in_file": s["type"] not in (0, 8), "entropy": ent, "executable": bool(s["flags"] & 4), "writable": bool(s["flags"] & 1)})
    segs = [{"address": hex(s["va"]), "file_size": s["file_size"], "memory_size": s["mem_size"], "rights": ("r" if s["flags"] & 4 else "-") + ("w" if s["flags"] & 2 else "-") + ("x" if s["flags"] & 1 else "-"),
             "entropy": entropy(s["offset"], s["file_size"]) if s["file_size"] else None} for s in elf["segments"] if s["type"] == 1]
    interp = next((s for s in elf["segments"] if s["type"] == 3), None)
    odd = [{"type": "damaged_table", "detail": n} for n in dict.fromkeys(elf["notes"])]
    if any(s["type"] == 1 and s["flags"] & 3 == 3 for s in elf["segments"]):
        odd.append({"type": "writable_and_executable_segment", "detail": "one part of the program is both writable and executable"})
    if not elf["sections"]:
        odd.append({"type": "no_section_headers", "detail": "the section table was removed; packers and some malware do this"})
    if any(s["type"] == 1 and s["flags"] & 1 and not s["file_size"] and s["mem_size"] for s in elf["segments"]):
        odd.append({"type": "empty_on_disk_executable_segment", "detail": "executable memory with no bytes in the file: it is filled while running"})
    left = len(data) - elf["end"]
    overlay = {"present": left > 0, "offset": hex(elf["end"]) if left > 0 else None, "size": max(0, left)}
    if left > 0:
        from app.services.static_analysis.pe_parse import magic_name

        overlay.update(entropy=shannon_range(data, elf["end"], left), first_bytes=bytes(data[elf["end"]:elf["end"] + 8]).hex(), looks_like=magic_name(bytes(data[elf["end"]:elf["end"] + 8])))
    static = interp is None and not sym["needed"] and not any(n and sh == 0 for n, _, sh, _ in sym["syms"]) and elf["type"] != 1
    stripped = not any(s["type"] == 2 for s in elf["sections"])
    return {
        "bits": elf["bits"], "machine": MACHINES.get(elf["machine"], f"machine {elf['machine']}"), "byte_order": "little" if elf["e"] == "<" else "big", "type": TYPES.get(elf["type"], str(elf["type"])),
        "entry_point": hex(elf["entry"]), "interpreter": bytes(data[interp["offset"]:interp["offset"] + min(interp["file_size"], 200)]).split(b"\0")[0].decode("latin-1") if interp else None,
        "linked": "not linked yet (object file)" if elf["type"] == 1 else "static (needs no shared libraries)" if static else "dynamic", "stripped": stripped, "libraries": sym["needed"], "soname": sym["soname"], "runpath": sym["runpath"],
        "sections": secs, "segments": segs, "anomalies": odd, "overlay": overlay,
    }


def imports_exports(data) -> tuple[list, list, list]:
    """In the shape the PE side uses. ELF does not say which library a name comes from, so all names sit under one entry."""
    elf = load(data)
    sym = symbols(data, elf)
    imp = sorted({n for n, _, sh, _ in sym["syms"] if n and sh == 0})
    exp = sorted({n for n, t, sh, _ in sym["syms"] if n and sh != 0 and t in (1, 2, 6, 10)})[:2000]  # also thread-local data (6) and functions chosen at the start (10)
    ind = [{"dll": "shared libraries", "function": n, "category": WATCH[n][0], "note": WATCH[n][1]} for n in imp if n in WATCH]
    return ([{"dll": "shared libraries", "functions": imp}] if imp else []), ind, exp
