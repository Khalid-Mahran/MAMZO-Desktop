"""What the code itself shows: where interesting functions are called from, loops that decode data, and tricks used against analysts.

The executable parts are listed from start to end with Capstone (x86 and x64, Windows and Linux). Nothing is run. A linear listing can take
data for code, so a hit is a place to look at in Ghidra or IDA, not a proof.
"""
import re
import time
from bisect import bisect_right

import capstone
import pefile

from app.services.static_analysis import elf_parse
from app.services.static_analysis.entropy import shannon
from app.services.static_analysis.pe_parse import _lookup

MAX_CODE = 6 * 1024 * 1024
MAX_SECONDS = 12
MAX_SITES = 400
_NUM = re.compile(r"0x[0-9a-f]+|\b\d+\b")
_REL = re.compile(r"\[(rip|eip) ([+-]) (0x[0-9a-f]+|\d+)\]")
_ABS = re.compile(r"\[(0x[0-9a-f]+)\]")
_REG = re.compile(r"^(r?[a-d]x|r?[sd]i|e[a-d]x|e[sd]i|r\d+d?|r?bp|ebp)$")
_XOR = re.compile(r"^(?:byte|word|dword|qword) ptr \[.*\], (?:0x[0-9a-f]+|\d+|[a-d]l|[a-d]h|[a-ds][ix]l?|e[a-ds][ix]|r\w+)$")
_XORK = re.compile(r"^(?:[a-d]l|[a-d]h|sil|dil|r\d+b|e[a-ds][ix]|r\d+d), (0x[0-9a-f]+|\d+)$")


def _sources(data, fmt):
    """(x64?, [(va, offset, size)], slot -> name, entry)"""
    if fmt == "pe":
        pe = pefile.PE(data=data, fast_load=True)
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            m = pe.FILE_HEADER.Machine
            if m not in (0x14C, 0x8664):
                return None
            base = pe.OPTIONAL_HEADER.ImageBase
            slots = {i.address: i.name.decode("latin-1") for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [] for i in d.imports if i.address and i.name}
            parts = [(base + s.VirtualAddress, s.PointerToRawData, min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData)) for s in pe.sections if s.Characteristics & 0x20000000]
            return m == 0x8664, parts, slots, base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        finally:
            pe.close()
    elf = elf_parse.load(data)
    if elf["machine"] not in (3, 62):
        return None
    slots = elf_parse.plt_names(data, elf, elf_parse.symbols(data, elf))
    parts = [(s["va"], s["offset"], s["size"]) for s in elf["sections"] if s["flags"] & 4 and s["type"] == 1] or [(s["va"], s["offset"], s["file_size"]) for s in elf["segments"] if s["type"] == 1 and s["flags"] & 1]
    if not any(s["flags"] & 4 and s["type"] == 1 for s in elf["sections"]):  # no section table: begin a new listing at the entry point, so it starts on a real instruction
        e = elf["entry"]
        parts = [p for va, off, n in parts for p in ([(va, off, e - va), (e, off + e - va, n - (e - va))] if va < e < va + n else [(va, off, n)])]
    return elf["machine"] == 62, parts, slots, elf["entry"]


def _watch(name: str):
    if name in elf_parse.WATCH:
        return elf_parse.WATCH[name]
    hit = _lookup(name)
    return (hit[0], hit[1]) if hit else None


def build(data, fmt: str) -> dict:
    try:
        src = _sources(data, fmt)
    except (pefile.PEFormatError, elf_parse.ElfError, ValueError, IndexError, AttributeError) as e:
        return {"supported": False, "reason": f"The program structure could not be read ({type(e).__name__})."}
    if src is None:
        return {"supported": False, "reason": "Only x86 and x64 code is read."}
    x64, parts, slots, entry = src
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if x64 else capstone.CS_MODE_32)
    md.skipdata = True
    stop, budget, cut = time.monotonic() + MAX_SECONDS, MAX_CODE, False
    thunk, targets, calls, loops, tricks, stacks, done, packed = {}, set(), [], [], [], [], 0, 0

    def slot_of(op, nxt):
        m = _REL.search(op)
        if m:
            n = int(m[3], 0)
            return slots.get(nxt + (n if m[2] == "+" else -n))
        m = _ABS.search(op)
        return slots.get(int(m[1], 16)) if m else None

    for va, off, size in parts:
        if budget <= 0:
            cut = True
            break
        code = bytes(data[off:off + min(size, budget)])
        cut = cut or len(code) < size
        budget -= len(code)
        if len(code) > 1024 and shannon(code) > 7.2:  # compressed or encrypted: a listing of it is noise
            packed += 1
            continue
        regs, xors, imm = {}, [], []
        for n, (addr, ln, mn, op) in enumerate(md.disasm_lite(code, va)):
            if n % 20000 == 0 and time.monotonic() > stop:
                cut = True
                break
            done += 1
            nxt = addr + ln
            mn = mn.removeprefix("bnd ").removeprefix("notrack ")
            if mn == "call" or mn == "jmp":
                name = slot_of(op, nxt)
                if name:
                    if mn == "call":
                        calls.append((addr, name))
                    else:
                        thunk[addr] = name
                elif op.startswith("0x"):
                    t = int(op, 16)
                    if mn == "call":
                        targets.add(t)
                        calls.append((addr, t))
                elif op in regs and mn == "call":
                    calls.append((addr, regs[op]))
                if mn == "call":
                    regs = {k: v for k, v in regs.items() if k in ("rbx", "rsi", "rdi", "rbp", "r12", "r13", "r14", "r15", "ebx", "esi", "edi", "ebp")}  # the others do not survive a call
                    xors = []
            elif mn == "mov":
                dst, _, s = op.partition(", ")
                if _REG.match(dst):
                    name = slot_of(s, nxt) if "[" in s else None
                    if name:
                        regs[dst] = name
                    else:
                        regs.pop(dst, None)
                m = re.match(r"^(byte|word|dword|qword) ptr \[(?:[er][bs]p)(?: [+-] (?:0x[0-9a-f]+|\d+))?\], (0x[0-9a-f]+|\d+)$", op)
                if m:
                    v, w = int(m[2], 0), {"byte": 1, "word": 2, "dword": 4, "qword": 8}[m[1]]
                    imm.append((addr, (v & (1 << 8 * w) - 1).to_bytes(w, "little")))
            elif mn == "xor":
                a, _, b = op.partition(", ")
                k = _XORK.match(op)
                if a != b and (k and int(k[1], 0) not in (0, 1, 0xFF, 0xFFFFFFFF) or _XOR.match(op)):
                    xors = [x for x in xors[-400:] if addr - x[0] < 400] + [(addr, op)]
            elif mn[0] == "j" and op.startswith("0x"):
                t = int(op, 16)
                hit = next((x for x in xors if t <= x[0] < addr), None)
                if t < addr and addr - t < 400 and hit and len(loops) < 200:
                    k = _XORK.match(hit[1]) or re.search(r", (0x[0-9a-f]+|\d+)$", hit[1])
                    loops.append({"address": hex(t), "xor_at": hex(hit[0]), "key": k[1] if k else "in a register"})
                    xors = []
            elif mn in ("ret", "retn", "int3"):
                xors, regs = [], {}
            elif mn in ("rdtsc", "rdtscp", "cpuid", "sidt", "sgdt") and len(tricks) < 300:
                tricks.append({"address": hex(addr), "instruction": mn})
            elif mn == "int" and op in ("0x2d", "0x80") and (op == "0x2d" or fmt == "pe") and len(tricks) < 300:
                tricks.append({"address": hex(addr), "instruction": f"int {op}"})
            elif mn == "syscall" and fmt == "pe" and len(tricks) < 300:
                tricks.append({"address": hex(addr), "instruction": "syscall"})
            if imm and (addr - imm[-1][0] > 40 or mn in ("call", "ret")):
                text = b"".join(x[1] for x in imm).replace(b"\0", b"")
                if len(imm) >= 3 and len(text) >= 8 and re.fullmatch(rb"[\x20-\x7e]+", text) and re.search(rb"[A-Za-z]{4}", text) and len(stacks) < 100:
                    stacks.append({"address": hex(imm[0][0]), "text": text.decode()[:200]})
                imm = []
    # Calls that go through a small jump (jmp [slot]) get the name of the slot. An ELF stub may start with endbr64.
    for t in list(thunk):
        thunk.setdefault(t - 4, thunk[t])
        if fmt == "elf":
            thunk.setdefault(t - 5, thunk[t])
    starts = sorted((targets | {entry}) - set(thunk))
    sites = {}
    for addr, what in calls:
        name = thunk.get(what) if isinstance(what, int) else what
        w = _watch(name) if name else None
        if w:
            i = bisect_right(starts, addr) - 1
            s = sites.setdefault(name, {"function": name, "category": w[0], "note": w[1], "calls": 0, "places": []})
            s["calls"] += 1
            if len(s["places"]) < 12:
                s["places"].append({"address": hex(addr), "inside": hex(starts[i]) if i >= 0 else None})
    rows = sorted(sites.values(), key=lambda s: (s["category"], s["function"]))[:MAX_SITES]
    # Routines that use several different kinds of interesting calls are the first to read.
    by_fn = {}
    for s in rows:
        for p in s["places"]:
            if p["inside"]:
                by_fn.setdefault(p["inside"], {}).setdefault(s["category"], set()).add(s["function"])
    read_first = sorted(({"address": a, "uses": sorted({f for v in c.values() for f in v})[:12], "kinds": sorted(c)} for a, c in by_fn.items() if len(c) >= 2), key=lambda r: -len(r["kinds"]))[:15]
    return {"supported": True, "arch": "x64" if x64 else "x86", "instructions": done, "functions": len(starts), "cut": cut, "packed_parts": packed, "call_sites": rows, "read_first": read_first, "decode_loops": loops[:60], "tricks": tricks[:100], "stack_text": stacks[:60],
            "note": "A linear listing of the executable parts; data may be read as code. " + ("Only a part of the code was read. " if cut else "") + (f"{packed} part(s) look compressed or encrypted and were left out: the real code appears only in memory. " if packed else "") + "XOR loops are also in checksums and compression. Reading the CPU type or clock is normal in many programs."}
