"""What the code itself shows: where interesting functions are called from, loops that decode data, and tricks used against analysts.

The executable parts are listed from start to end with Capstone (x86 and x64, Windows and Linux). Nothing is run. A linear listing can take
data for code, so a hit is a place to look at in Ghidra or IDA, not a proof.
"""
import re
import struct
import time
from bisect import bisect_right

import capstone
import pefile

from app.services.static_analysis import dotnet, deadline, elf_parse
from app.services.static_analysis.entropy import shannon
from app.services.static_analysis.pe_parse import _lookup

MAX_CODE = 6 * 1024 * 1024
MAX_SECONDS = 12
PIECE = 256 * 1024
MAX_SITES = 400
_NUM = re.compile(r"0x[0-9a-f]+|\b\d+\b")
_REL = re.compile(r"\[(rip|eip) ([+-]) (0x[0-9a-f]+|\d+)\]")
_ABS = re.compile(r"\[(0x[0-9a-f]+)\]")
_GOT = re.compile(r"\[ebx(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")
_REG = re.compile(r"^(r?[a-d]x|r?[sd]i|e[a-d]x|e[sd]i|r\d+d?|r?bp|ebp)$")
_XOR = re.compile(r"^(?:byte|word|dword|qword) ptr \[.*\], (?:0x[0-9a-f]+|\d+|[a-d]l|[a-d]h|[a-ds][ix]l?|e[a-ds][ix]|r\w+)$")
_XORK = re.compile(r"^(?:[a-d]l|[a-d]h|sil|dil|r\d+b|e[a-ds][ix]|r\d+d), (0x[0-9a-f]+|\d+)$")


_READS = ("push", "cmp", "test", "call", "jmp", "nop", "bt")  # instructions whose first operand is only read
_PAD = (None, "jmp", "nop", "ret", "retn", "int3", "endbr64", "endbr32", ".byte", "hlt", "ud2")


def _full(reg: str) -> str:
    """The 64-bit name of a register: writing ebx also changes rbx."""
    if re.fullmatch(r"r\d+[dwb]", reg):
        return reg[:-1]
    return "r" + reg[1:] if re.fullmatch(r"e[a-ds][ixp]", reg) else reg


def _pdata(pe, data, base) -> list:
    """[(begin, end, first address of the function)] from the exception table of a 64-bit program. A part of a function points to its head."""
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(d) < 4 or not d[3].VirtualAddress or not d[3].Size:
        return []
    raw = pe.get_data(d[3].VirtualAddress, min(d[3].Size, 12 << 18))
    out = []
    for i in range(0, len(raw) - 11, 12):
        if i % 12000 == 0:
            deadline.check()
        begin, end, unwind = struct.unpack_from("<III", raw, i)
        if not begin or end <= begin:
            continue
        head = begin
        for _ in range(32):
            try:
                u = pe.get_data(unwind & ~3, 4)
                if len(u) < 4 or not (u[0] >> 3) & 4:
                    break
                nxt = pe.get_data((unwind & ~3) + 4 + 2 * ((u[2] + 1) & ~1), 12)
                head, _, unwind = struct.unpack("<III", nxt)
            except (pefile.PEFormatError, struct.error):
                break
        out.append((base + begin, base + end, base + head))
    return sorted(out)


def _elf_starts(data, elf, sym) -> set:
    """Function addresses from the symbols and from the search table of .eh_frame, which is there also when the symbols were removed."""
    out = set()
    for s in elf["sections"]:
        if s["type"] == 2 and s["ent"] in (16, 24):
            for p in range(s["offset"], min(s["offset"] + s["size"], s["offset"] + (24 << 18)) - s["ent"] + 1, s["ent"]):
                if s["ent"] == 24:
                    _, info, _, _, value, _ = struct.unpack_from(elf["e"] + "IBBHQQ", data, p)
                else:
                    _, value, _, info = struct.unpack_from(elf["e"] + "IIIB", data, p)
                if info & 15 == 2 and value:
                    out.add(value)
    seg = next((s for s in elf["segments"] if s["type"] == 0x6474E550), None)
    if seg and seg["file_size"] >= 12:
        off, va = seg["offset"], seg["va"]
        ver, _, cnt, enc = struct.unpack_from("4B", data, off)
        if ver == 1 and cnt == 3 and enc == 0x3B:
            n = struct.unpack_from(elf["e"] + "I", data, off + 8)[0]
            for i in range(min(n, 1 << 18, (seg["file_size"] - 12) // 8)):
                out.add(va + struct.unpack_from(elf["e"] + "i", data, off + 12 + 8 * i)[0])
    return out


class _ByteCode(Exception):
    """.NET: there is no code for the processor."""


def _pieces(md, code: bytes, va: int):
    """Capstone decodes a whole block before it gives the first instruction, so a large one is given to it in parts and the clock can be read between them."""
    at = 0
    while at < len(code):
        end = at
        for ins in md.disasm_lite(code[at:at + PIECE + 32], va + at):
            if ins[0] - va >= at + PIECE:
                break
            end = ins[0] - va + ins[1]
            yield ins
        at = max(end, at + 1) if end > at else at + PIECE


def _sources(data, fmt):
    """(x64?, [(va, offset, size)], slot -> name, entry, known function starts, ranges, global offset table)"""
    if fmt == "pe":
        pe = pefile.PE(data=data, fast_load=True)
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[f"IMAGE_DIRECTORY_ENTRY_{x}"] for x in ("IMPORT", "DELAY_IMPORT", "EXPORT", "TLS")])
            m = pe.FILE_HEADER.Machine
            if dotnet.byte_code_only(pe):
                raise _ByteCode()
            if m not in (0x14C, 0x8664):
                return None
            base = pe.OPTIONAL_HEADER.ImageBase
            slots = {i.address: i.name.decode("latin-1") for d in (getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or []) + (getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None) or []) for i in d.imports if i.address and i.name}
            parts = [(base + s.VirtualAddress, s.PointerToRawData, min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData)) for s in pe.sections if s.Characteristics & 0x20000000]
            known = {base + s.address for s in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) if s.address and not s.forwarder}
            known |= set(_tls(pe, base))
            return m == 0x8664, parts, slots, base + pe.OPTIONAL_HEADER.AddressOfEntryPoint, known, _pdata(pe, data, base) if m == 0x8664 else [], None
        finally:
            pe.close()
    elf = elf_parse.load(data)
    if elf["machine"] not in (3, 62):
        return None
    sym = elf_parse.symbols(data, elf)
    slots = elf_parse.plt_names(data, elf, sym)
    got = next((s["va"] for n in (".got.plt", ".got") for s in elf["sections"] if s["name"] == n), None) or sym["tags"].get(3)
    known = _elf_starts(data, elf, sym)
    parts = [(s["va"], s["offset"], s["size"]) for s in elf["sections"] if s["flags"] & 4 and s["type"] == 1] or [(s["va"], s["offset"], s["file_size"]) for s in elf["segments"] if s["type"] == 1 and s["flags"] & 1]
    if not any(s["flags"] & 4 and s["type"] == 1 for s in elf["sections"]):  # no section table: begin a new listing at the entry point, so it starts on a real instruction
        e = elf["entry"]
        parts = [p for va, off, n in parts for p in ([(va, off, e - va), (e, off + e - va, n - (e - va))] if va < e < va + n else [(va, off, n)])]
    return elf["machine"] == 62, parts, slots, elf["entry"], known, [], got if elf["machine"] == 3 else None


def _tls(pe, base) -> list:
    try:
        at = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks - base
        size = 8 if pe.FILE_HEADER.Machine == 0x8664 else 4
        out = []
        for i in range(32):
            v = int.from_bytes(pe.get_data(at + i * size, size), "little")
            if not v:
                break
            out.append(v)
        return out
    except (AttributeError, pefile.PEFormatError):
        return []


def _watch(name: str):
    if name in elf_parse.WATCH:
        return elf_parse.WATCH[name]
    hit = _lookup(name)
    return (hit[0], hit[1]) if hit else None


def build(data, fmt: str) -> dict:
    try:
        src = _sources(data, fmt)
    except _ByteCode:
        return {"supported": False, "reason": "This is a .NET program: it holds byte code, not processor code. Open it with ILSpy or dnSpy; the Windows functions that it declares are in the Imports tab."}
    except (pefile.PEFormatError, elf_parse.ElfError, ValueError, IndexError, AttributeError) as e:
        return {"supported": False, "reason": f"The program structure could not be read ({type(e).__name__})."}
    if src is None:
        return {"supported": False, "reason": "Only x86 and x64 code is read."}
    x64, parts, slots, entry, known, ranges, got = src
    code_at = lambda a: any(va <= a < va + size for va, _, size in parts)  # noqa: E731
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if x64 else capstone.CS_MODE_32)
    md.skipdata = True
    stop, budget, cut = time.monotonic() + MAX_SECONDS, MAX_CODE, False
    thunk, targets, calls, loops, tricks, stacks, done, packed = {}, set(), [], [], [], [], 0, 0
    tails, cpuids, taken, unknown = [], [], set(), 0

    leaf = -1 << 40

    def slot_of(op, nxt):
        m = _REL.search(op)
        if m:
            n = int(m[3], 0)
            return slots.get(nxt + (n if m[2] == "+" else -n))
        m = _GOT.search(op) if got else None
        if m:
            return slots.get(got + (int(m[2] or "0", 0) if m[1] != "-" else -int(m[2], 0)))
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
        regs, xors, imm, prev = {}, [], [], None
        for n, (addr, ln, mn, op) in enumerate(_pieces(md, code, va)):
            if n % 20000 == 0 and time.monotonic() > stop:
                cut = True
                break
            done += 1
            nxt = addr + ln
            mn = mn.removeprefix("bnd ").removeprefix("notrack ")
            before, prev = prev, mn
            if regs and mn != "mov" and mn[0] != "j" and mn not in _READS:
                regs.pop(_full(op.split(",", 1)[0]) if x64 else op.split(",", 1)[0], None)  # another value is in the register now
            if mn in ("lea", "mov", "push") and "0x" in op:  # the address of a routine that is given to another one (a thread, a callback)
                m = _REL.search(op) if mn == "lea" else None
                t = nxt + (int(m[3], 0) if m[2] == "+" else -int(m[3], 0)) if m else int(op.rsplit("0x", 1)[1], 16) if mn != "lea" and re.search(r"(?:^|, )0x[0-9a-f]+$", op) else None
                if t and len(taken) < 200000 and code_at(t):
                    taken.add(t)
            elif mn == "push" and op in ("ebp", "rbp") and before in ("jmp", "nop", "ret", "retn", "int3", "hlt", "ud2"):
                targets.add(addr)
            if mn == "call" or mn == "jmp":
                name = slot_of(op, nxt)
                if name:
                    if mn == "call":
                        calls.append((addr, name))
                    elif before in _PAD:
                        thunk[addr] = name
                    else:
                        tails.append((addr, name))  # "return f(x)" ends with a jump
                elif op.startswith("0x"):
                    t = int(op, 16)
                    if mn == "call":
                        targets.add(t)
                        calls.append((addr, t))
                    elif before not in _PAD:
                        tails.append((addr, t))
                elif op in regs:
                    calls.append((addr, regs[op]))
                elif mn == "call" and ("[" in op or _REG.match(op)):
                    unknown += 1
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
                        regs.pop(_full(dst) if x64 else dst, None)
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
            elif mn == "cpuid":
                cpuids.append([addr, False])
            elif mn in ("rdtsc", "rdtscp", "sidt", "sgdt") and len(tricks) < 300:
                tricks.append({"address": hex(addr), "instruction": mn})
            elif mn == "int" and op in ("0x2d", "0x80") and (op == "0x2d" or fmt == "pe") and len(tricks) < 300:
                tricks.append({"address": hex(addr), "instruction": f"int {op}"})
            elif mn == "syscall" and fmt == "pe" and len(tricks) < 300:
                tricks.append({"address": hex(addr), "instruction": "syscall"})
            if cpuids and addr - cpuids[-1][0] < 80 and (mn in ("bt", "shr") and op.endswith(", 0x1f") or mn == "test" and op.endswith(", 0x80000000")):
                cpuids[-1][1] = True  # the bit that a hypervisor sets
            elif op.endswith(", 0x40000000") and mn == "mov":
                leaf = addr
            elif mn == "cpuid" and addr - leaf < 40:
                cpuids[-1][1] = True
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
    calls += [(a, w) for a, w in tails if not isinstance(w, int) or w in thunk]
    calls.sort(key=lambda c: c[0])
    starts = sorted((targets | taken | known | {entry}) - set(thunk))
    begins = [x[0] for x in ranges]

    def inside(addr):
        if ranges:  # the program itself says where each function begins and ends
            i = bisect_right(begins, addr) - 1
            return ranges[i][2] if i >= 0 and addr < ranges[i][1] else None
        i = bisect_right(starts, addr) - 1
        return starts[i] if i >= 0 else None

    if ranges:  # bytes outside every function are data
        tricks = [t for t in tricks if inside(int(t["address"], 16)) is not None]
    tricks += [{"address": hex(a), "instruction": "cpuid (looks for a virtual machine)"} for a, hv in cpuids if hv and (not ranges or inside(a) is not None)]
    tricks.sort(key=lambda t: int(t["address"], 16))
    sites = {}
    for addr, what in calls:
        name = thunk.get(what) if isinstance(what, int) else what
        w = _watch(name) if name else None
        if w:
            at = inside(addr)
            s = sites.setdefault(name, {"function": name, "category": w[0], "note": w[1], "calls": 0, "places": []})
            s["calls"] += 1
            if len(s["places"]) < 12:
                s["places"].append({"address": hex(addr), "inside": hex(at) if at is not None else None})
    rows = sorted(sites.values(), key=lambda s: (s["category"], s["function"]))[:MAX_SITES]
    # Routines that use several different kinds of interesting calls are the first to read.
    by_fn = {}
    for s in rows:
        for p in s["places"]:
            if p["inside"]:
                by_fn.setdefault(p["inside"], {}).setdefault(s["category"], set()).add(s["function"])
    read_first = sorted(({"address": a, "uses": sorted({f for v in c.values() for f in v})[:12], "kinds": sorted(c)} for a, c in by_fn.items() if len(c) >= 2), key=lambda r: -len(r["kinds"]))[:15]
    return {"supported": True, "arch": "x64" if x64 else "x86", "instructions": done, "functions": len({x[2] for x in ranges}) if ranges else len(starts), "cut": cut, "packed_parts": packed, "call_sites": rows, "read_first": read_first, "decode_loops": loops[:60], "tricks": tricks[:100], "stack_text": stacks[:60],
            "note": "A linear listing of the executable parts; data may be read as code. " + ("Only a part of the code was read. " if cut else "") + (f"{packed} part(s) look compressed or encrypted and were left out: the real code appears only in memory. " if packed else "") + ("" if ranges else "Where a function begins is estimated in this file. ") + (f"{unknown} call(s) go to an address that is only known while the program runs. " if unknown else "") + "XOR loops are also in checksums, hashes and compression, and a loop that is not listed can still be there. Reading the CPU type or clock is normal in many programs."}
