"""Static disassembly of a PE entry point with Capstone. Never executes anything.

Output is a bounded listing (reading aid), not a decompilation. Call targets that point at an
import-table slot are annotated with the imported function name.
"""
from typing import Optional

import re

import capstone
import pefile

MAX_INSTRUCTIONS = 200
MAX_BYTES = 2048


def _arch(pe: pefile.PE):
    machine = pe.FILE_HEADER.Machine
    if machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]:
        return "x64", capstone.CS_ARCH_X86, capstone.CS_MODE_64
    if machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_I386"]:
        return "x86", capstone.CS_ARCH_X86, capstone.CS_MODE_32
    return None


def _iat_map(pe: pefile.PE) -> dict:
    slots = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = entry.dll.decode("latin-1", "replace") if entry.dll else "?"
        for imp in entry.imports:
            if imp.address and imp.name:
                slots[imp.address] = f"{dll}!{imp.name.decode('latin-1', 'replace')}"
    return slots


def disassemble_entry(data: bytes, max_instructions: int = MAX_INSTRUCTIONS) -> dict:
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    arch = _arch(pe)
    if arch is None:
        return {"supported": False, "reason": "Only x86 and x64 PE files are supported",
                "instructions": [], "calls": []}
    name, cs_arch, cs_mode = arch
    entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    base = pe.OPTIONAL_HEADER.ImageBase
    try:
        offset = pe.get_offset_from_rva(entry_rva)
    except Exception:
        return {"supported": False, "reason": "Entry point is not backed by file data",
                "instructions": [], "calls": []}
    code = data[offset: offset + MAX_BYTES]
    md = capstone.Cs(cs_arch, cs_mode)
    iat = _iat_map(pe)
    out, calls = [], []
    for ins in md.disasm(code, base + entry_rva):
        if len(out) >= max_instructions:
            break
        note: Optional[str] = None
        if ins.mnemonic in ("call", "jmp"):
            for m in re.findall(r"0x[0-9a-f]+", ins.op_str):  # compare whole numbers, not text (0x401000 is not inside 0x4010000)
                note = iat.get(int(m, 16))
                if note:
                    break
            if ins.mnemonic == "call" and note:
                calls.append(note)
        out.append({"address": f"0x{ins.address:x}", "bytes": ins.bytes.hex(),
                    "mnemonic": ins.mnemonic, "operands": ins.op_str, "note": note})
    return {"supported": True, "arch": name, "entry_rva": f"0x{entry_rva:x}",
            "image_base": f"0x{base:x}", "truncated": len(out) >= max_instructions,
            "instructions": out, "calls": sorted(set(calls)),
            "note": "Linear disassembly from the entry point. Not a decompiler; "
                    "data bytes may be shown as instructions."}
