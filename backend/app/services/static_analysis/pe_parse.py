"""Steps 3 and 4 of lecture 4 (Structural + Import/API analysis) for PE files.

Only parses headers and tables with `pefile`; the sample is never loaded or run.
"""
from datetime import datetime, timezone
from typing import Optional

import pefile

from app.services.static_analysis.entropy import shannon_range

MACHINES = {0x14C: "x86 (i386)", 0x8664: "AMD64", 0x1C0: "ARM", 0xAA64: "ARM64"}
SUBSYSTEMS = {1: "native", 2: "windows_gui", 3: "windows_cui"}
SCN_EXEC = 0x20000000
SCN_WRITE = 0x80000000

# lecture 4: "Entropy > 7.0 per section is highly suspicious"; "Check .upx, UPX0, UPX1 section names"
HIGH_ENTROPY = 7.0
PACKER_SECTION_NAMES = {"upx0", "upx1", "upx2", ".upx"}

# Import indicators. These are hints for the analyst, never a verdict:
# benign software uses most of these APIs too.
API_TABLE = {
    "VirtualAlloc": ("memory_allocation", "Allocates memory; also seen in unpackers and injectors"),
    "VirtualAllocEx": ("process_injection", "Allocates memory in another process"),
    "WriteProcessMemory": ("process_injection", "Writes into another process"),
    "CreateRemoteThread": ("process_injection", "Starts a thread in another process"),
    "CreateThread": ("thread_creation", "Creates a thread; lecture 4 lists it with VirtualAlloc for injection"),
    "CreateProcess": ("process_execution", "Starts a process"),
    "WinExec": ("process_execution", "Starts a program"),
    "ShellExecute": ("process_execution", "Starts a program or opens a document"),
    "GetProcAddress": ("dynamic_api_resolution", "Resolves APIs at runtime; imports may hide the real behavior"),
    "LoadLibrary": ("dynamic_api_resolution", "Loads a DLL at runtime"),
    "RegOpenKeyEx": ("registry_access", "Opens a registry key; lecture 4 lists it under persistence"),
    "RegSetValueEx": ("registry_modification", "Writes a registry value"),
    "InternetOpen": ("network", "Starts a WinINet session"),
    "InternetOpenUrl": ("network", "Opens a URL"),
    "HttpSendRequest": ("network", "Sends an HTTP request"),
    "URLDownloadToFile": ("network", "Downloads a file from a URL"),
    "IsDebuggerPresent": ("anti_analysis", "Checks for an attached debugger"),
}


def load(data: bytes) -> pefile.PE:
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ]
    )
    return pe


def _ts(raw: int) -> Optional[str]:
    try:
        return datetime.fromtimestamp(raw, tz=timezone.utc).replace(microsecond=0).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def describe_structure(pe: pefile.PE) -> dict:
    magic = pe.OPTIONAL_HEADER.Magic
    bits = 32 if magic == 0x10B else 64 if magic == 0x20B else None
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1")
        ent = shannon_range(pe.__data__, int(s.PointerToRawData), int(s.SizeOfRawData))
        sections.append(
            {
                "name": name,
                "virtual_address": hex(s.VirtualAddress),
                "virtual_size": int(s.Misc_VirtualSize),
                "raw_size": int(s.SizeOfRawData),
                "entropy": ent,
                "characteristics": hex(s.Characteristics),
                "executable": bool(s.Characteristics & SCN_EXEC),
                "writable": bool(s.Characteristics & SCN_WRITE),
                "high_entropy": ent > HIGH_ENTROPY,
                "packer_name_match": name.strip().lower() in PACKER_SECTION_NAMES,
            }
        )
    raw_ts = int(pe.FILE_HEADER.TimeDateStamp)
    return {
        "bits": bits,
        "machine": MACHINES.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
        "is_dll": bool(pe.is_dll()),
        "timestamp_raw": raw_ts,
        "timestamp_utc": _ts(raw_ts),  # attacker-controlled field: informational only
        "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "subsystem": SUBSYSTEMS.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)),
        "number_of_sections": len(sections),
        "sections": sections,
    }


def list_imports(pe: pefile.PE) -> list:
    out = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        funcs = []
        for imp in entry.imports:
            funcs.append(imp.name.decode("latin-1") if imp.name else f"ord{imp.ordinal}")
        out.append({"dll": entry.dll.decode("latin-1"), "functions": funcs})
    return out


def list_exports(pe: pefile.PE, cap: int = 200) -> list:
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if not exp:
        return []
    names = [s.name.decode("latin-1") for s in exp.symbols if s.name]
    return names[:cap]


def _lookup(func: str):
    if func in API_TABLE:
        return API_TABLE[func]
    if func and func[-1] in "AW" and func[:-1] in API_TABLE:
        return API_TABLE[func[:-1]]
    return None


def import_indicators(imports: list) -> list:
    out = []
    for lib in imports:
        for fn in lib["functions"]:
            hit = _lookup(fn)
            if hit:
                out.append({"dll": lib["dll"], "function": fn, "category": hit[0], "note": hit[1]})
    return out
