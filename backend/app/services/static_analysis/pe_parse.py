"""Steps 3 and 4 of lecture 4 (Structural + Import/API analysis) for PE files.

Only parses headers and tables with `pefile`; the sample is never loaded or run.
"""
from datetime import datetime, timezone
from typing import Optional

import pefile

from app.services.static_analysis.entropy import shannon_range

MACHINES = {0x14C: "x86 (i386)", 0x1C4: "ARM (Thumb-2)", 0x8664: "AMD64", 0x1C0: "ARM", 0xAA64: "ARM64"}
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
    "CheckRemoteDebuggerPresent": ("anti_analysis", "Checks whether a debugger is attached to a process"),
    "NtQueryInformationProcess": ("anti_analysis", "Queries process data; also used to detect a debugger"),
    "OutputDebugString": ("anti_analysis", "Debug output; some samples use it as a debugger check"),
    "NtWriteVirtualMemory": ("process_injection", "Writes into another process (native API)"),
    "NtAllocateVirtualMemory": ("memory_allocation", "Allocates memory (native API)"),
    "NtUnmapViewOfSection": ("process_injection", "Unmaps a section; used in process hollowing"),
    "QueueUserAPC": ("process_injection", "Queues code into a thread; used in APC injection"),
    "SetThreadContext": ("process_injection", "Changes a thread's registers; used in hollowing and injection"),
    "NtCreateThreadEx": ("process_injection", "Starts a thread, often in another process (native API)"),
    "LoadLibraryEx": ("dynamic_api_resolution", "Loads a DLL at runtime"),
    "LdrGetProcedureAddress": ("dynamic_api_resolution", "Resolves APIs at runtime (native API)"),
    "ShellExecuteEx": ("process_execution", "Starts a program or opens a document"),
    "CreateProcessAsUser": ("process_execution", "Starts a process as another user"),
    "InternetConnect": ("network", "Connects to a server over WinINet"),
    "InternetReadFile": ("network", "Reads data from a WinINet handle"),
    "HttpOpenRequest": ("network", "Opens an HTTP request"),
    "WinHttpOpen": ("network", "Starts a WinHTTP session"),
    "WinHttpConnect": ("network", "Connects to a server over WinHTTP"),
    "WinHttpSendRequest": ("network", "Sends an HTTP request"),
    "URLDownloadToCacheFile": ("network", "Downloads a file from a URL"),
    "WSAStartup": ("network", "Starts Winsock"),
    "connect": ("network", "Opens a socket connection"),
    "send": ("network", "Sends data over a socket"),
    "recv": ("network", "Receives data from a socket"),
    "gethostbyname": ("network", "Resolves a host name"),
    "getaddrinfo": ("network", "Resolves a host name"),
    **{f"DnsQuery{x}": ("network", "Sends a DNS query") for x in ("", "_A", "_W", "_UTF8", "Ex")},
    "RegCreateKeyEx": ("registry_modification", "Creates a registry key"),
    "RegSetKeyValue": ("registry_modification", "Writes a registry value"),
    "RegDeleteValue": ("registry_modification", "Deletes a registry value"),
    "CreateService": ("service_control", "Creates a Windows service"),
    "StartService": ("service_control", "Starts a Windows service"),
    "OpenSCManager": ("service_control", "Opens the service manager"),
    "SetWindowsHookEx": ("hooking", "Installs a hook; used by keyloggers and injectors"),
    "GetAsyncKeyState": ("hooking", "Reads key state; used by keyloggers"),
    "GetKeyboardState": ("hooking", "Reads keyboard state; used by keyloggers"),
    "CryptEncrypt": ("crypto", "Encrypts data with CryptoAPI"),
    "CryptDecrypt": ("crypto", "Decrypts data with CryptoAPI"),
    "CryptAcquireContext": ("crypto", "Opens a CryptoAPI provider"),
    "BCryptEncrypt": ("crypto", "Encrypts data with CNG"),
    "AdjustTokenPrivileges": ("privilege", "Changes token privileges"),
    "OpenProcessToken": ("privilege", "Opens a process token"),
    "OpenProcess": ("process_access", "Opens another process"),
    "CreateToolhelp32Snapshot": ("process_access", "Lists processes or modules"),
    "ZwLoadDriver": ("kernel", "Loads a driver"),
    "ZwSetSystemInformation": ("kernel", "Changes system information; needs high rights"),
    "PsSetCreateProcessNotifyRoutine": ("kernel", "Registers a process-creation callback (driver)"),
    "PsSetLoadImageNotifyRoutine": ("kernel", "Registers an image-load callback (driver)"),
    "IoCreateDevice": ("kernel", "Creates a device object (driver)"),
    "MmGetSystemRoutineAddress": ("kernel", "Resolves a kernel routine at runtime (driver)"),
}


def load(data: bytes) -> pefile.PE:
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
        ]
    )
    return pe


def _ts(raw: int) -> Optional[str]:
    try:
        return datetime.fromtimestamp(raw, tz=timezone.utc).replace(microsecond=0).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def section_name(pe: pefile.PE, s) -> str:
    """The name; a long one (from GCC or Go) stands in a table behind the symbols, and the header holds only "/number"."""
    name = s.Name.rstrip(b"\x00").decode("latin-1")
    at = pe.FILE_HEADER.PointerToSymbolTable
    if at and name[:1] == "/" and name[1:].isdigit():
        p = at + 18 * pe.FILE_HEADER.NumberOfSymbols + int(name[1:])
        raw = bytes(pe.__data__[p:p + 100]).split(b"\0")[0]
        if raw and all(32 < c < 127 for c in raw):
            return raw.decode()
    return name


def describe_structure(pe: pefile.PE) -> dict:
    magic = pe.OPTIONAL_HEADER.Magic
    bits = 32 if magic == 0x10B else 64 if magic == 0x20B else None
    sections = []
    seen_ranges: dict = {}  # overlapping sections often share one raw range: count its bytes once
    for s in pe.sections:
        name = section_name(pe, s)
        rng = (int(s.PointerToRawData), int(s.SizeOfRawData))
        if rng not in seen_ranges:
            seen_ranges[rng] = shannon_range(pe.__data__, rng[0], rng[1])
        ent = seen_ranges[rng]
        sections.append(
            {
                "name": name,
                "virtual_address": hex(s.VirtualAddress),
                "virtual_size": int(s.Misc_VirtualSize),
                "raw_size": int(s.SizeOfRawData),
                "raw_offset": int(s.PointerToRawData) & ~0x1FF,  # the Windows loader rounds it down
                "entropy": ent,
                "characteristics": hex(s.Characteristics),
                "executable": bool(s.Characteristics & SCN_EXEC),
                "writable": bool(s.Characteristics & SCN_WRITE),
                "high_entropy": ent > HIGH_ENTROPY,
                "packer_name_match": name.strip().lower() in PACKER_SECTION_NAMES,
            }
        )
    raw_ts = int(pe.FILE_HEADER.TimeDateStamp)
    overlay, signature = describe_overlay_and_signature(pe)
    return {
        "overlay": overlay,
        "signature": signature,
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


SECURITY_DIR = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
RESOURCE_DIR = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]
MAX_RESOURCES = 200
MAX_RESOURCE_ENTROPY_BYTES = 8 * 1024 * 1024


def _symbols(data, at: int, n: int) -> bool:
    """Do these bytes look like a real symbol table? Nearly every entry names a section that can exist and a known kind of symbol."""
    k = good = seen = 0
    while k < min(n, 400):
        e = bytes(data[at + 18 * k:at + 18 * k + 18])
        if len(e) < 18:
            return False
        seen += 1
        good += -2 <= int.from_bytes(e[12:14], "little", signed=True) <= 200 and (e[16] <= 18 or 100 <= e[16] <= 107 or e[16] == 255) and e[17] < 20
        k += 1 + e[17]
    return good >= 0.9 * seen


def describe_overlay_and_signature(pe: pefile.PE) -> tuple[dict, dict]:
    """Overlay = bytes after the last section. Signature = the Authenticode blob in the security directory.

    The signature is checked offline (does it fit this exact file, who signed it). Trust in the signer is NOT
    established (no trust store, revocation or timestamp check), so "valid for this file" does not mean "trusted".
    """
    data = pe.__data__
    total = len(data)
    end = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
    for s in pe.sections:
        end = max(end, int(s.PointerToRawData) + int(s.SizeOfRawData))
    dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(dirs) > SECURITY_DIR:  # a damaged header can declare fewer directories
        sec = dirs[SECURITY_DIR]
        sig_off, sig_size = int(sec.VirtualAddress), int(sec.Size)
    else:
        sig_off, sig_size = 0, 0  # for this directory VirtualAddress is a FILE offset
    sig_ok = sig_size > 0 and 0 < sig_off < total and sig_off + sig_size <= total
    signature = {
        "present": bool(sig_size > 0),
        "verified": False,
        "offset": sig_off if sig_size else None,
        "size": sig_size if sig_size else None,
        "note": ("An Authenticode signature is present. MAMZO checks it offline (see verification); the signer is NOT checked against a trust store."
                 if sig_size else "No Authenticode signature found."),
    }
    if sig_size and not sig_ok:
        signature["note"] = "The security directory points outside the file (damaged or tampered header). Not verified."
    elif sig_size:
        from app.services.static_analysis import authenticode

        signature["verification"] = authenticode.verify(data, pe)
    overlay_end = sig_off if sig_ok and sig_off >= end else total
    ov_size = max(0, overlay_end - end) if end < total else 0
    after = total - (sig_off + sig_size) if sig_ok and sig_off >= end else 0  # bytes behind the signature: added after signing
    if after and not ov_size:
        end, ov_size = sig_off + sig_size, after
    overlay = {"present": ov_size > 0, "offset": hex(end) if ov_size else None, "size": ov_size}
    if ov_size:
        head = bytes(data[end:end + 8])
        overlay.update({"entropy": shannon_range(data, end, ov_size), "first_bytes": head.hex(),
                        "looks_like": magic_name(head)})
        at, n = pe.FILE_HEADER.PointerToSymbolTable, pe.FILE_HEADER.NumberOfSymbols
        if at == end and n:
            names = int.from_bytes(data[at + 18 * n:at + 18 * n + 4], "little")
            if 18 * n + names <= ov_size <= 18 * n + max(names, 4) + 512 and _symbols(data, at, n):
                overlay["looks_like"] = "symbol table of the compiler"
    if after:
        overlay["after_signature"] = after
    return overlay, signature


def magic_name(head: bytes) -> Optional[str]:
    if head[:2] == b"MZ":
        return "PE file"
    if head[:4] == b"PK\x03\x04":
        return "ZIP archive"
    if head[:4] == b"\x7fELF":
        return "ELF file"
    if head[:4] == b"Rar!":
        return "RAR archive"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7-Zip archive"
    return None


def list_resources(pe: pefile.PE) -> dict:
    """Resource entries (type, size, entropy). Flags resources that start with the PE magic ('MZ')."""
    try:
        pe.parse_data_directories(directories=[RESOURCE_DIR])
    except Exception as exc:  # damaged resource tree
        return {"error": f"resource directory not readable: {exc}", "entries": [], "truncated": False}
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    out, truncated = [], False
    if root is None:
        return {"error": None, "entries": [], "truncated": False}
    for t in root.entries:
        tname = pefile.RESOURCE_TYPE.get(t.id) if t.id is not None else str(t.name)
        tname = (tname or f"id {t.id}").replace("RT_", "")
        for n in getattr(getattr(t, "directory", None), "entries", []) or []:
            for lang in getattr(getattr(n, "directory", None), "entries", []) or []:
                d = getattr(lang, "data", None)
                if d is None:
                    continue
                if len(out) >= MAX_RESOURCES:
                    truncated = True
                    break
                rva, size = int(d.struct.OffsetToData), int(d.struct.Size)
                code = int(getattr(lang, "id", None) or 0)
                entry = {"type": tname, "name": str(n.name) if n.name is not None else str(n.id), "size": size,
                         "language": (str(pefile.LANG.get(code & 0x3FF, "")).replace("LANG_", "").capitalize() or f"0x{code:04x}") if code else "",
                         "entropy": None, "embedded_pe": False}
                try:
                    if 0 < size <= MAX_RESOURCE_ENTROPY_BYTES:
                        blob = pe.get_data(rva, size)
                        entry["entropy"] = shannon_range(blob)
                        at = int.from_bytes(blob[60:64], "little")
                        entry["embedded_pe"] = blob[:2] == b"MZ" and blob[at:at + 4] == b"PE\0\0"  # two letters alone can be any text
                except Exception:
                    pass
                out.append(entry)
            if truncated:
                break
        if truncated:
            break
    return {"error": None, "entries": out, "truncated": truncated}


def list_imports(pe: pefile.PE) -> list:
    out = []
    both = [(e, False) for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])] + [(e, True) for e in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", [])]
    for entry, delayed in both:  # a delay-loaded library is loaded when its first function is called
        funcs = []
        for imp in entry.imports:
            funcs.append(imp.name.decode("latin-1") if imp.name else f"ord{imp.ordinal}")
        out.append({"dll": entry.dll.decode("latin-1") if entry.dll else "?", "functions": funcs, **({"delayed": True} if delayed else {})})
    return out


def list_exports(pe: pefile.PE, cap: int = 2000) -> list:
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if not exp:
        return []
    names = [(s.name.decode("latin-1") if s.name else f"ord{s.ordinal}") + (f" -> {s.forwarder.decode('latin-1')}" if s.forwarder else "") for s in exp.symbols]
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
                out.append({"dll": lib["dll"], "function": fn, "category": hit[0], "note": hit[1], **{k: True for k in ("delayed", "managed") if lib.get(k)}})
    return out
