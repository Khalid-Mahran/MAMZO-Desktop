"""Step 2 of lecture 4 (Initial Triage): hashes and file-type signature.

Pure functions over bytes. Nothing here executes or interprets the sample as code.
"""
import hashlib
import struct


def compute_hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def sniff_type(data: bytes) -> dict:
    """Identify the container format from magic bytes only."""
    magic = data[:4].hex()
    if data[:2] == b"MZ" and _has_pe_signature(data):
        fmt, desc = "PE", "PE executable (Windows)"
    elif data[:2] == b"MZ":
        fmt, desc = "MZ", "MZ/DOS executable (no PE header found)"
    elif data[:4] == b"\x7fELF":
        fmt, desc = "ELF", "ELF executable (Linux/Unix)"
    elif data[:4] == b"%PDF":
        fmt, desc = "PDF", "PDF document"
    elif data[:4] == b"PK\x03\x04":
        fmt, desc = "ZIP", "ZIP container (also used by docx/xlsx/jar/apk)"
    elif data[:2] == b"#!":
        fmt, desc = "SCRIPT", "Script with shebang"
    else:
        fmt, desc = "UNKNOWN", "Unrecognized format"
    return {"format": fmt, "description": desc, "magic_bytes": magic}


def _has_pe_signature(data: bytes) -> bool:
    if len(data) < 0x40:
        return False
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    return 0 < e_lfanew <= len(data) - 4 and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
