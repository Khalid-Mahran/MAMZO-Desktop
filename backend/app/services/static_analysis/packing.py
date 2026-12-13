"""Step 7 of lecture 4 (Packing and Entropy). Produces indicators, not a verdict.

Besides entropy and section names it looks for two common packers/bundlers by their own markers:
UPX (magic and banner) and PyInstaller (archive cookie and bootloader strings). The PyInstaller table of
contents is READ and listed, but nothing is extracted, decompressed or run.
"""
import struct

from app.services.static_analysis.entropy import is_sampled, shannon

UPX_MAGIC = b"UPX!"
UPX_BANNER = b"This file is packed with the UPX executable packer"
PYI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
PYI_BOOTLOADER_MARKERS = (b"pyi-runtime-tmpdir", b"_MEIPASS2", b"PYINSTALLER_RESET_ENVIRONMENT", b"pyi-windows-manifest-filename")

HEAD_SCAN = 16 * 1024 * 1024   # markers inside the program itself are near the start of the file
TAIL_SCAN = 4 * 1024 * 1024    # the PyInstaller cookie sits at the very end of the archive
MAX_TOC_ENTRIES = 5000
LIST_LIMIT = 300
TYPE_NAMES = {"b": "binary", "z": "pyz archive", "Z": "pyz archive", "m": "python module", "M": "python package",
              "s": "script", "x": "data", "d": "dependency", "o": "runtime option", "l": "zlib library"}


def _find_upx(data) -> dict | None:
    head = bytes(data[:HEAD_SCAN])
    magic, banner = head.find(UPX_MAGIC), head.find(UPX_BANNER)
    if magic < 0 and banner < 0:
        return None
    return {"magic_offset": magic if magic >= 0 else None, "banner_found": banner >= 0}


def _pyi_cookie(data) -> tuple[int, int] | None:
    """Returns (cookie offset, cookie size) or None."""
    n = len(data)
    start = max(0, n - TAIL_SCAN)
    pos = bytes(data[start:]).rfind(PYI_MAGIC)
    if pos < 0:
        return None
    pos += start
    # PyInstaller 2.1+ cookie: magic, pkg length, toc offset, toc length, python version, 64-byte library name.
    # PyInstaller 2.0 cookie stops after the python version (24 bytes).
    if pos + 88 <= n and b"python" in bytes(data[pos + 24:pos + 88]).lower():
        return pos, 88
    if pos + 24 <= n:
        return pos, 24
    return None


def _read_pyi_toc(data, pos: int, size: int) -> dict:
    n = len(data)
    magic, pkg_len, toc_off, toc_len, pyver = struct.unpack("!8sIIII", bytes(data[pos:pos + 24]))
    lib = ""
    if size == 88:
        lib = bytes(data[pos + 24:pos + 88]).split(b"\x00")[0].decode("latin-1", "replace")
    info = {"cookie_offset": pos, "python_version_code": pyver, "python_library": lib or None,
            "package_length": pkg_len, "entries": [], "entry_count": 0, "truncated": False, "parse_error": None}
    pkg_start = pos + size - pkg_len
    toc_start = pkg_start + toc_off
    if pkg_len <= 0 or pkg_start < 0 or toc_off <= 0 or toc_len <= 0 or toc_start < 0 or toc_start + toc_len > n:
        info["parse_error"] = "archive header points outside the file"
        return info
    toc = bytes(data[toc_start:toc_start + toc_len])
    off, count, entries = 0, 0, []
    while off + 18 <= len(toc) and count < MAX_TOC_ENTRIES:
        (esize,) = struct.unpack_from("!I", toc, off)
        if esize < 18 or off + esize > len(toc):
            info["parse_error"] = "table of contents is damaged"
            break
        _pos, cmp_size, raw_size, flag, typ = struct.unpack_from("!IIIBc", toc, off + 4)
        name = toc[off + 18:off + esize].split(b"\x00")[0].decode("utf-8", "replace")
        count += 1
        if len(entries) < LIST_LIMIT:
            t = typ.decode("latin-1")
            entries.append({"name": name, "type": TYPE_NAMES.get(t, t), "size": raw_size, "compressed": bool(flag)})
        off += esize
    info["entry_count"] = count
    info["entries"] = entries
    info["truncated"] = count > len(entries) or count >= MAX_TOC_ENTRIES
    return info


def _find_pyinstaller(data) -> dict | None:
    cookie = _pyi_cookie(data)
    head = bytes(data[:HEAD_SCAN])
    markers = [m.decode() for m in PYI_BOOTLOADER_MARKERS if m in head]
    if cookie is None and not markers:
        return None
    out = {"cookie_found": cookie is not None, "bootloader_markers": markers, "archive": None}
    if cookie is not None:
        try:
            out["archive"] = _read_pyi_toc(data, *cookie)
        except (struct.error, ValueError):
            out["archive"] = {"parse_error": "archive header could not be read", "entries": [], "entry_count": 0}
    return out


# Section names these packers/protectors are known to use. A name can be forged or reused, so a match is a hint, not proof.
KNOWN_PACKER_SECTIONS = {
    ".aspack": "ASPack", ".adata": "ASPack",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".themida": "Themida/WinLicense", ".winlice": "Themida/WinLicense",
    "pec2": "PECompact", "pec2mo": "PECompact", "pec2to": "PECompact",
    ".petite": "Petite",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack",
    ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
}


def assess(data: bytes, structure: dict | None) -> dict:
    indicators = []
    for s in (structure or {}).get("sections", []):
        packer = KNOWN_PACKER_SECTIONS.get(s["name"].strip().strip("\x00").lower())
        if packer:
            indicators.append({"type": "known_packer_section", "section": s["name"], "packer": packer,
                               "detail": f"section name used by {packer} (a name alone is not proof)"})
        if s["high_entropy"]:
            indicators.append(
                {
                    "type": "high_section_entropy",
                    "section": s["name"],
                    "detail": f"entropy {s['entropy']} > 7.0 (lecture 4 threshold)",
                }
            )
        if s["packer_name_match"]:
            indicators.append(
                {"type": "packer_section_name", "section": s["name"], "detail": "section name used by UPX"}
            )

    upx = _find_upx(data)
    if upx:
        what = "UPX banner and UPX! magic" if upx["banner_found"] and upx["magic_offset"] is not None else (
            "UPX banner" if upx["banner_found"] else "UPX! magic")
        indicators.append({"type": "upx_marker", "section": None,
                           "detail": f"{what} found. The file was probably packed with UPX (not unpacked by MAMZO)"})

    pyi = _find_pyinstaller(data)
    if pyi:
        arc = pyi["archive"] or {}
        if pyi["cookie_found"] and arc.get("entry_count"):
            detail = (f"PyInstaller archive found: {arc['entry_count']} entries listed"
                      + (f", Python library {arc['python_library']}" if arc.get("python_library") else "")
                      + ". Contents are listed only, not extracted. Many legitimate programs use PyInstaller")
        elif pyi["cookie_found"]:
            detail = "PyInstaller archive marker found but its table of contents could not be read"
        else:
            detail = "PyInstaller bootloader strings found (no archive marker). Many legitimate programs use PyInstaller"
        indicators.append({"type": "pyinstaller_bundle", "section": None, "detail": detail})

    return {
        "overall_entropy": shannon(data),
        "entropy_note": "estimated from 16 evenly spaced 4 MB windows (large file)" if is_sampled(len(data)) else "all bytes counted",
        "indicators": indicators,
        "upx": upx,
        "pyinstaller": pyi,
        "assessment": "indicators present: confirm with a packer detector (e.g. Detect-It-Easy)"
        if indicators
        else "no packing indicators found by these checks",
    }
