"""Step 7 of lecture 4 (Packing and Entropy). Produces indicators, not a verdict.

Besides entropy and section names it looks for two common packers/bundlers by their own markers:
UPX (magic and banner) and PyInstaller (archive cookie and bootloader strings). The PyInstaller table of
contents is listed, and the scripts and library archive inside are decompressed IN MEMORY (with size limits) to read
their strings and indicators. Nothing is written to disk, imported, unmarshalled or run.
"""
import re
import struct
import zlib

from app.services.static_analysis.sanitize import scrub
from app.services.static_analysis import deadline, strings_iocs
from app.services.static_analysis.entropy import is_sampled, shannon

UPX_MAGIC = b"UPX!"
UPX_BANNER = b"This file is packed with the UPX executable packer"
PYI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
PYI_BOOTLOADER_MARKERS = (b"pyi-runtime-tmpdir", b"_MEIPASS2", b"PYINSTALLER_RESET_ENVIRONMENT", b"pyi-windows-manifest-filename")

HEAD_SCAN = 16 * 1024 * 1024   # markers inside the program itself are near the start of the file
TAIL_SCAN = 4 * 1024 * 1024    # the PyInstaller cookie sits at the very end of the archive
MAX_TOC_ENTRIES = 5000
CONTENT_BUDGET = 64 * 1024 * 1024   # total bytes decompressed per sample
ENTRY_CAP = 16 * 1024 * 1024        # per script / archive
PYZ_MEMBER_CAP = 4 * 1024 * 1024
MAX_PYZ_MEMBERS = 3000
MAX_PYZ_ATTEMPTS = 4000
STR_MIN = 6
_ZLIB_HEAD = re.compile(rb"\x78[\x01\x5e\x9c\xda]")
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
    off, count, entries, raw = 0, 0, [], []
    while off + 18 <= len(toc) and count < MAX_TOC_ENTRIES:
        (esize,) = struct.unpack_from("!I", toc, off)
        if esize < 18 or off + esize > len(toc):
            info["parse_error"] = "table of contents is damaged"
            break
        _pos, cmp_size, raw_size, flag, typ = struct.unpack_from("!IIIBc", toc, off + 4)
        name = toc[off + 18:off + esize].split(b"\x00")[0].decode("utf-8", "replace")
        name = scrub(name)
        count += 1
        raw.append((_pos, cmp_size, raw_size, flag, typ.decode("latin-1"), name))
        if len(entries) < LIST_LIMIT:
            t = typ.decode("latin-1")
            entries.append({"name": name, "type": TYPE_NAMES.get(t, t), "size": raw_size, "compressed": bool(flag)})
        off += esize
    info["entry_count"] = count
    info["entries"] = entries
    info["_raw"], info["_pkg_start"] = raw, pkg_start
    info["truncated"] = count > len(entries) or count >= MAX_TOC_ENTRIES
    return info


# One combined pattern: a single search per step, so a pattern that never matches cannot make every step rescan the blob.
_MARSHAL_STR = re.compile(rb"[\x7a\x5a\xfa\xda](?P<s>[\x06-\xff])|[\x61\x41\xe1\xc1\x75\x74\xf5\xf4](?P<l>[\x00-\xff]{2})\x00\x00")
MARSHAL_SCAN_CAP = 4 * 1024 * 1024
_PRINTABLE = re.compile(rb"[\x20-\x7e\x80-\xff]*")


def marshal_strings(blob: bytes, min_len: int = STR_MIN, cap: int = 400) -> dict:
    """String constants of a marshalled code object, read as plain bytes (the data is never unmarshalled or run).
    Knowing the length prefix means no stray type byte is glued to the end of a string."""
    blob = blob[:MARSHAL_SCAN_CAP]
    found, pos, n, steps = [], 0, len(blob), 0
    while pos < n and len(found) <= cap:
        steps += 1
        if steps % 1000 == 0:
            deadline.check()
        m = _MARSHAL_STR.search(blob, pos)
        if m is None:
            break
        at = m.start()
        if m.group("s") is not None:
            head, ln = 1, m.group("s")[0]
        else:
            head, ln = 4, int.from_bytes(m.group("l"), "little")
        start = at + 1 + head
        if ln >= min_len and start + ln <= n and _PRINTABLE.fullmatch(blob, start, start + ln):
            body = blob[start:start + ln]
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError:
                text = None
            if text and text.isprintable():
                found.append(scrub(text)[:300])
                pos = at + 1 + head + ln
                continue
        pos = at + 1
    if not found:  # not marshal data after all: plain printable runs
        return strings_iocs.extract_strings(blob, min_len, cap)
    return {"ascii": found[:cap], "utf16": [], "truncated": len(found) > cap}


def _inflate(blob: bytes, cap: int) -> tuple[bytes | None, int]:
    """One zlib stream, at most `cap` bytes out. Returns (bytes or None, input bytes used)."""
    d = zlib.decompressobj()
    try:
        out = d.decompress(blob, cap)
    except zlib.error:
        return None, 0
    if not d.eof and len(out) < cap:  # cut-off stream
        return None, 0
    return out, len(blob) - len(d.unused_data)


def _merge_iocs(into: dict, new: dict, cap: int = 200) -> None:
    for k, vals in new.items():
        cur = into.setdefault(k, [])
        for v in vals:
            if v not in cur and len(cur) < cap:
                cur.append(v)


def _read_content(data, pkg_start: int, raw: list) -> dict:
    """Strings and indicators from the scripts and the library archive, decompressed in memory only."""
    budget, scripts, notes = CONTENT_BUDGET, [], []
    pyz = {"archives": 0, "members": 0, "iocs": {}}
    total = 0
    for pos, cmp_size, raw_size, flag, typ, name in raw:
        if typ not in ("s", "m", "M", "z", "Z"):
            continue  # binaries and data files are not opened
        if budget <= 0:
            notes.append("size budget used up: the remaining entries were not read")
            break
        start = pkg_start + pos
        if cmp_size <= 0 or start < 0 or start + cmp_size > len(data) or cmp_size > ENTRY_CAP:
            notes.append(f"{name}: skipped (outside the file or too large)")
            continue
        blob = bytes(data[start:start + cmp_size])
        if flag:
            blob, _used = _inflate(blob, min(ENTRY_CAP, budget))
            if blob is None:
                notes.append(f"{name}: could not be decompressed")
                continue
        budget -= len(blob)
        total += len(blob)
        if typ in ("s", "m", "M"):
            strs = marshal_strings(blob, STR_MIN, 400)
            scripts.append({"name": name, "type": TYPE_NAMES.get(typ, typ), "size": len(blob),
                            "runtime_hook": name.startswith("pyi"),
                            "strings_sample": [x for x in strs["ascii"] if len(x) >= 8][:40],
                            "iocs": strings_iocs.find_iocs(strs)})
        else:
            pyz["archives"] += 1
            pos2, attempts, view = 0, 0, memoryview(blob)
            while pyz["members"] < MAX_PYZ_MEMBERS and budget > 0 and attempts < MAX_PYZ_ATTEMPTS:
                m = _ZLIB_HEAD.search(blob, pos2)
                if m is None:
                    break
                attempts += 1
                deadline.check()
                out, used = _inflate(view[m.start():m.start() + PYZ_MEMBER_CAP], min(PYZ_MEMBER_CAP, budget))
                budget -= 4096  # every attempt costs a little, so a file full of false headers cannot spin forever
                if out is None or used == 0:
                    pos2 = m.start() + 1
                    continue
                pos2 = m.start() + used
                pyz["members"] += 1
                budget -= len(out)
                total += len(out)
                _merge_iocs(pyz["iocs"], strings_iocs.find_iocs(marshal_strings(out, STR_MIN, 200)))
            if attempts >= MAX_PYZ_ATTEMPTS:
                notes.append(f"{name}: stopped after {MAX_PYZ_ATTEMPTS} header attempts (possible decoy data)")
    return {"decompressed_bytes": total, "scripts": scripts[:50], "pyz": pyz, "notes": notes[:20],
            "note": ("Read in memory only: nothing was written to disk, imported or run. The library archive (pyz) holds the program's own "
                     "modules together with Python's standard library, so expect noise such as documentation URLs there.")}


def merge_script_iocs(iocs: dict, pk: dict) -> dict:
    """Add indicators found in the app's own scripts (not PyInstaller hooks, not the library archive) to the sample's IOCs."""
    content = ((pk.get("pyinstaller") or {}).get("content")) or {}
    added = {}
    for sc in content.get("scripts", []):
        if sc["runtime_hook"] or sc["type"] != "script":
            continue
        for k, vals in sc["iocs"].items():
            for v in vals:
                if v not in iocs.get(k, []) and len(iocs.get(k, [])) < 200:
                    iocs.setdefault(k, []).append(v)
                    added.setdefault(k, []).append(v)
    if content:
        content["merged_into_iocs"] = added
    return iocs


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
            raw, pkg_start = out["archive"].pop("_raw", []), out["archive"].pop("_pkg_start", 0)
            out["content"] = _read_content(data, pkg_start, raw) if raw else None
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
        if s["high_entropy"] and not (s["name"].startswith((".zdebug_", ".debug_")) and not s.get("executable")):  # compilers compress the debug part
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
                           "detail": f"{what} found. " + ("The file was probably packed with UPX (not unpacked by MAMZO)" if upx["banner_found"] and upx["magic_offset"] is not None or any(s["packer_name_match"] for s in (structure or {}).get("sections", []))
                                                                  else "One such text alone also appears in tools that look for UPX, so this is not enough to call the file packed")})

    pyi = _find_pyinstaller(data)
    if pyi:
        arc = pyi["archive"] or {}
        if pyi["cookie_found"] and arc.get("entry_count"):
            detail = (f"PyInstaller archive found: {arc['entry_count']} entries listed"
                      + (f", Python library {arc['python_library']}" if arc.get("python_library") else "")
                      + ". Contents were read in memory only, never run. Many legitimate programs use PyInstaller")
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
