"""Any-file inspector: what is this file, and is there a program hidden inside it?

Bytes only: nothing here executes, loads or imports the file. A Windows program (PE) or Linux program (ELF) is looked for by
its header structure (not by two letters), and a found PE is cut out in memory and scored by the same pre-trained EMBER2024
model used everywhere else in MAMZO. What it cannot see: data hidden inside pixels (steganography), and programs that are
compressed or encrypted inside the file and only unpacked when something runs them.
"""
import math
import re
import struct

from app.services.static_analysis import ml_ember, triage

MAX_BYTES = 200 * 1024 * 1024  # in-memory limit for this check
MAX_SCORED = 5                 # programs scored per file (each takes a model run)
MAX_FOUND = 12
MAX_CANDIDATES = 50000         # "MZ" / ELF markers examined per file
MACHINES = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0x1C4: "ARM", 0xAA64: "ARM64", 0x200: "IA-64", 0x1F0: "PowerPC", 0x166: "MIPS"}
VERDICT_MALICIOUS = 0.90
VERDICT_SUSPICIOUS = 0.50

CAUTION = ("Hidden data inside pixels or sound (steganography) and programs that are compressed or encrypted inside the file cannot be "
           "seen by a static scan.")
_SCORE_NOTE = " The percentage is the EMBER2024 model score of the program that was found; it is not a probability and not proof."


def _u16(d, o, be=False):
    return struct.unpack_from(">H" if be else "<H", d, o)[0]


def _u32(d, o, be=False):
    return struct.unpack_from(">I" if be else "<I", d, o)[0]


def _u64(d, o, be=False):
    return struct.unpack_from(">Q" if be else "<Q", d, o)[0]


# ---------------------------------------------------------------- what is it

def identify(data) -> dict:
    """Name the format from its first bytes. kind is one of: program, image, document, archive, media, text, other."""
    h = bytes(data[:16])
    if h[:2] == b"MZ":
        pe = _pe_at(data, 0)
        return {"format": "PE", "kind": "program", "description": "Windows program (PE)" if pe else "MZ/DOS program (no valid PE header)"}
    if h[:4] == b"\x7fELF":
        return {"format": "ELF", "kind": "program", "description": "Linux/Unix program (ELF)"}
    if h[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return {"format": "MACHO", "kind": "program", "description": "macOS program (Mach-O)"}
    table = (
        (b"\x89PNG\r\n\x1a\n", "PNG", "image", "PNG image"),
        (b"\xff\xd8\xff", "JPEG", "image", "JPEG image"),
        (b"GIF87a", "GIF", "image", "GIF image"),
        (b"GIF89a", "GIF", "image", "GIF image"),
        (b"\x00\x00\x01\x00", "ICO", "image", "Windows icon"),
        (b"II*\x00", "TIFF", "image", "TIFF image"),
        (b"MM\x00*", "TIFF", "image", "TIFF image"),
        (b"%PDF-", "PDF", "document", "PDF document"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE", "document", "Old Office document (Word/Excel/PowerPoint 97-2003)"),
        (b"{\\rtf", "RTF", "document", "RTF document"),
        (b"PK\x03\x04", "ZIP", "archive", "ZIP container (also docx/xlsx/jar/apk)"),
        (b"PK\x05\x06", "ZIP", "archive", "Empty ZIP"),
        (b"Rar!\x1a\x07", "RAR", "archive", "RAR archive"),
        (b"7z\xbc\xaf\x27\x1c", "7Z", "archive", "7-Zip archive"),
        (b"\x1f\x8b", "GZIP", "archive", "GZIP data"),
        (b"BZh", "BZIP2", "archive", "BZIP2 data"),
        (b"\xfd7zXZ\x00", "XZ", "archive", "XZ data"),
        (b"ID3", "MP3", "media", "MP3 audio"),
        (b"OggS", "OGG", "media", "Ogg media"),
        (b"fLaC", "FLAC", "media", "FLAC audio"),
        (b"\x1a\x45\xdf\xa3", "MKV", "media", "Matroska/WebM video"),
    )
    for magic, fmt, kind, desc in table:
        if h.startswith(magic):
            return {"format": fmt, "kind": kind, "description": desc}
    if h[:2] == b"BM" and len(data) >= 26 and _u32(data, 14) in (12, 40, 52, 56, 108, 124):
        return {"format": "BMP", "kind": "image", "description": "BMP image"}
    if h[:4] == b"RIFF" and len(data) >= 12:
        sub = bytes(data[8:12])
        names = {b"WEBP": ("WEBP", "image", "WebP image"), b"WAVE": ("WAV", "media", "WAV audio"), b"AVI ": ("AVI", "media", "AVI video")}
        if sub in names:
            f, k, d = names[sub]
            return {"format": f, "kind": k, "description": d}
    if bytes(data[4:8]) == b"ftyp":
        return {"format": "MP4", "kind": "media", "description": "MP4/MOV media"}
    if h[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") or (h[:4] == b"\xca\xfe\xba\xbe" and int.from_bytes(data[4:8], "big") < 40):  # a Java class has its version there, 45 or more
        return {"format": "MACHO", "kind": "program", "description": "macOS program (Mach-O)"}
    if h[:2] == b"#!":
        return {"format": "SCRIPT", "kind": "text", "description": "Script with a shebang line"}
    if _looks_like_text(data):
        return {"format": "TEXT", "kind": "text", "description": "Plain text"}
    return {"format": "UNKNOWN", "kind": "other", "description": "Unrecognized binary data"}


def _looks_like_text(data) -> bool:
    sample = bytes(data[:4096])
    if not sample or b"\x00" in sample:
        return False
    bad = sum(1 for b in sample if b < 9 or 13 < b < 32)
    return bad / len(sample) < 0.02


# ------------------------------------------------- where does the file end

def container_end(data, fmt: str):
    """Offset where the file's own format ends, or None if it cannot be told. Anything after it is extra data."""
    try:
        return {"PNG": _png_end, "JPEG": _jpeg_end, "GIF": _gif_end, "BMP": _bmp_end, "PDF": _pdf_end, "ZIP": _zip_end}.get(fmt, lambda d: None)(data)
    except (struct.error, IndexError):
        return None


def _png_end(d):
    pos, n = 8, len(d)
    for _ in range(n // 12 + 1):
        if pos + 12 > n:
            return None
        length, kind = _u32(d, pos, True), bytes(d[pos + 4:pos + 8])
        if length > 0x7FFFFFFF:
            return None
        pos += 12 + length
        if kind == b"IEND":
            return pos if pos <= n else None
    return None


_JPEG_MARKER = re.compile(rb"\xff[\x01-\xcf\xd8-\xfe]")


def _jpeg_end(d):
    n, pos = len(d), 2
    for _ in range(200000):
        if pos + 2 > n or d[pos] != 0xFF:
            return None
        while pos + 1 < n and d[pos + 1] == 0xFF:  # fill bytes
            pos += 1
        marker = d[pos + 1]
        if marker == 0xD9:
            return pos + 2
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:
            pos += 2
            continue
        if pos + 4 > n:
            return None
        pos += 2 + _u16(d, pos + 2, True)
        if marker == 0xDA:  # entropy-coded scan data: runs to the next real marker
            m = _JPEG_MARKER.search(d, pos)
            if m is None:
                return None
            pos = m.start()
    return None


def _sub_blocks(d, pos):
    n = len(d)
    while True:
        if pos >= n:
            return None
        size = d[pos]
        pos += 1 + size
        if size == 0:
            return pos


def _gif_end(d):
    n = len(d)
    if n < 14:
        return None
    pos = 13
    if d[10] & 0x80:
        pos += 3 * (2 ** ((d[10] & 7) + 1))
    for _ in range(100000):
        if pos >= n:
            return None
        b = d[pos]
        if b == 0x3B:
            return pos + 1
        if b == 0x21:
            pos = _sub_blocks(d, pos + 2)
        elif b == 0x2C:
            flags = d[pos + 9]
            pos += 10
            if flags & 0x80:
                pos += 3 * (2 ** ((flags & 7) + 1))
            pos = _sub_blocks(d, pos + 1)
        else:
            return None
        if pos is None:
            return None
    return None


def _bmp_end(d):
    size = _u32(d, 2)
    return size if 26 <= size <= len(d) else None


def _pdf_end(d):
    i = d.rfind(b"%%EOF")
    if i < 0:
        return None
    j = i + 5
    while j < len(d) and d[j] in b"\r\n \t":
        j += 1
    return j


def _zip_end(d):
    i = d.rfind(b"PK\x05\x06")
    if i < 0 or i + 22 > len(d):
        return None
    end = i + 22 + _u16(d, i + 20)
    return end if end <= len(d) else None


# ------------------------------------------------ programs inside the bytes

def _pe_at(d, off):
    """A real PE starting at off (headers checked, not just 'MZ'): dict with its size, or None."""
    n = len(d)
    if off + 0x40 > n:
        return None
    lf = _u32(d, off + 0x3C)
    if not 0x40 <= lf <= 0x10000 or off + lf + 24 > n or bytes(d[off + lf:off + lf + 4]) != b"PE\x00\x00":
        return None
    p = off + lf
    machine, nsec, optsize = _u16(d, p + 4), _u16(d, p + 6), _u16(d, p + 20)
    chars = _u16(d, p + 22)
    if machine not in MACHINES or not 1 <= nsec <= 96 or not 96 <= optsize <= 2048:
        return None
    opt = p + 24
    if opt + optsize > n or _u16(d, opt) not in (0x10B, 0x20B):
        return None
    pe32plus = _u16(d, opt) == 0x20B
    sec = opt + optsize
    if sec + 40 * nsec > n:
        return None
    end = _u32(d, opt + 60)  # SizeOfHeaders
    for i in range(nsec):
        s = sec + 40 * i
        raw, ptr = _u32(d, s + 16), _u32(d, s + 20)
        if raw and ptr:
            end = max(end, ptr + raw)
    dd = opt + (112 if pe32plus else 96)
    if optsize >= (112 if pe32plus else 96) + 40:  # certificate table sits after the last section on disk
        c_off, c_size = _u32(d, dd + 4 * 8), _u32(d, dd + 4 * 8 + 4)
        if c_off and c_size:
            end = max(end, c_off + c_size)
    end = min(end, n - off)
    if end < 0x40:
        return None
    return {"size": end, "machine": MACHINES[machine], "bits": 64 if pe32plus else 32, "is_dll": bool(chars & 0x2000)}


def _elf_at(d, off):
    n = len(d)
    if off + 64 > n or bytes(d[off:off + 4]) != b"\x7fELF":
        return None
    cls, enc, ver = d[off + 4], d[off + 5], d[off + 6]
    if cls not in (1, 2) or enc not in (1, 2) or ver != 1:
        return None
    be = enc == 2
    if _u16(d, off + 16, be) not in (1, 2, 3, 4) or not 1 <= _u16(d, off + 18, be) <= 260:
        return None
    end = 64 if cls == 2 else 52
    try:
        if cls == 2:
            phoff, shoff = _u64(d, off + 32, be), _u64(d, off + 40, be)
            phent, phnum = _u16(d, off + 54, be), _u16(d, off + 56, be)
            shent, shnum = _u16(d, off + 58, be), _u16(d, off + 60, be)
        else:
            phoff, shoff = _u32(d, off + 28, be), _u32(d, off + 32, be)
            phent, phnum = _u16(d, off + 42, be), _u16(d, off + 44, be)
            shent, shnum = _u16(d, off + 46, be), _u16(d, off + 48, be)
        if shoff and shnum:
            end = max(end, shoff + shent * shnum)
        for i in range(min(phnum, 256)):
            q = off + phoff + i * phent
            if q + phent > n:
                break
            if cls == 2:
                end = max(end, _u64(d, q + 8, be) + _u64(d, q + 32, be))
            else:
                end = max(end, _u32(d, q + 4, be) + _u32(d, q + 16, be))
    except struct.error:
        pass
    end = min(end, n - off)
    return {"size": end, "bits": 64 if cls == 2 else 32}


def find_programs(data) -> list:
    """Every Windows (PE) or Linux (ELF) program inside the bytes, outside the ones already found, in file order."""
    found, pos, seen = [], 0, 0
    buf = data if isinstance(data, (bytes, bytearray)) else bytes(data)
    cands = sorted(set(_all(buf, b"MZ")[:MAX_CANDIDATES]) | set(_all(buf, b"\x7fELF")[:MAX_CANDIDATES]))
    for off in cands:
        seen += 1
        if off < pos or len(found) >= MAX_FOUND:
            continue
        try:
            info = _pe_at(buf, off) if buf[off:off + 2] == b"MZ" else _elf_at(buf, off)
        except struct.error:
            info = None
        if not info:
            continue
        fmt = "PE" if buf[off:off + 2] == b"MZ" else "ELF"
        found.append({"format": fmt, "offset": off, "size": info["size"], "bits": info["bits"], "machine": info.get("machine"), "is_dll": info.get("is_dll"),
                      "whole_file": off == 0})
        pos = off + info["size"]
    return found


def _all(buf, needle):
    out, i = [], buf.find(needle)
    while i >= 0 and len(out) < MAX_CANDIDATES:
        out.append(i)
        i = buf.find(needle, i + 1)
    return out


def _embedded_archives(data, start) -> list:
    """ZIP, RAR and 7-Zip signatures after the start of an image or unknown file (only the ones with a sane header)."""
    out = []
    buf = data if isinstance(data, (bytes, bytearray)) else bytes(data)
    for sig, name in ((b"PK\x03\x04", "ZIP"), (b"Rar!\x1a\x07", "RAR"), (b"7z\xbc\xaf\x27\x1c", "7-Zip")):
        i = buf.find(sig, start)
        while i >= 0 and len(out) < 5:
            ok = True
            if name == "ZIP":
                try:
                    ok = i + 30 <= len(buf) and _u16(buf, i + 4) <= 63 and _u16(buf, i + 8) in (0, 8, 9, 12, 14, 93, 95, 98) and 0 < _u16(buf, i + 26) < 1024
                except struct.error:
                    ok = False
            if ok:
                out.append({"format": name, "offset": i})
            i = buf.find(sig, i + 1)
    return out


# ------------------------------------------------------------- the verdict

def percent_of(p: float) -> int:
    return min(100, math.floor(round(p * 100, 6)))


def light_for(prob) -> str:
    """red / amber / green for a model score; grey when there is none."""
    if prob is None:
        return "grey"
    return "red" if prob >= VERDICT_MALICIOUS else "amber" if prob >= VERDICT_SUSPICIOUS else "green"


_SCRIPT_NAME = re.compile(r"\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|sh|py|pyw|pl|rb|php|lnk|reg|scr|jar)$", re.I)

_PLAIN_NAME = re.compile(r"\.(?:txt|csv|tsv|log|md|json|ini)$", re.I)  # opening these shows text and starts nothing


def _verdict(execs: list, ident: dict, name: str = "") -> dict:
    scored = [e for e in execs if (e.get("ml") or {}).get("available")]
    if scored:
        top = max(scored, key=lambda e: e["ml"]["malicious_probability"])
        p = top["ml"]["malicious_probability"]
        light = light_for(p)
        label = {"red": "Likely malicious", "amber": "Suspicious", "green": "No strong sign (this does not mean safe)"}[light]
        where = "The file itself" if top["whole_file"] else f"The program hidden at byte {top['offset']}"
        return {"light": light, "label": label, "percent": percent_of(p), "basis": f"{where} scored {int(p * 1000) / 1000:.3f} with the EMBER2024 model.", "caution": CAUTION + _SCORE_NOTE}
    pes = [e for e in execs if e["format"] == "PE"]
    if pes:
        reason = (pes[0].get("ml") or {}).get("reason", "not scored")
        return {"light": "grey", "label": "No verdict", "percent": None, "basis": f"A Windows program was found but it could not be scored ({reason}).", "caution": CAUTION}
    if execs:
        return {"light": "grey", "label": "No verdict", "percent": None,
                "basis": "A program was found, but the model only scores Windows (PE) programs.", "caution": CAUTION}
    if ident["kind"] == "archive":
        how = "Open it with Choose files: MAMZO then reads every file in it (a password goes in the box above)." if ident["format"] == "ZIP" else "Unpack it first and choose the files in it."
        return {"light": "grey", "label": "Not checked: this is an archive", "percent": None, "basis": "The contents are compressed, so they were NOT checked here. " + how, "caution": CAUTION}
    if ident["format"] == "SCRIPT" or _SCRIPT_NAME.search(name):
        return {"light": "grey", "label": "No verdict", "percent": None,
                "basis": "This is a script or another file that can run commands. The model only scores Windows (PE) programs, so read it before you run it.", "caution": CAUTION}
    if ident["kind"] == "program":
        return {"light": "grey", "label": "Not checked: a macOS program", "percent": None, "basis": "MAMZO reads Windows and Linux programs only.", "caution": CAUTION}
    if ident["kind"] not in ("image", "media") and not (ident["kind"] == "text" and _PLAIN_NAME.search(name)):
        return {"light": "grey", "label": "Not checked: no program found", "percent": None,
                "basis": f"No program was found inside ({ident['description']}). Files like this can hold macros, scripts or links that start something, and those are not checked here.", "caution": CAUTION}
    what = "This file is not a program and no program was found inside it" if ident["kind"] != "program" else "No valid program found"
    return {"light": "green", "label": "No program found", "percent": None, "basis": what + ".", "caution": CAUTION}


def _with_answer(verdict: dict, answer: dict, scored: bool) -> dict:
    """The light stays what the model says about a program. Without one, the words come from what was found in the document."""
    if scored:
        return verdict
    first = next((f["text"] for f in answer["findings"] if f["level"] != "info"), None) or next((u["where"] + ": " + u["why"] for u in answer["unread"]), answer["why_en"])
    return {**verdict, "light": "grey" if answer["step"] != "quiet" or verdict["light"] != "green" else "green", "label": answer["label_en"], "percent": None, "basis": first,
            "caution": "This answer comes from what stands in the file, not from the model, and it has no percentage. " + answer["why_en"]}


def inspect(name: str, data) -> dict:
    """Never raises on odd input. data may be bytes or a read-only mmap."""
    buf = data if isinstance(data, (bytes, bytearray)) else bytes(data)
    ident = identify(buf)
    execs = find_programs(buf)
    end = container_end(buf, ident["format"])
    if ident["kind"] == "program" and execs and execs[0]["offset"] == 0:
        end = execs[0]["size"]  # for a program, "the file" ends where the program ends
    findings = []
    for i, e in enumerate(execs):
        e["location"] = ("the whole file" if e["whole_file"] else
                         f"appended after the end of the {ident['description'].lower()}" if end is not None and e["offset"] >= end else
                         f"inside the {ident['description'].lower()}")
        e["sha256"] = triage.compute_hashes(buf[e["offset"]:e["offset"] + e["size"]])["sha256"]
        if e["format"] == "PE" and i < MAX_SCORED:
            e["ml"] = ml_ember.score(buf[e["offset"]:e["offset"] + e["size"]])
        elif e["format"] == "PE":
            e["ml"] = {"available": False, "reason": f"only the first {MAX_SCORED} programs in a file are scored"}
        else:
            e["ml"] = {"available": False, "reason": "the model scores Windows (PE) programs only"}
        if not e["whole_file"]:
            findings.append({"level": "high", "text": f"A {e['format']} program ({e['bits']}-bit{', DLL' if e.get('is_dll') else ''}, {e['size']} bytes) is {e['location']}, at byte {e['offset']}."})
    extra = None
    if end is not None and end < len(buf):
        rest = buf[end:]
        extra = {"offset": end, "size": len(rest), "starts_as": identify(rest)["description"]}
        if not any(e["offset"] >= end for e in execs):
            findings.append({"level": "info", "text": f"{len(rest)} bytes follow the end of the {ident['description'].lower()} (looks like: {extra['starts_as']}). Some cameras and tools add such trailers; it is not a program."})
        else:
            findings.append({"level": "warn", "text": f"{len(rest)} bytes follow the end of the {ident['description'].lower()}; a program is among them."})
    arch = []
    if ident["kind"] in ("image", "media", "other") and not ident["format"] == "ZIP":
        arch = [a for a in _embedded_archives(buf, 1) if not any(e["offset"] <= a["offset"] < e["offset"] + e["size"] for e in execs)]
        for a in arch:
            findings.append({"level": "warn", "text": f"A {a['format']} archive starts at byte {a['offset']}, inside a file that should not contain one."})
    verdict = _verdict(execs, ident, name)
    from app.services.static_analysis import documents
    from app.services.static_analysis.pipeline import _redact_tree

    if ident["format"] == "ZIP" and (kind := documents.kind_of(buf)):
        ident = {**ident, "kind": "document", "description": kind}
    elif documents.is_shortcut(buf):
        ident = {**ident, "description": "Windows shortcut"}
    elif ident["format"] == "TEXT" and name.lower().endswith(".eml"):
        ident = {**ident, "description": "Mail"}
    answer = documents.examine(name, buf, ident) if ident["kind"] not in ("program", "image", "media") or documents.is_shortcut(buf) else None
    if answer:
        inner = [e for e in execs if not e["whole_file"]]
        if inner and answer["step"] != "block":
            answer = documents.raise_to_block(answer, name, "A program stands in the bytes of this file.")
        verdict = _with_answer(verdict, answer, bool(inner))
    return _redact_tree({
        "filename": name, "size_bytes": len(buf), "hashes": triage.compute_hashes(buf),
        "file_type": ident, "format_ends_at": end, "extra_data": extra,
        "programs": execs, "embedded_archives": arch, "findings": findings, "verdict": verdict, "answer": answer,
        "scope": "static scan: the file is never executed, loaded or opened by another program",
    })
