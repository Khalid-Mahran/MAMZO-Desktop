"""ZIP triage. Lists members only: nothing is extracted, so no zip-slip and no zip-bomb expansion.

Full extraction (MAX_EXTRACTION_DEPTH in the paper) is a later milestone and needs its own safe design.
"""
import zipfile

from app.services.static_analysis.sanitize import scrub
from app.services.static_analysis.zipio import open_zip

MAX_ENTRIES_LISTED = 200
MAX_NAME_LEN = 255
RATIO_SUSPICIOUS = 100.0
MANY_ENTRIES = 1000


def list_zip(data: bytes) -> dict:
    try:
        with open_zip(data) as z:
            infos = z.infolist()
    except (zipfile.BadZipFile, NotImplementedError, ValueError) as exc:
        return {"parse_error": f"{type(exc).__name__}: {exc}"[:200]}

    total = sum(i.file_size for i in infos)
    packed = sum(i.compress_size for i in infos)
    ratio = round(total / packed, 1) if packed else None
    indicators = []
    if ratio is not None and ratio > RATIO_SUSPICIOUS:
        indicators.append({"type": "high_compression_ratio", "detail": f"ratio {ratio} > {RATIO_SUSPICIOUS:.0f} (possible zip bomb)"})
    if len(infos) > MANY_ENTRIES:
        indicators.append({"type": "many_entries", "detail": f"{len(infos)} entries"})
    for i in infos:
        n = i.filename
        if n.startswith("/") or n.startswith("\\") or ".." in n.replace("\\", "/").split("/") or (len(n) > 1 and n[1] == ":"):
            indicators.append({"type": "path_traversal_name", "detail": scrub(n)[:MAX_NAME_LEN]})
            break
    if any(i.flag_bits & 0x1 for i in infos):
        indicators.append({"type": "encrypted_members", "detail": "some members are password protected"})

    entries = [
        {
            "name": scrub(i.filename)[:MAX_NAME_LEN],
            "size": i.file_size,
            "compressed_size": i.compress_size,
            "encrypted": bool(i.flag_bits & 0x1),
        }
        for i in infos[:MAX_ENTRIES_LISTED]
    ]
    return {
        "parse_error": None,
        "entry_count": len(infos),
        "total_uncompressed_bytes": total,
        "compression_ratio": ratio,
        "entries": entries,
        "indicators": indicators,
    }
