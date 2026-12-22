"""MalConfScan / Volatility style text ("Process Name : x", "Malware name : y"): keeps the value exactly and the line it came from."""
import re

from app.services.static_analysis.sanitize import scrub

FIELDS = {
    "process name": "process_name", "process id": "process_id", "pid": "process_id", "malware name": "malware_name",
    "base address(vad)": "base_address", "base address": "base_address", "vad base address": "base_address", "size": "size", "vad size": "size",
}
_LINE = re.compile(r"^\s*(?:\[[+*]\]\s*)?([A-Za-z][A-Za-z ()_]{1,40}?)\s*:\s*(\S.*?)\s*$")
_PROC = re.compile(r"^\s*(?:\[[+*]\]\s*)?Process:\s*(.+?)\s+(?:Pid|PID):?\s*(\d+)", re.I)
MAX_TEXT = 20 * 1024 * 1024


def _lines(text: str):
    """Lines cut to a sane length: the patterns above slow down on very long runs of spaces."""
    return (x[:600].strip() for x in text.splitlines())


def _decode(head: bytes) -> str:
    return "utf-16" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"


def _key(k: str):
    return FIELDS.get(re.sub(r"\s+", " ", k.strip().lower()).replace(" (", "("))


def looks_like(head: bytes) -> bool:
    keys = {_key(m[1]) for m in map(_LINE.match, _lines(head.decode(_decode(head), "replace"))) if m}
    return "malware_name" in keys and bool(keys & {"process_name", "process_id"})


def _int(v: str):
    try:
        return int(v, 16) if v.lower().startswith("0x") else int(v)
    except ValueError:
        return None


def parse(buf, opts: dict) -> dict:
    from app.services.evidence import EvidenceError

    if len(buf) > MAX_TEXT:
        raise EvidenceError("The text is larger than 20 MB.")
    raw = bytes(buf)
    recs, cur, notes, seen = [], None, [], []
    for n, line in enumerate(_lines(raw.decode(_decode(raw), "replace")), 1):
        p = _PROC.match(line)
        if p:
            seen.append((p[1], int(p[2]), n))
        m = _LINE.match(line)
        k = _key(m[1]) if m else None
        if not k:
            continue
        if cur is None or k in cur:  # a repeated field starts the next record
            if k == "size" and cur is not None:
                continue
            cur = {}
            recs.append(cur)
        cur[k] = {"value": scrub(m[2])[:300], "line": n}
    recs = [r for r in recs if "malware_name" in r][:200]
    if not recs:
        raise EvidenceError("No complete finding was read from the text.")
    out = []
    for r in recs:
        name, pid, size = r.get("process_name"), r.get("process_id"), r.get("size")
        num = _int(pid["value"]) if pid else None
        miss = [f for f in ("process_name", "process_id", "base_address", "size") if f not in r]
        if miss:
            notes.append(f"The finding on line {r['malware_name']['line']} has no {', '.join(m.replace('_', ' ') for m in miss)}.")
        clash = [s for s in seen if num is not None and s[1] == num and name and s[0].lower() != name["value"].lower()]
        if clash:
            notes.append(f"CONTRADICTION: PID {num} is {name['value']} on line {name['line']} but {scrub(clash[0][0])[:100]} on line {clash[0][2]}.")
        out.append({**r, "size_bytes": _int(size["value"]) if size else None})
    return {"records": out, "notes": notes,
            "caution": "These are another analyst's findings, copied exactly with their line numbers. MAMZO did not see the memory image and cannot confirm them."}
