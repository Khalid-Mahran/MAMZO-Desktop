"""Find hidden strings without running anything: single-byte XOR and base64 forms of URLs and embedded PE headers.

Method: for each key 1..255 the XOR-encoded form of a known marker is searched for with a plain byte search (fast, no
decoding of the whole file). Only around a hit is a window decoded. Findings are indicators: a short marker can match
by chance, so each hit lists the key, the offset and what was read.
"""
import base64
import re

from app.services.static_analysis import deadline, strings_iocs
from app.services.static_analysis.sanitize import redact_secrets

MARKERS = {b"http://": "URL", b"https://": "URL", b"This program cannot be run": "embedded PE (DOS stub text)"}
B64_MARKS = (b"aHR0cDovL", b"aHR0cHM6Ly")  # base64 of "http://" and "https://" at the start of a group
_B64 = re.compile(rb"[A-Za-z0-9+/]{16,400}={0,2}")
MAX_HITS = 40
SCAN_EDGE = 6 * 1024 * 1024
WINDOW = 300


def _xor(buf: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in buf)


def find(data) -> dict:
    out = {"xor": [], "base64_urls": [], "limits": "Single-byte XOR and plain base64 only; rolling keys, RC4, AES and stack strings are not decoded."}
    n = len(data)
    if n > 2 * SCAN_EDGE:  # a big file: read its two ends (headers, overlay, appended payloads), not every byte
        out["limits"] += f" Only the first and last {SCAN_EDGE // (1024 * 1024)} MB were searched."
        raw = bytes(data[:SCAN_EDGE]) + bytes(data[n - SCAN_EDGE:])
    else:
        raw = bytes(data) if not isinstance(data, bytes) else data
    seen = set()
    for key in range(1, 256):
        deadline.check()
        for marker, kind in MARKERS.items():
            enc = _xor(marker, key)
            pos = raw.find(enc)
            tries = 0
            while pos != -1 and tries < 3 and len(out["xor"]) < MAX_HITS:
                tries += 1
                win = _xor(raw[pos:pos + WINDOW], key)
                text = re.match(rb"[\x20-\x7e]{%d,}" % len(marker), win)
                if text and (pos, kind) not in seen:
                    seen.add((pos, kind))
                    shown = redact_secrets(text.group().decode("ascii")[:200])
                    out["xor"].append({"key": f"0x{key:02x}", "offset": pos, "kind": kind, "decoded": shown})
                pos = raw.find(enc, pos + 1)
    for mark in B64_MARKS:
        pos = raw.find(mark)
        n = 0
        while pos != -1 and n < 10 and len(out["base64_urls"]) < MAX_HITS:
            n += 1
            m = _B64.match(raw, pos)
            if m:
                chunk = m.group()
                try:
                    txt = base64.b64decode(chunk + b"=" * (-len(chunk) % 4), validate=True).decode("ascii")
                    if txt.startswith("http"):
                        out["base64_urls"].append({"offset": pos, "decoded": redact_secrets(txt[:200])})
                except Exception:
                    pass
            pos = raw.find(mark, pos + 1)
    return out


def iocs_from(found: dict) -> dict:
    """URLs and IPs inside the decoded text, in the normal IOC shape."""
    texts = [h["decoded"] for h in found["xor"] if h["kind"] == "URL"] + [h["decoded"] for h in found["base64_urls"]]
    return strings_iocs.find_iocs({"ascii": texts, "utf16": [], "truncated": False})
