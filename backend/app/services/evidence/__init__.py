"""Recorded evidence that belongs to a sample: packet capture, Process Monitor trace, process dump, published memory findings.

MAMZO does not run anything to get these. They were recorded somewhere else (for example a FLARE VM) and are read here as bytes.
The files themselves are not kept, only the findings and the SHA-256 of what was read.
"""
import hashlib

from app.services.static_analysis import deadline
from app.services.static_analysis.pipeline import _redact_tree

MAX_BYTES = 500 * 1024 * 1024
SECONDS = 120
KINDS = {"pcap": "Packet capture", "trace": "Process Monitor trace (CSV)", "dump": "Process memory dump (minidump)", "memtext": "Published memory findings (text)",
         "strace": "Linux system-call trace (strace)", "speakeasy": "Emulator report (Speakeasy JSON)", "sandbox": "MAMZO sandbox run"}


class EvidenceError(Exception):
    """The file cannot be used; the message is safe to show."""


def detect(head: bytes) -> str:
    from app.services.evidence import memtext, minidump, pcap, trace

    if minidump.looks_like(head):
        return "dump"
    if pcap.looks_like(head):
        return "pcap"
    if trace.looks_like(head):
        return "trace"
    if memtext.looks_like(head):
        return "memtext"
    if head[:4] == b"PML_":
        raise EvidenceError("This is a native Procmon recording (.PML). In Procmon use File, Save, format CSV, and add the CSV.")
    if head[:8] in (b"PAGEDUMP", b"PAGEDU64"):
        raise EvidenceError("This is a whole-system crash dump. Only process dumps (ProcDump, Task Manager) are read here.")
    from app.services.dynamic import strace

    if head[:1] == b"{" or head.lstrip()[:1] == b"{":
        return "speakeasy"
    if strace.looks_like(head):
        return "strace"
    raise EvidenceError("Not a file this check can read. It takes .pcap, .pcapng, a Procmon CSV, a process dump (.dmp), MalConfScan text, strace output or a Speakeasy JSON report.")


def analyze(name: str, buf, opts: dict | None = None, sample=None) -> dict:
    """Read one evidence file (bytes or a read-only mmap). `opts`: process, pid, date, utc_offset, marker.
    `sample`: the bytes of the program, to tell which values are not written in it."""
    from app.services.evidence import memtext, minidump, pcap, trace

    if len(buf) == 0:
        raise EvidenceError("File is empty")
    if len(buf) > MAX_BYTES:
        raise EvidenceError(f"File is larger than {MAX_BYTES // (1024 * 1024)} MB")
    deadline.start(SECONDS)
    kind = detect(bytes(buf[:65536]))
    sha = hashlib.sha256()
    for i in range(0, len(buf), 1 << 20):
        sha.update(buf[i:i + (1 << 20)])
    from app.services.dynamic import findings

    if kind in ("strace", "speakeasy"):
        found = findings.parse_file(kind, buf)
    else:
        found = {"pcap": pcap, "trace": trace, "dump": minidump, "memtext": memtext}[kind].parse(buf, opts or {})
    if kind in ("strace", "speakeasy", "dump"):
        findings.mark_hidden(found, sample)
    return _redact_tree({"kind": kind, "kind_label": KINDS[kind], "name": name, "sha256": sha.hexdigest(), "size_bytes": len(buf), "findings": found})
