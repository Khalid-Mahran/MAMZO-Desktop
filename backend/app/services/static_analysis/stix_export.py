"""STIX 2.1 bundle of a finished analysis, so the result can go into threat-intelligence platforms (MISP, OpenCTI, TAXII feeds).

Only facts from the analysis are exported: the file hashes, the indicators found as text in the file, and the capability
techniques as attack-pattern references. The bundle is deterministic for one analysis (ids derive from the analysis id).
"""
import uuid

_NS = uuid.UUID("6f1c2a9e-5d5b-4e0e-9a55-3c1d0f4d7a10")
_TS_FALLBACK = "1970-01-01T00:00:00.000Z"


def _id(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(_NS, kind + '|' + key)}"


def _ts(st: dict) -> str:
    t = str(st.get("analyzed_at") or "")
    t = t.replace("+00:00", "Z")
    return t if t.endswith("Z") and "T" in t else _TS_FALLBACK


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace("'", "\\'")


def build(st: dict) -> dict:
    ts = _ts(st)
    aid = str(st.get("analysis_id"))
    hashes = (st.get("triage") or {}).get("hashes") or {}
    std = {"MD5": hashes.get("md5"), "SHA-1": hashes.get("sha1"), "SHA-256": hashes.get("sha256")}
    std = {k: v for k, v in std.items() if v}
    iocs = st.get("iocs") or {}
    objs = []
    if std:
        pat = " OR ".join(f"[file:hashes.'{k}' = '{v}']" for k, v in std.items())
        objs.append({"type": "indicator", "spec_version": "2.1", "id": _id("indicator", aid + "|file"), "created": ts, "modified": ts,
                     "name": "Analysed file", "pattern": pat, "pattern_type": "stix", "valid_from": ts,
                     "description": "File analysed statically by MAMZO. This is not a verdict that it is malware."})
    for kind, values, tmpl in (("urls", iocs.get("urls"), "[url:value = '{}']"), ("ipv4", iocs.get("ipv4"), "[ipv4-addr:value = '{}']"),
                               ("hosts", iocs.get("hosts"), "[domain-name:value = '{}']"),
                               ("emails", iocs.get("emails"), "[email-addr:value = '{}']")):
        for v in (values or [])[:200]:
            objs.append({"type": "indicator", "spec_version": "2.1", "id": _id("indicator", aid + "|" + kind + "|" + v), "created": ts, "modified": ts,
                         "name": f"{kind} found as text in the file", "pattern": tmpl.format(_esc(v)), "pattern_type": "stix", "valid_from": ts,
                         "description": "Appears as text inside the analysed file. It may be unused or benign."})
    seen = set()
    for m in st.get("mitre") or []:
        tid = m.get("technique_id")
        if not tid or tid in seen:
            continue
        seen.add(tid)
        objs.append({"type": "attack-pattern", "spec_version": "2.1", "id": _id("attack-pattern", tid), "created": ts, "modified": ts,
                     "name": m.get("name") or tid,
                     "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
                     "description": "Mapped from imported function names or strings. This is a capability hint, not observed behaviour."})
    return {"type": "bundle", "id": _id("bundle", aid), "objects": objs}
