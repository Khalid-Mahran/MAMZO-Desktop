"""Compare a sample with a trusted original of the same program: what was changed. Made for the supply-chain case, where a known installer or library was altered."""
import hashlib

import pefile

from app.services.static_analysis import deadline, elf_parse, pe_parse


def _hash(data, off: int, size: int, known: dict) -> str:
    if (off, size) not in known:  # many sections can point at the same bytes
        deadline.check()
        known[(off, size)] = hashlib.sha256(bytes(data[off:off + size])).hexdigest()
    return known[(off, size)]


def _facts(data, kind: str) -> dict:
    if kind == "elf":
        d = elf_parse.describe(data)
        imp, _, exp = elf_parse.imports_exports(data)
        raw, known = elf_parse.load(data), {}
        secs = {s["name"] or f"#{i}": (s["size"], _hash(data, s["offset"], s["size"], known) if s["type"] != 8 else "", bool(s["flags"] & 4)) for i, s in enumerate(raw["sections"])}
        return {"sections": secs, "imports": {f for i in imp for f in i["functions"]}, "exports": set(exp), "resources": {}, "signature": None, "entry": d["entry_point"], "overlay": 0, "time": None}
    pe = pe_parse.load(data)
    try:
        st = pe_parse.describe_structure(pe)
        res = pe_parse.list_resources(pe)
        secs = {}
        for i, s in enumerate(pe.sections):
            n = s.Name.rstrip(b"\0").decode("latin-1")
            secs[n if n not in secs else f"{n}#{i}"] = (s.SizeOfRawData, hashlib.sha256(s.get_data()).hexdigest(), bool(s.Characteristics & 0x20000000))
        return {"sections": secs, "imports": {f"{i['dll'].lower()}!{f}" for i in pe_parse.list_imports(pe) for f in i["functions"]}, "exports": set(pe_parse.list_exports(pe)),
                "resources": {f"{r['type']}/{r['name']}": (r["size"], r["embedded_pe"]) for r in res.get("entries", [])}, "signature": ((st.get("signature") or {}).get("verification") or {}), "present": (st.get("signature") or {}).get("present"),
                "entry": st["entry_point_rva"], "overlay": (st.get("overlay") or {}).get("size", 0), "time": st["timestamp_utc"]}
    finally:
        pe.close()


def compare(sample, trusted, kind: str, trusted_kind: str) -> dict:
    a, b = hashlib.sha256(sample).hexdigest(), hashlib.sha256(trusted).hexdigest()
    out = {"sample_sha256": a, "trusted_sha256": b, "same": a == b, "changes": []}
    if a == b:
        return {**out, "summary": "The two files are identical, byte for byte."}
    if kind != trusted_kind or kind not in ("pe", "elf"):
        return {**out, "summary": "The files differ, and they are not two programs of the same kind, so nothing more is compared."}
    try:
        s, t = _facts(sample, kind), _facts(trusted, kind)
    except (pefile.PEFormatError, elf_parse.ElfError) as e:
        return {**out, "summary": f"The files differ, and the structure of one of them could not be read ({type(e).__name__})."}
    ch = out["changes"]

    def add(what, detail, notable=False):
        if len(ch) < 200:
            ch.append({"what": what, "detail": detail, "notable": notable})

    for n, v in s["sections"].items():
        if n not in t["sections"]:
            add("New section", f"{n}, {v[0]} bytes" + (", executable" if v[2] else ""), v[2])
        elif v[1] != t["sections"][n][1]:
            add("Section changed", f"{n}: {t['sections'][n][0]} to {v[0]} bytes" if v[0] != t["sections"][n][0] else f"{n}: same size, other content", v[2])
    for n in t["sections"]:
        if n not in s["sections"]:
            add("Section missing", n)
    new, gone = sorted(s["imports"] - t["imports"]), sorted(t["imports"] - s["imports"])
    if new:
        watch = [f for f in new if pe_parse._lookup(f.split("!")[-1]) or f in elf_parse.WATCH]
        add("New imported functions", f"{len(new)}: " + ", ".join(new[:25]), bool(watch))
    if gone:
        add("Imported functions missing", f"{len(gone)}: " + ", ".join(gone[:25]))
    if s["exports"] != t["exports"]:
        add("Exported functions changed", f"{len(s['exports'] - t['exports'])} new, {len(t['exports'] - s['exports'])} missing")
    for n, v in s["resources"].items():
        if n not in t["resources"]:
            add("New resource", f"{n}, {v[0]} bytes" + (", holds a program" if v[1] else ""), v[1])
        elif v != t["resources"][n]:
            add("Resource changed", f"{n}: {t['resources'][n][0]} to {v[0]} bytes", v[1] and not t["resources"][n][1])
    if s["entry"] != t["entry"]:
        add("Entry point moved", f"{t['entry']} to {s['entry']}", True)
    if s["overlay"] != t["overlay"]:
        add("Data after the end of the program", f"{t['overlay']} to {s['overlay']} bytes")
    if kind == "pe":
        if t.get("present") and not s.get("present"):
            add("Signature removed", "the trusted file is signed, this one is not", True)
        elif s.get("present") and (s["signature"] or {}).get("integrity") != (t["signature"] or {}).get("integrity"):
            add("Signature state", f"trusted: {(t['signature'] or {}).get('integrity') or 'none'}; sample: {(s['signature'] or {}).get('integrity')}", True)
        ns, nt = (((x["signature"] or {}).get("signer") or {}).get("subject") for x in (s, t))
        if ns and nt and ns != nt:
            add("Another signer", f"{nt} became {ns}", True)
        if s["time"] != t["time"]:
            add("Build time", f"{t['time']} to {s['time']}")
    n = sum(c["notable"] for c in ch)
    ch.sort(key=lambda c: not c["notable"])
    return {**out, "summary": f"{len(ch)} difference(s), {n} of them in code, entry point, signature or watched functions. A new version of the program also differs, so compare the same version."}
