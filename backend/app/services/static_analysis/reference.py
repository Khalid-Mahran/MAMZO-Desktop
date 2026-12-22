"""Compare a sample with a trusted original of the same program: what was changed. Made for the supply-chain case, where a known installer or library was altered."""
import hashlib
import struct

import pefile

from app.services.static_analysis import deadline, elf_parse, pe_parse


def _hash(data, off: int, size: int, known: dict) -> str:
    if (off, size) not in known:  # many sections can point at the same bytes
        deadline.check()
        known[(off, size)] = hashlib.sha256(bytes(data[off:off + size])).hexdigest()
    return known[(off, size)]


def _after(data, off: int) -> tuple:
    """(size, hash) of the bytes after the end of the program."""
    size = max(0, len(data) - off)
    return size, _hash(data, off, size, {}) if size else ""


def _table(data, raw) -> int:
    e, big = raw["e"], raw["bits"] == 64
    size, n = struct.unpack_from(e + "HH", data, 58 if big else 46)
    return size * n


def _cert(pe) -> int:
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    return d[4].Size if len(d) > 4 else 0


def _facts(data, kind: str) -> dict:
    if kind == "elf":
        d = elf_parse.describe(data)
        imp, _, exp = elf_parse.imports_exports(data)
        raw, known = elf_parse.load(data), {}
        secs = {s["name"] or f"#{i}": (s["size"], _hash(data, s["offset"], s["size"], known) if s["type"] != 8 else "", bool(s["flags"] & 4)) for i, s in enumerate(raw["sections"])}
        return {"sections": secs, "imports": {f for i in imp for f in i["functions"]}, "exports": set(exp), "resources": {}, "signature": None, "entry": d["entry_point"], "time": None,
                "overlay": _after(data, max([s["offset"] + s["file_size"] for s in raw["segments"]] + [s["offset"] + s["size"] for s in raw["sections"] if s["type"] != 8] + [struct.unpack_from(raw["e"] + ("Q" if raw["bits"] == 64 else "I"), data, 40 if raw["bits"] == 64 else 32)[0] + _table(data, raw)])),
                "header": {f"rights of segment {i} (type {s['type']:#x})": s["flags"] & 7 for i, s in enumerate(raw["segments"])} | {"program header": hashlib.sha256(bytes(data[:52 if raw["bits"] == 32 else 64])).hexdigest()}}
    pe = pe_parse.load(data)
    try:
        st = pe_parse.describe_structure(pe)
        res = pe_parse.list_resources(pe)
        secs = {}
        for i, s in enumerate(pe.sections):
            n = s.Name.rstrip(b"\0").decode("latin-1")
            secs[n if n not in secs else f"{n}#{i}"] = (s.SizeOfRawData, hashlib.sha256(s.get_data()).hexdigest(), bool(s.Characteristics & 0x20000000))
        return {"sections": secs, "imports": {f"{i['dll'].lower()}!{f}" for i in pe_parse.list_imports(pe) for f in i["functions"]}, "exports": set(pe_parse.list_exports(pe, 100000)),
                "resources": {f"{r['type']}/{r['name']}" + (f" ({r['language']})" if r.get("language") else ""): (r["size"], r["embedded_pe"]) for r in res.get("entries", [])}, "signature": ((st.get("signature") or {}).get("verification") or {}), "present": (st.get("signature") or {}).get("present"),
                "entry": st["entry_point_rva"], "overlay": _after(data, int((st.get("overlay") or {}).get("offset") or hex(len(data)), 16)),
                "header": {f"rights of {s.Name.rstrip(bytes(1)).decode('latin-1')}#{i}": hex(s.Characteristics) for i, s in enumerate(pe.sections)}
                | {"protection flags (ASLR, NX and others)": hex(pe.OPTIONAL_HEADER.DllCharacteristics), "subsystem": pe.OPTIONAL_HEADER.Subsystem, "size of the signature table": _cert(pe),
                   "start of the file before the PE header": hashlib.sha256(bytes(data[:pe.DOS_HEADER.e_lfanew])).hexdigest()}, "time": st["timestamp_utc"]}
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
        a1, b1 = t["overlay"][0], s["overlay"][0]
        add("Data after the end of the program", f"{a1} to {b1} bytes" if a1 != b1 else f"{b1} bytes, same size, other content", True)
    for n, v in s["header"].items():
        if n in t["header"] and v != t["header"][n]:
            add("Header changed", n if len(str(v)) == 64 else f"{n}: {t['header'][n]} to {v}", n.startswith(("rights", "protection", "size of the sig")))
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
    if not ch:
        add("Other bytes", "the files differ in a part that is not compared here", True)
    n = sum(c["notable"] for c in ch)
    ch.sort(key=lambda c: not c["notable"])
    return {**out, "summary": f"{len(ch)} difference(s), {n} of them in code, entry point, rights, signature, added data or watched functions. A new version of the program also differs, so compare the same version."}
