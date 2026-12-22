"""One command that checks MAMZO from end to end before a demonstration: `mamzo selftest`.

It builds small harmless files itself (nothing is downloaded, nothing is run), analyses them the way the window does, and
checks every output: the findings, the light, the Markdown, Word and JSON report and the STIX bundle. Own files can be added:
they are only read, like any other analysis.
"""
import hashlib
import io
import json
import re
import struct
import zipfile

PLAIN = {"KERNEL32.dll": ["GetTickCount", "ExitProcess"]}
INJECTOR = {"KERNEL32.dll": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "ExitProcess"]}


def program(imports: dict, text: bytes = b"") -> bytes:
    """A 64-bit Windows program that only returns. Its import table names the functions, its code never calls them."""
    rva, body = 0x2000, bytearray(20 * (len(imports) + 1))
    at = {}
    for dll, names in imports.items():
        hints = []
        for n in names:
            hints.append(rva + len(body))
            body += b"\0\0" + n.encode() + b"\0" + b"\0" * (len(n) % 2 == 0)
        body += b"\0" * (-len(body) % 8)
        table = b"".join(struct.pack("<Q", x) for x in hints) + b"\0" * 8
        look = rva + len(body)
        body += table
        iat = rva + len(body)
        body += table
        at[dll] = (look, rva + len(body), iat)
        body += dll.encode() + b"\0"
    for i, (look, name, iat) in enumerate(at.values()):
        struct.pack_into("<IIIII", body, 20 * i, look, 0, 0, name, iat)
    body += b"\0" + text + b"\0"
    data = bytes(body).ljust(-(-len(body) // 512) * 512, b"\0")
    dirs = [(0, 0)] * 16
    dirs[1] = (rva, 20 * (len(imports) + 1))
    opt = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, 512, len(data), 0, 0x1000, 0x1000, 0x140000000, 0x1000, 512, 6, 0, 0, 0, 6, 0, 0, 0x2000 + -(-len(data) // 4096) * 4096, 512, 0, 3, 0x8160,
                      0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + b"".join(struct.pack("<II", *d) for d in dirs)
    head = b"MZ" + b"\0" * 58 + struct.pack("<I", 64) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 2, 0x65000000, 0, 0, len(opt), 0x22) + opt
    head += struct.pack("<8sIIIIIIHHI", b".text", 3, 0x1000, 512, 512, 0, 0, 0, 0, 0x60000020)
    head += struct.pack("<8sIIIIIIHHI", b".rdata", len(body), rva, len(data), 1024, 0, 0, 0, 0, 0x40000040)
    return head.ljust(512, b"\0") + b"\x31\xc0\xc3".ljust(512, b"\xcc") + data


def linux_program() -> bytes:
    """A 64-bit Linux program that only ends."""
    code = b"\x31\xff\xb8\x3c\0\0\0\x0f\x05"
    total = 120 + len(code)
    return b"\x7fELF\2\1\1".ljust(16, b"\0") + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0) + struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total, total, 4096) + code


def archive(files: dict) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            z.writestr(n, d)
    return b.getvalue()


_ID = re.compile(r"[a-z][a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


def stix_faults(bundle: dict) -> list:
    """What is wrong with a STIX 2.1 bundle: ids, versions, times, and links to objects that are not in it."""
    out = [] if bundle.get("type") == "bundle" and _ID.fullmatch(str(bundle.get("id"))) else ["the bundle has no valid id"]
    objs = bundle.get("objects") or []
    ids = [o.get("id") for o in objs]
    if not objs or len(ids) != len(set(ids)):
        out.append("no objects, or an id is used twice")
    for o in objs:
        if not _ID.fullmatch(str(o.get("id"))) or not str(o.get("id")).startswith(str(o.get("type")) + "--"):
            out.append(f"bad id {o.get('id')}")
        if o.get("spec_version") != "2.1":
            out.append(f"{o.get('type')} is not marked as version 2.1")
        for k in ("created", "modified", "valid_from"):
            if k in o and not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{3,6})?Z", o[k]):
                out.append(f"bad time in {o.get('type')}")
        links = [v for k, v in o.items() if k.endswith("_ref")] + [x for k, v in o.items() if k.endswith("_refs") for x in v]
        out += [f"{o.get('type')} points to {x}, which is not in the bundle" for x in links if x not in ids and not x.startswith("marking-definition--")]
        if o.get("type") == "indicator" and not str(o.get("pattern", "")).startswith("["):
            out.append("an indicator has no pattern")
    return out


def check(name: str, data: bytes) -> tuple[dict, list]:
    """Analyse one file and look at every output. Returns the analysis and what is wrong."""
    from app.services import validation
    from app.services.static_analysis import pipeline, report, report_docx, stix_export

    bad = []
    st = pipeline.analyze(hashlib.sha256(data).hexdigest()[:32], name, validation.detect_file_type(data[:8]), data)
    rep = report.build_report({"filename": name}, st)
    light = rep["sections"]["11_verdict_light"]
    if st["triage"]["hashes"]["sha256"] != hashlib.sha256(data).hexdigest():
        bad.append("the SHA-256 is wrong")
    p = (st.get("ml") or {}).get("malicious_probability") if (st.get("ml") or {}).get("available") else None
    if light["light"] != ("grey" if p is None else "red" if p >= 0.9 else "amber" if p >= 0.5 else "green"):
        bad.append("the light does not fit the model score")
    md = report.to_markdown(rep)
    if "Verdict Light" not in md and "Verdict light" not in md:
        bad.append("the Markdown report has no verdict light")
    doc = report_docx.build(name, st, rep)
    try:
        import docx

        if not any("Verdict light" in q.text for q in docx.Document(io.BytesIO(doc)).paragraphs):
            bad.append("the Word report has no verdict light")
    except Exception as e:  # noqa: BLE001  any reason makes the file useless
        bad.append(f"the Word report cannot be opened ({type(e).__name__})")
    json.loads(json.dumps({"report": rep, "analysis": st}))
    ex = rep["sections"]["10_plain_explanation"]
    if not ex["reasons_en"] or len(ex["reasons_en"]) != len(ex["reasons_ar"]):
        bad.append("the explanation is not the same length in English and Arabic")
    return st, bad + stix_faults(json.loads(json.dumps(stix_export.build(st))))


def run(extra: list = (), say=print) -> int:
    """0 when everything is right, 1 when something is wrong."""
    from app.services import behavior
    from app.services.dynamic import findings, sandbox

    plain, inj, elf = program(PLAIN), program(INJECTOR, b"http://c2.selftest.example/gate.php"), linux_program()
    rules = lambda st: {h["rule_id"] for h in st["heuristics"]}  # noqa: E731
    cases = [("clean Windows program", "plain.exe", plain, lambda st: not any(h["strength"] == "strong" for h in st["heuristics"]), "no strong rule"),
             ("Windows program with injection functions", "injector.exe", inj, lambda st: "C-INJECT" in rules(st) and any("c2.selftest.example" in u for u in st["iocs"]["urls"]), "rule C-INJECT and the address"),
             ("Linux program", "linux_program", elf, lambda st: st["detected_type"] == "elf" and st["elf"]["machine"], "ELF header"),
             ("ZIP with both and a ZIP inside", "delivery.zip", archive({"plain.exe": plain, "inner.zip": archive({"injector.exe": inj})}), lambda st: "C-INJECT" in rules(st) and len(st["graph"]["nodes"]) >= 4, "the program two levels deep"),
             ("damaged Windows program", "damaged.exe", inj[:700], lambda st: bool(st), "an answer and no crash")]
    cases += [(f"your file {n}", n, d, lambda st: True, "an answer") for n, d in extra]
    failed = 0
    for title, name, data, want, what in cases:
        try:
            st, bad = check(name, data)
            if not want(st):
                bad.insert(0, f"not found: {what}")
            r = st["risk"]
            seen = f"{(r.get('verdict') or {}).get('label') or 'no verdict'}" + (f" {r['model_score_100']}%" if r.get("model_score_100") is not None else "")
        except Exception as e:  # noqa: BLE001  a crash is a result of this test
            bad, seen = [f"{type(e).__name__}: {e}"], ""
        failed += bool(bad)
        say(f"{'ok  ' if not bad else 'FAIL'}  {title}: {what}, reports and STIX" + (f"  [{seen}]" if seen and title.startswith("your file") else ""))
        for b in bad[:6]:
            say(f"      {b}")
    f = findings.from_strace('7 execve("/work/x", ["x"], 0x1 /* 1 vars */) = 0\n7 openat(AT_FDCWD, "/etc/cron.d/x", O_WRONLY|O_CREAT, 0644) = 3\n7 write(3, "* * * * * root /tmp/x", 21) = 21\n', {"program": "/work/x"})
    good = bool(behavior.build({"filename": "x", "heuristics": [], "iocs": {}}, [{"kind": "sandbox", "name": "sandbox", "findings": f}])["alarm"])
    failed += not good
    say(f"{'ok  ' if good else 'FAIL'}  recorded behaviour: a cron entry is reported as a warning")
    say("info  the model score of the built-in files is not shown: they are tiny and made by hand, so it means nothing")
    say(f"info  model: {'ready' if _model() else 'not installed, so there is no verdict light'}")
    say(f"info  sandbox: {sandbox.status()['message']}")
    say("ALL CHECKS PASSED" if not failed else f"{failed} CHECK(S) FAILED")
    return 1 if failed else 0


def _model() -> bool:
    from app.services.static_analysis import ml_ember

    p = ml_ember.model_path()
    return bool(p and p.is_file())
