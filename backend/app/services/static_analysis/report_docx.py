"""Word (.docx) version of the static analysis report.

Everything that comes from the sample (names, strings, URLs) is hostile text: control characters that
Word/XML cannot hold are removed, and nothing is ever interpreted as markup, a field or a macro.
"""
import io
import re

from app.services.static_analysis import explain
from app.services.static_analysis.report import _weak
from app.services.static_analysis.sanitize import defang_text, visible
from docx import Document
from docx.shared import Pt, RGBColor

_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")
MAX_CELL = 600
MAX_ROWS = 400


def clean(v, limit: int = MAX_CELL, defang: bool = True) -> str:
    text = _BAD.sub("�", visible("" if v is None else str(v)))
    text = defang_text(text) if defang else text
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _table(doc, head: list, rows: list, limit: int = MAX_ROWS):
    if not rows:
        doc.add_paragraph("none")
        return
    t = doc.add_table(rows=1, cols=len(head))
    t.style = "Light Grid Accent 1"
    for i, name in enumerate(head):
        t.rows[0].cells[i].text = clean(name)
    for r in rows[:limit]:
        cells = t.add_row().cells
        for i, v in enumerate(r):
            cells[i].text = clean(v)
    if len(rows) > limit:
        doc.add_paragraph(f"… {len(rows) - limit} more rows not shown (see the JSON result).")


def _kv(doc, pairs: list):
    t = doc.add_table(rows=0, cols=2)
    t.style = "Table Grid"
    for k, v in pairs:
        c = t.add_row().cells
        c[0].text = ""
        c[0].paragraphs[0].add_run(clean(k)).bold = True
        c[1].text = clean(v)


def _mono(doc, text: str):
    p = doc.add_paragraph()
    run = p.add_run(clean(text, 20000, defang=False))  # a YARA rule keeps its line breaks and symbols; it contains no live URLs
    run.font.name = "Courier New"
    run.font.size = Pt(8)
    return p


def _bullets(doc, items: list):
    for i in items:
        doc.add_paragraph(clean(i), style="List Bullet")


def build(filename: str, st: dict, rep: dict) -> bytes:
    doc = Document()
    doc.core_properties.title = "MAMZO static analysis report"
    doc.core_properties.author = "MAMZO"
    doc.add_heading("Static Analysis Report", 0)
    p = doc.add_paragraph()
    r = p.add_run("Static analysis only: the sample was never executed. Findings are indicators, not a verdict." if "9a_recorded_evidence" not in rep["sections"]
                  else "The static part read the file without running it. Section 9a comes from recordings of the running program. Findings are indicators, not a verdict.")
    r.italic = True
    r.font.color.rgb = RGBColor(0x55, 0x55, 0x55)

    tri = st["triage"]
    struct = st.get("structure") or {}
    doc.add_heading("1. Sample identification", 1)
    _kv(doc, [("Name", filename), ("Type", tri["file_type"]["description"]), ("Size (bytes)", tri["size_bytes"]),
              ("MD5", tri["hashes"]["md5"]), ("SHA-1", tri["hashes"]["sha1"]), ("SHA-256", tri["hashes"]["sha256"]),
              ("Analyzed (UTC)", st["analyzed_at"]), ("Analysis ID", st["analysis_id"])])

    doc.add_heading("2. File structure", 1)
    if st.get("archive"):
        a = st["archive"]
        _kv(doc, [("Entries", a.get("entry_count")), ("Uncompressed bytes", a.get("total_uncompressed_bytes")),
                  ("Compression ratio", a.get("compression_ratio")), ("Parse error", a.get("parse_error"))])
        _table(doc, ["Member", "Size", "Encrypted"], [[e["name"], e["size"], e["encrypted"]] for e in a.get("entries", [])])
        if a.get("indicators"):
            doc.add_heading("Archive indicators", 2)
            _table(doc, ["Type", "Detail"], [[i["type"], i["detail"]] for i in a["indicators"]])
    elif st.get("elf"):
        el = st["elf"]
        _kv(doc, [(k.replace("_", " "), ", ".join(v) if isinstance(v, list) else v) for k, v in el.items() if k not in ("overlay", "sections", "segments", "anomalies")])
        _table(doc, ["Section", "Size", "Entropy", "Flags"], [[s["name"], s["size"], s["entropy"], ("X " if s["executable"] else "") + ("W" if s["writable"] else "")] for s in el.get("sections", [])])
        if el.get("anomalies"):
            doc.add_heading("Odd things in the header", 2)
            _table(doc, ["Type", "Detail"], [[a["type"], a["detail"]] for a in el["anomalies"]])
    elif struct.get("parse_error"):
        doc.add_paragraph(f"PE parse error: {clean(struct['parse_error'])}")
    elif struct:
        _kv(doc, [("Bits", struct.get("bits")), ("Machine", struct.get("machine")), ("DLL", struct.get("is_dll")),
                  ("Subsystem", struct.get("subsystem")), ("Entry point RVA", struct.get("entry_point_rva")),
                  ("Image base", struct.get("image_base")),
                  ("Timestamp (UTC, attacker-controlled)", struct.get("timestamp_utc") or struct.get("timestamp_note"))])
        doc.add_heading("Sections", 2)
        _table(doc, ["Name", "Virtual size", "Raw size", "Entropy", "Flags"],
               [[s["name"], s["virtual_size"], s["raw_size"], s["entropy"],
                 " ".join(x for x, on in (("X", s["executable"]), ("W", s["writable"]), ("high-entropy", s["high_entropy"]),
                                          ("UPX-name", s["packer_name_match"])) if on)] for s in struct.get("sections", [])])
        ov, sg = struct.get("overlay") or {}, struct.get("signature") or {}
        doc.add_heading("Overlay and digital signature", 2)
        _kv(doc, [("Overlay present", ov.get("present")), ("Overlay size (bytes)", ov.get("size")),
                  ("Overlay entropy", ov.get("entropy")), ("Overlay looks like", ov.get("looks_like")),
                  ("Signature present", sg.get("present")),
                  ("Signature fits this file", (sg.get("verification") or {}).get("integrity")),
                  ("Signer name (claimed, not trusted)", ((sg.get("verification") or {}).get("signer") or {}).get("subject")),
                  ("Issuer", ((sg.get("verification") or {}).get("signer") or {}).get("issuer")),
                  ("Certificate chain trusted", "not checked"),
                  ("Signature note", sg.get("note"))])
        res = st.get("resources") or {}
        if res.get("entries"):
            doc.add_heading("Resources", 2)
            _table(doc, ["Type", "Name", "Size", "Entropy", "Starts with MZ"],
                   [[e["type"], e["name"], e["size"], e["entropy"], e["embedded_pe"]] for e in res["entries"]])

    doc.add_heading("3. Packing and entropy", 1)
    pk = st["packing"]
    _kv(doc, [("Overall entropy", pk["overall_entropy"]), ("Assessment", pk["assessment"])])
    if pk["indicators"]:
        _table(doc, ["Type", "Section", "Detail"], [[i["type"], i.get("section") or "", i["detail"]] for i in pk["indicators"]])
    arc = (pk.get("pyinstaller") or {}).get("archive")
    if arc and arc.get("entries"):
        doc.add_heading("PyInstaller archive contents (read in memory, not run)", 2)
        _table(doc, ["Name", "Type", "Size"], [[e["name"], e["type"], e["size"]] for e in arc["entries"]], limit=100)
        ct = (pk["pyinstaller"].get("content") or {})
        rows = [[x["name"], ", ".join(x["iocs"]["urls"][:5]), ", ".join(x["iocs"]["ipv4"][:5])]
                for x in ct.get("scripts", []) if x["type"] == "script" and not x["runtime_hook"]]
        if rows:
            doc.add_heading("Indicators in the app's own scripts", 2)
            _table(doc, ["Script", "URLs", "IPv4"], rows, limit=50)
            doc.add_paragraph("Read in memory only; nothing was written to disk or run. Library-archive noise is not merged.")

    doc.add_heading("4. Imports", 1)
    doc.add_heading("API indicators", 2)
    inside = (st.get("member_facts") or {}).get("imports") or []
    if inside:
        doc.add_paragraph("From the programs inside the archive:")
        _table(doc, ["File", "Function", "Category", "Why it matters"], [[i["file"], i["function"], i["category"], i["note"]] for i in inside])
    _table(doc, ["DLL", "Function", "Category", "Why it matters"],
           [[i["dll"], i["function"], i["category"], i["note"]] for i in st["import_indicators"]])
    doc.add_paragraph("Indicators only: the API names suggest a capability, they do not prove the behavior ran.")

    doc.add_heading("5. Strings and IOCs", 1)
    for label, key in (("URLs", "urls"), ("IPv4 addresses", "ipv4"), ("Host names written alone", "hosts"), ("Emails", "emails"), ("Registry keys", "registry_keys"), ("File paths", "file_paths"),
                       ("Chat webhooks / bot endpoints", "exfil_endpoints"), ("Gateway-style URLs (.php .asp .bin)", "gateway_urls"),
                       ("Browser / chat-app data paths", "browser_data_paths"), ("Text typical of stealers / ransomware / onion services", "family_markers")):
        vals = st["iocs"].get(key, [])
        doc.add_heading(f"{label} ({len(vals)})" + (", the first 100 are shown" if len(vals) > 100 else ""), 2)
        _bullets(doc, vals[:100]) if vals else doc.add_paragraph("none")

    doc.add_heading("6. Heuristics and ATT&CK", 1)
    _table(doc, ["Rule", "Strength", "Techniques", "Evidence"],
           [[f"{h['rule_id']} {h['name']}", h["strength"], ", ".join(h["techniques"]),
             "; ".join(f"{e['artifact']}: {e['detail']}" for e in h["evidence"])] for h in st["heuristics"]])
    if st["mitre"]:
        doc.add_heading("Techniques", 2)
        _table(doc, ["ID", "Name", "Rules"], [[m["technique_id"], m["name"], ", ".join(m["rules"])] for m in st["mitre"]])
    else:
        doc.add_paragraph("ATT&CK techniques: " + _weak(st) + ".")
    doc.add_paragraph("Techniques are mapped from imports and strings (indicators), not from observed behavior.")
    ml = st.get("ml") or {}
    doc.add_heading("Machine-learning estimate (separate from the rules)", 2)
    if ml.get("available"):
        doc.add_paragraph(f"Raw model output, 0 to 1 (not a calibrated probability): {ml['malicious_probability']} ({ml['leans']}). "
                          f"Model: {ml['model']}. {ml['source']}.")
        doc.add_paragraph(ml["note"])
    else:
        doc.add_paragraph(f"Not available: {ml.get('reason', 'not run')}.")

    g = st.get("graph") or {}
    doc.add_heading("7. Ecosystem graph", 1)
    _kv(doc, [("Nodes", len(g.get("nodes", []))), ("Edges", len(g.get("edges", [])))])
    _table(doc, ["Artifact", "Kind", "Rules matched"], [[n["label"], n["kind"], ((lambda r: f"{r.get('strong', 0)} strong, {r.get('weak', 0)} weak")(n.get("rules")) if n.get("rules") else "")] for n in g.get("nodes", [])], limit=200)

    doc.add_heading("8. YARA", 1)
    rules = (st.get("yara") or {}).get("rules", [])
    if not rules:
        doc.add_paragraph("No rule generated: no specific string was found, and imports alone are not enough.")
    for ru in rules:
        doc.add_paragraph(clean(ru["artifact"]), style="Heading 3")
        _mono(doc, ru["rule"])

    doc.add_heading("9. Risk score and limitations", 1)
    v = st["risk"].get("verdict") or {}
    sc = st["risk"].get("model_score_100")
    doc.add_paragraph(clean(f"Verdict: {v.get('label', 'No verdict')}. Risk score: {(str(sc) + ' / 100 (model score, not a probability).') if sc is not None else 'not available.'} {v.get('basis', '')}"))
    doc.add_paragraph(clean(st["risk"].get("reason")))
    _bullets(doc, st["limitations"])
    doc.add_paragraph("Recommended next steps: " + " ".join(rep["sections"]["8_conclusion"]["recommendations"]))

    ev = rep["sections"].get("9a_recorded_evidence")
    if ev:
        doc.add_heading("9a. Recorded evidence", 1)
        doc.add_paragraph(clean(ev["scope"]))
        for k, v in ev.items():
            if isinstance(v, dict):
                doc.add_heading(clean(k.replace("_", " ")), 2)
                _kv(doc, [(a.replace("_", " "), b) for a, b in v.items() if not isinstance(b, list)])
                for a, b in v.items():
                    if isinstance(b, list) and b:
                        doc.add_heading(clean(f"{a.replace('_', ' ')} ({len(b)})"), 3)
                        _bullets(doc, b)
        doc.add_heading("Links between sources", 2)
        links = ev["links_between_sources"]
        _bullets(doc, links if isinstance(links, list) else [links])

    bh = rep["sections"].get("9b_behavior_and_protection")
    if bh:
        doc.add_heading("9b. Behavior and protection", 1)
        if bh.get("warning_from_the_recording"):
            doc.add_heading("Warning from the recording", 2)
            w = bh["warning_from_the_recording"]
            _bullets(doc, w if isinstance(w, list) else ["None of the actions on the warning list was seen."])
            doc.add_paragraph("It stands beside the light and does not change it.")
        doc.add_paragraph(clean(bh["meaning"]))
        tech = bh["techniques"]
        _table(doc, ["Technique", "Support"], [[k, "\n".join(v)] for k, v in tech.items()] if isinstance(tech, dict) else [])
        for key, title in (("not_written_in_the_file", "Used or in memory, but not written in the file"), ("do_now", "Do now"), ("watch_for", "Watch for"), ("time_line_utc", "Time line (UTC)"), ("order_of_steps", "Order of steps")):
            if bh.get(key):
                doc.add_heading(title, 2)
                _bullets(doc, bh[key])

    ex = rep["sections"]["10_plain_explanation"]
    doc.add_heading("10. In plain words", 1)
    doc.add_paragraph(clean(ex["summary"]))
    for r in ex["reasons"]:
        doc.add_paragraph(clean(r), style="List Bullet")
    doc.add_paragraph(clean(ex["what_to_do"]))
    doc.add_paragraph(clean(ex["caution"]))

    vl = rep["sections"]["11_verdict_light"]
    doc.add_heading("11. Verdict light", 1)
    lp = doc.add_paragraph()
    dot = lp.add_run("\u25CF  ")
    dot.font.size = Pt(28)
    dot.font.color.rgb = {"red": RGBColor(0xD7, 0x26, 0x3D), "amber": RGBColor(0xF0, 0x8A, 0x00), "green": RGBColor(0x1F, 0xA0, 0x5A)}.get(vl["light"], RGBColor(0x88, 0x88, 0x88))
    word = lp.add_run(clean(vl["lamp"] + (f", {vl['malware_score_percent']}%" if vl["malware_score_percent"] is not None else "")))
    word.bold = True
    word.font.size = Pt(14)
    doc.add_paragraph(clean(vl["meaning"]))
    doc.add_paragraph(clean(vl["caution"]))

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def build_inspection(res: dict) -> bytes:
    """One or two pages for the person who asked "may I open this?": the answer first, then the evidence."""
    doc, a, v = Document(), res.get("answer") or {}, res["verdict"]
    doc.add_heading(clean(a.get("label") or v["label"]), 0)
    if a:
        doc.add_paragraph(clean(a["why"]))
    if v["light"] != "grey" or not a:
        doc.add_paragraph(clean(f"{v['label']}" + (f", {v['percent']}% (EMBER2024 model score, not a probability)" if v["percent"] is not None else "") + f". {v['basis']}"))
    doc.add_heading("The file", 1)
    _kv(doc, [("Name", res["filename"]), ("Type", res["file_type"]["description"]), ("Size in bytes", res["size_bytes"]), ("SHA-256", res["hashes"]["sha256"])] + [(k, x) for k, x in (a.get("mail") or {}).items()])
    doc.add_heading("What was found", 1)
    rows = [[{"high": "serious", "warn": "check", "info": "note"}[f["level"]], f["where"], f["text"]] for f in a.get("findings", [])] + [[{"high": "serious", "warn": "check"}.get(f["level"], "note"), res["filename"], f["text"]] for f in res["findings"]]
    _table(doc, ["Weight", "Where", "Finding"], rows)
    if a.get("unread"):
        doc.add_heading("Not checked", 1)
        _table(doc, ["Where", "Why"], [[u["where"], u["why"]] for u in a["unread"]])
    if a:
        doc.add_heading("What to do", 1)
        _bullets(doc, a["do"])
    if a.get("links"):
        doc.add_heading("Addresses in the file", 1)
        doc.add_paragraph("They are changed so that they cannot be clicked. An address in the list is not bad by itself.")
        _table(doc, ["Address", "Where", "How"], [[x["url"], x["where"], x["how"]] for x in a["links"]])
    doc.add_paragraph(clean(v["caution"]))
    doc.add_paragraph("Bytes were read only: nothing was run, opened or fetched.")
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def build_link(res: dict) -> bytes:
    """The answer for one address. Addresses are changed so that they cannot be clicked."""
    doc = Document()
    doc.add_heading(clean(res["label"]), 0)
    doc.add_paragraph(clean(res["why"]))
    _kv(doc, [("Address", res["url"]), ("Belongs to", res["belongs_to"] or "nobody: it is not a web address"), ("The site was asked", "yes" if res["asked_site"] else "no, only the address was read")])
    doc.add_heading("What was found", 1)
    _table(doc, ["Weight", "Finding"], [[{"high": "serious", "warn": "check", "info": "note"}[f["level"]], f["text"]] for f in res["findings"]])
    doc.add_heading("What to do", 1)
    _bullets(doc, res["do"])
    if res["way"]:
        doc.add_heading("The way of the link", 1)
        _table(doc, ["Address", "Answer", "Computer"], [[w["url"], "none" if w["status"] is None else w["status"], w["ip"] or ""] for w in res["way"]])
    if res["page"]:
        doc.add_heading("What stands there", 1)
        _kv(doc, [(k, str(v)) for k, v in res["page"].items()])
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _light(st: dict) -> str:
    risk = st.get("risk") or {}
    score = risk.get("model_score_100")
    if score is None:
        return "NOT fully checked" if explain.not_read(st) else "no verdict"
    return f"{(risk.get('verdict') or {}).get('label') or ''} {score}%".strip()


_SIG_WORDS = {"valid_for_this_file": "fits the file (not trusted)", "file_modified_after_signing": "MODIFIED after signing",
              "signature_broken": "broken", "not_checked": "present, not checked"}
_PK_WORDS = {"upx_marker": "UPX", "packer_section_name": "UPX", "pyinstaller_bundle": "PyInstaller", "high_section_entropy": "high entropy"}


def build_experiment(items: list[tuple[str, dict]], title: str = "Static analysis experiment", ran: tuple = ()) -> bytes:
    """One Word document for a set of samples (lab write-up). items = [(filename, analysis result)]."""
    doc = Document()
    doc.core_properties.title = clean(title, 120)
    doc.core_properties.author = "MAMZO"
    doc.add_heading(clean(title, 120), 0)
    p = doc.add_paragraph()
    r = p.add_run("This report holds the static analysis only. " + (f"Recordings of a run also exist for {len(ran)} of the samples; they are in the report of each sample. " if ran else "No recording of a run was added. ") + "Rule findings are indicators, not a verdict.")
    r.italic = True
    r.font.color.rgb = RGBColor(0x55, 0x55, 0x55)
    doc.add_heading("1. Samples", 1)
    rows = []
    for name, st in items:
        tri, hits = st["triage"], st["risk"]["terms"]["heuristic_hits"]
        sg = ((st.get("structure") or {}).get("signature")) or {}
        sig = "none" if not sg.get("present") else _SIG_WORDS.get((sg.get("verification") or {}).get("integrity"), "present, not checked")
        pk = sorted({(i.get("packer") or _PK_WORDS.get(i.get("type"), i.get("type"))) for i in st["packing"]["indicators"]})
        rows.append([name, tri["file_type"]["format"], tri["hashes"]["sha256"][:16] + "…", tri["size_bytes"],
                     f"{hits['strong']} / {hits['weak']}", ", ".join(pk) or "none", sig, _light(st)])
    _table(doc, ["File", "Type", "SHA-256 (start)", "Bytes", "Strong / weak", "Packing", "Signature", "Model verdict"], rows, limit=200)
    doc.add_heading("2. Per-sample findings", 1)
    for n, (name, st) in enumerate(items, 1):
        doc.add_heading(f"2.{n} {clean(name, 80)}", 2)
        _kv(doc, [("MD5", st["triage"]["hashes"]["md5"]), ("SHA-256", st["triage"]["hashes"]["sha256"]),
                  ("Entropy", st["packing"]["overall_entropy"]), ("Packing", st["packing"]["assessment"])])
        gap = explain.not_read(st)
        if gap:
            doc.add_paragraph().add_run(gap).bold = True
        if st.get("mitre"):
            _table(doc, ["ATT&CK", "Name", "Evidence"], [[m["technique_id"], m["name"], m.get("evidence_count", "")] for m in st["mitre"]], limit=40)
        else:
            doc.add_paragraph("ATT&CK techniques: " + _weak(st) + ".")
        iocs = st["iocs"]
        doc.add_paragraph("IOCs: " + "; ".join(f"{k} {len(v)}" for k, v in iocs.items() if v) if any(iocs.values()) else "IOCs: none found.")
    doc.add_heading("3. Limitations", 1)
    _bullets(doc, list(items[0][1].get("limitations", [])) if items else [])
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
