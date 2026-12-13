"""Word (.docx) version of the static analysis report.

Everything that comes from the sample (names, strings, URLs) is hostile text: control characters that
Word/XML cannot hold are removed, and nothing is ever interpreted as markup, a field or a macro.
"""
import io
import re

from docx import Document
from docx.shared import Pt, RGBColor

_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")
MAX_CELL = 600
MAX_ROWS = 400


def clean(v, limit: int = MAX_CELL) -> str:
    text = _BAD.sub("�", "" if v is None else str(v))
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
    run = p.add_run(clean(text, 20000))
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
    r = p.add_run("Static analysis only: the sample was never executed. Findings are indicators, not a verdict.")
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
    elif struct.get("parse_error"):
        doc.add_paragraph(f"PE parse error: {clean(struct['parse_error'])}")
    elif struct:
        _kv(doc, [("Bits", struct.get("bits")), ("Machine", struct.get("machine")), ("DLL", struct.get("is_dll")),
                  ("Subsystem", struct.get("subsystem")), ("Entry point RVA", struct.get("entry_point_rva")),
                  ("Image base", struct.get("image_base")),
                  ("Timestamp (UTC, attacker-controlled)", struct.get("timestamp_utc"))])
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
                  ("Signed by", ((sg.get("verification") or {}).get("signer") or {}).get("subject")),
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
        doc.add_heading("PyInstaller archive contents (listed, not extracted)", 2)
        _table(doc, ["Name", "Type", "Size"], [[e["name"], e["type"], e["size"]] for e in arc["entries"]], limit=100)

    doc.add_heading("4. Imports", 1)
    doc.add_heading("API indicators", 2)
    _table(doc, ["DLL", "Function", "Category", "Why it matters"],
           [[i["dll"], i["function"], i["category"], i["note"]] for i in st["import_indicators"]])
    doc.add_paragraph("Indicators only: the API names suggest a capability, they do not prove the behavior ran.")

    doc.add_heading("5. Strings and IOCs", 1)
    for label, key in (("URLs", "urls"), ("IPv4 addresses", "ipv4"), ("Emails", "emails"), ("Registry keys", "registry_keys"), ("File paths", "file_paths")):
        vals = st["iocs"].get(key, [])
        doc.add_heading(f"{label} ({len(vals)})", 2)
        _bullets(doc, vals[:100]) if vals else doc.add_paragraph("none")

    doc.add_heading("6. Heuristics and ATT&CK", 1)
    _table(doc, ["Rule", "Strength", "Techniques", "Evidence"],
           [[f"{h['rule_id']} {h['name']}", h["strength"], ", ".join(h["techniques"]),
             "; ".join(f"{e['artifact']}: {e['detail']}" for e in h["evidence"])] for h in st["heuristics"]])
    if st["mitre"]:
        doc.add_heading("Techniques", 2)
        _table(doc, ["ID", "Name", "Rules"], [[m["technique_id"], m["name"], ", ".join(m["rules"])] for m in st["mitre"]])
    doc.add_paragraph("Techniques are mapped from imports and strings (indicators), not from observed behavior.")

    g = st.get("graph") or {}
    doc.add_heading("7. Ecosystem graph", 1)
    _kv(doc, [("Nodes", len(g.get("nodes", []))), ("Edges", len(g.get("edges", [])))])
    _table(doc, ["Artifact", "Kind", "Risk level"], [[n["label"], n["kind"], (n.get("rules") or {}).get("level", "")] for n in g.get("nodes", [])], limit=200)

    doc.add_heading("8. YARA", 1)
    rules = (st.get("yara") or {}).get("rules", [])
    if not rules:
        doc.add_paragraph("No rule generated: no usable strings or imports.")
    for ru in rules:
        doc.add_paragraph(clean(ru["artifact"]), style="Heading 3")
        _mono(doc, ru["rule"])

    doc.add_heading("9. Risk score and limitations", 1)
    doc.add_paragraph(clean(st["risk"].get("reason") if st["risk"].get("score") is None else st["risk"].get("score")))
    _bullets(doc, st["limitations"])
    doc.add_paragraph("Recommended next steps: " + " ".join(rep["sections"]["8_conclusion"]["recommendations"]))

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
