"""Step 8 (Documentation and Reporting): fills the lecture 3 'Professional Malware Static Analysis Report' form.

Anything this API cannot know is reported as "not determined" / "not performed", never guessed.
"""
ND = "not determined"
NP = "not performed"

LAMPS = {"red": "RED (likely malicious)", "amber": "AMBER (suspicious)", "green": "GREEN (no strong sign; this does not mean safe)", "grey": "GREY (no verdict)"}


def verdict_light(st: dict) -> dict:
    """The traffic light at the bottom of every report: colour and percentage come from the EMBER2024 model score only."""
    from app.services.static_analysis import inspector

    ml = st.get("ml") or {}
    p = ml.get("malicious_probability") if ml.get("available") else None
    light = inspector.light_for(p)
    pct = inspector.percent_of(p) if p is not None else None
    return {
        "light": light,
        "lamp": LAMPS[light],
        "malware_score_percent": pct,
        "meaning": ("Model score of " + f"{pct}% (EMBER2024). Red from 90%, amber from 50%, green below 50%." if pct is not None
                    else "No model score for this file" + (f" ({ml.get('reason')})" if ml.get("reason") else "") + "; no light can be given."),
        "caution": "The percentage is a raw, uncalibrated model score, not a probability and not proof. Green means no strong sign, not safe; packed, .NET and new malware can score low.",
    }


def _explain(st: dict) -> dict:
    from app.services.static_analysis import explain

    return explain.explain(st)


def _evidence(ev: dict) -> dict:
    """Section 9a: what recorded evidence shows. Kept apart from the static findings and from the verdict."""
    out = {"scope": "recorded elsewhere and read here; MAMZO did not run the sample. It does not change the verdict light."}
    for n, e in enumerate(ev["items"], 1):
        f, k = e["findings"], e["kind"]
        body = {"file": e["name"], "sha256": e["sha256"], "size_bytes": e["size_bytes"]}
        if k == "pcap":
            body |= {"frames": f["frames"], "first_packet": f["first_packet_utc"], "last_packet": f["last_packet_utc"], "http_exchanges": f["http_total"], "answered": f["http_answered"],
                     "http": [f"frame {r['request_frame']} {r['request_utc']} {r['method']} {r['url']} -> "
                              + (f"{r['status']} in frame {r['response_frame']}" if r["status"] else "no response in the capture") for r in f["http"][:60]],
                     "dns_names": [r["name"] for r in f["dns"][:60]], "tls_server_names": sorted({r["server_name"] for r in f["tls"]})[:60],
                     "repeated_connections": [f"{c['client']} -> {c['server']}:{c['port']}, {c['connections']} times, median gap {c['repeats']['median_seconds']} s"
                                              for c in f["conversations"] if c["repeats"] and c["repeats"]["regular"]]}
        elif k == "trace":
            body |= {"process": f["process"] or f["pid"] or "none chosen", "records": f["records"], "matched_events": f["matched_events"], "operations": f["operations"],
                     "files_written": [f"record {x['record']} {x['time']} {x['path']} ({x['result']}) {x['detail']}" for x in f["events"]["file_writes"][:40]],
                     "autostart_writes": [f"record {x['record']} {x['path']}" for x in f["autostart_writes"]],
                     "remote_endpoints": [f"{x['remote']} (first in record {x['first_record']})" for x in f["remote_endpoints"][:40]]}
        elif k == "dump":
            body |= {"pid": f["pid"], "dump_time": f["dump_time_utc"], "memory_bytes": f["memory_bytes"], "memory_regions": f["memory_regions"], "marker": f["marker"],
                     "urls": [f"{x['address']} {x['value']}" for x in f["urls"][:60]], "ip_like_values": [f"{x['address']} {x['value']}" for x in f["ips"][:60]],
                     "program_images_not_in_module_list": [f"{x['address']} ({x['sections']} sections, {x['image_size']} bytes)" for x in f["unlisted_images"]]}
        else:
            body |= {"findings": [", ".join(f"{a.replace('_', ' ')} {b['value']} (line {b['line']})" for a, b in r.items() if isinstance(b, dict)) for r in f["records"][:60]]}
        out[f"evidence_{n}_{k}"] = {**body, "notes": f["notes"], "caution": f["caution"]}
    out["links_between_sources"] = [f"{x['value']}: " + "; ".join(f"{s['where']} ({s['ref']})" for s in x["seen"]) + f". {x['meaning']}" for x in ev["links"][:60]] or "no value appears in more than one source"
    return out


def build_report(info: dict, st: dict, evidence: dict | None = None) -> dict:
    tri, struct = st["triage"], st.get("structure") or {}
    iocs = st["iocs"]
    categories = sorted({i["category"] for i in st["import_indicators"]})
    is_pe = tri["file_type"]["format"] == "PE"
    protocols = sorted({u.split(":", 1)[0].lower() for u in iocs["urls"]})
    run_keys = [k for k in iocs["registry_keys"] if "currentversion\\run" in k.lower()]
    return {
        "analysis_id": st["analysis_id"],
        "generated_at": st["analyzed_at"],
        "scope": "static analysis only (no execution)" if not evidence else "static analysis by MAMZO (it did not execute the sample), plus evidence recorded elsewhere (section 9a)",
        "sections": {
            "1_sample_identification": {
                "sample_name": info.get("filename"),
                "file_type": tri["file_type"]["description"],
                "file_size_bytes": tri["size_bytes"],
                "hashes": tri["hashes"],
                "date_analyzed": st["analyzed_at"],
                "analyst_name": "not provided",
            },
            "2_acquisition_details": {
                "source": "not provided",
                "collection_date": "not provided",
                "sample_origin": ND,
            },
            "3_file_structure_analysis": {
                "file_format": tri["file_type"]["format"],
                "header_information": {
                    "magic_bytes": tri["file_type"]["magic_bytes"],
                    "entry_point_rva": struct.get("entry_point_rva"),
                    "sections": [s["name"] for s in struct.get("sections", [])],
                },
                "overlay": struct.get("overlay"),
                "digital_signature": struct.get("signature"),
                "imported_functions": {i["dll"]: i["functions"] for i in st["imports"]},
                "exported_functions": st["exports"],
                "strings_of_interest": iocs,
                "archive_members": (st.get("archive") or {}).get("entries"),
            },
            "4_code_analysis": {
                "obfuscation_techniques": st["packing"]["indicators"] or "no packing indicators found",
                "archive_indicators": (st.get("archive") or {}).get("indicators"),
                "suspicious_code_segments": "not assessed (needs disassembly)",
                "embedded_resources": _resource_summary(st.get("resources")),
                "pyinstaller_contents": _pyi_summary(st["packing"].get("pyinstaller")),
            },
            "5_behavioral_indicators": {
                "potential_capabilities": categories or ND,
                "note": "inferred from imported API names only; unverified",
                "targeted_os": "Windows" if is_pe else ND,
                "persistence_mechanisms": run_keys or ND,
            },
            "6_network_indicators": {
                "domains_ips": {"urls": iocs["urls"], "ipv4": iocs["ipv4"]},
                "protocols": protocols or ND,
                "c2_communication": ND,
            },
            "7_detection_and_signatures": {
                "av_detection": NP,
                "yara_rules": [r["rule"] for r in (st.get("yara") or {}).get("rules", [])] or "no rule generated (no usable indicators)",
                "mitre_attack": [f"{m['technique_id']} {m['name']}" for m in st.get("mitre", [])] or ND,
                "mitre_note": "mapped from imports/strings indicators, not observed behavior",
                "ecosystem_graph": {
                    "nodes": len((st.get("graph") or {}).get("nodes", [])),
                    "edges": len((st.get("graph") or {}).get("edges", [])),
                    "truncated": (st.get("graph") or {}).get("truncated", []),
                },
                "risk_score": (f"{st['risk']['model_score_100']} / 100 (EMBER2024 model score, not a probability)" if st.get("risk", {}).get("model_score_100") is not None else "not available (no model score for this file)"),
            },
            "8_conclusion": {
                "model_verdict": "Model estimate only: " + str((st.get("risk", {}).get("verdict") or {}).get("label", ND)),
                "verdict_basis": (st.get("risk", {}).get("verdict") or {}).get("basis", ND),
                "recommendations": [
                    "Continue with dynamic analysis inside the isolated VM (snapshot first).",
                    "Check the hashes against antivirus databases.",
                    "Confirm packing indicators with a packer detector before drawing conclusions.",
                ],
            },
            "9_additional_notes": st["limitations"],
            **({"9a_recorded_evidence": _evidence(evidence)} if evidence else {}),
            "10_plain_explanation": _explain(st),
            "11_verdict_light": verdict_light(st),
        },
    }


def _resource_summary(res: dict | None):
    if not res:
        return "not assessed (not a PE file)" if res is None else ND
    if res.get("error"):
        return res["error"]
    entries = res["entries"]
    if not entries:
        return "no resources found"
    embedded = [f"{e['type']}/{e['name']}" for e in entries if e.get("embedded_pe")]
    top = sorted(entries, key=lambda e: e["size"], reverse=True)[:5]
    return {
        "count": len(entries),
        "embedded_pe_resources": embedded or "none",
        "largest": [f"{e['type']}/{e['name']} {e['size']} bytes, entropy {e['entropy']}" for e in top],
    }


def _pyi_summary(pyi: dict | None):
    arc = (pyi or {}).get("archive")
    if not arc:
        return "not detected" if not pyi else "bootloader strings only, archive not read"
    if arc.get("parse_error") and not arc.get("entries"):
        return arc["parse_error"]
    return {"entry_count": arc["entry_count"], "python_library": arc.get("python_library"),
            "scripts": [e["name"] for e in arc["entries"] if e["type"] == "script"],
            "app_scripts": [{"name": x["name"], "urls": x["iocs"]["urls"][:20], "ipv4": x["iocs"]["ipv4"][:20]}
                            for x in ((pyi.get("content") or {}).get("scripts", [])) if x["type"] == "script" and not x["runtime_hook"]],
            "note": "read in memory from the archive; nothing was written to disk or run. Indicators from the app's own scripts are merged into the IOC list; the library archive is not."}


def to_markdown(rep: dict) -> str:
    s = rep["sections"]
    L = ["# Static Analysis Report", "", f"- Analysis ID: `{rep['analysis_id']}`", f"- Generated: {rep['generated_at']}", f"- Scope: {rep['scope']}", ""]
    for key, body in s.items():
        title = key.split("_", 1)[1].replace("_", " ").title()
        L += [f"## {key.split('_')[0]}. {title}", ""]
        if isinstance(body, list):
            L += [f"- {x}" for x in body] or ["- none"]
        elif key.startswith("9a_"):
            L += _evidence_md(body)
        else:
            for k, v in body.items():
                L.append(f"- **{k.replace('_', ' ')}**: {_fmt(v)}")
        L.append("")
    return "\n".join(L)


def _evidence_md(body: dict) -> list:
    L = []
    for k, v in body.items():
        if isinstance(v, dict):
            L += ["", f"### {k.replace('_', ' ')}", ""]
            for a, b in v.items():
                if isinstance(b, list):
                    L += [f"- **{a.replace('_', ' ')}** ({len(b)})"] + [f"    - `{md_safe(x)}`" for x in b]
                else:
                    L.append(f"- **{a.replace('_', ' ')}**: {_fmt(b)}")
        elif isinstance(v, list):
            L += ["", f"### {k.replace('_', ' ')}", ""] + [f"- `{md_safe(x)}`" for x in v]
        else:
            L.append(f"- **{k.replace('_', ' ')}**: {_fmt(v)}")
    return L


def md_safe(text: str) -> str:
    """Sample text is hostile: no backtick can end a code span, no link or image syntax survives, URLs are defanged."""
    from app.services.static_analysis.sanitize import defang_text

    return defang_text(text)


def _fmt(v) -> str:
    if isinstance(v, (dict, list)):
        import json

        return "`" + md_safe(json.dumps(v, ensure_ascii=False)) + "`"
    return md_safe(v)
