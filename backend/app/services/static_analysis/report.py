"""Step 8 (Documentation and Reporting): fills the lecture 3 'Professional Malware Static Analysis Report' form.

Anything this API cannot know is reported as "not determined" / "not performed", never guessed.
"""
from app.services.static_analysis.sanitize import visible

ND = "not determined"
NP = "not performed"

LAMPS = {"red": "RED (likely malicious)", "amber": "AMBER (suspicious)", "green": "GREEN (no strong sign; this does not mean safe)", "grey": "GREY (no verdict)"}


def light_meaning_ar(lamp: dict) -> str:
    pct = lamp["malware_score_percent"]
    return f"درجة النموذج {pct}% (EMBER2024). أحمر من 90%، برتقالي من 50%، أخضر تحت 50%." if pct is not None else "لا توجد درجة من النموذج لهذا الملف، فلا يمكن إعطاء ضوء."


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


def _explain(st: dict, behavior=None, ran=False) -> dict:
    from app.services.static_analysis import explain

    return explain.explain(st, behavior, ran)


def _evidence(ev: dict) -> dict:
    """Section 9a: what recorded evidence shows. Kept apart from the static findings and from the verdict."""
    out = {"scope": "recordings of the program, made in the MAMZO sandbox or elsewhere (each entry says which). They do not change the verdict light."}
    for n, e in enumerate(ev["items"], 1):
        f, k = e["findings"], e["kind"]
        body = {"file": e["name"], "sha256": e["sha256"], "size_bytes": e["size_bytes"]}
        if k == "pcap":
            body |= {"frames": f["frames"], "first_packet": f["first_packet_utc"], "last_packet": f["last_packet_utc"], "http_exchanges": f["http_total"], "answered": f["http_answered"],
                     "http": [f"frame {r['request_frame']} {r['request_utc']} {r['method']} {r['url']} -> "
                              + (f"{r['status']} in frame {r['response_frame']}" if r["status"] else "answered, but not with HTTP" if r.get("answer") == "other" else "answer not in the capture" if r.get("answer") == "unknown" else "no answer") for r in f["http"][:60]],
                     "dns_names": [r["name"] for r in f["dns"][:60]], "tls_server_names": sorted({r["server_name"] for r in f["tls"]})[:60],
                     "repeated_connections": [f"{c['client']} -> {c['server']}:{c['port']}, {c['connections']} times, median gap {c['repeats']['median_seconds']} s"
                                              for c in f["conversations"] if c["repeats"] and c["repeats"]["regular"]]}
        elif k == "trace":
            body |= {"process": f["process"] or f["pid"] or "none chosen", "records": f["records"], "matched_events": f["matched_events"], "operations": f["operations"],
                     "files_written": [f"record {x['record']} {x['time']} {x['path']} ({x['result']}) {x['detail']}" for x in f["events"]["file_writes"][:40]],
                     "autostart_writes": [f"record {x['record']} {x['path']}" for x in f["autostart_writes"]],
                     "remote_endpoints": [f"{x['remote']} (first in record {x['first_record']}" + (", only tried" if x.get("only_attempts") else "") + ")" for x in f["remote_endpoints"][:40]]}
        elif k == "dump":
            body |= {"pid": f["pid"], "dump_time": f["dump_time_utc"], "memory_bytes": f["memory_bytes"], "memory_regions": f["memory_regions"], "marker": f["marker"],
                     "urls": [f"{x['address']} {x['value']}" for x in f["urls"][:60]], "ip_like_values": [f"{x['address']} {x['value']}" for x in f["ips"][:60]],
                     "program_images_not_in_module_list": [f"{x['address']} ({x['sections']} sections, {x['image_size']} bytes)" for x in f["unlisted_images"]]}
        elif k in ("sandbox", "strace", "speakeasy"):
            shown = _chosen(f["events"], 120)
            body |= {"how": f"{f['how']} ({f['engine']})", "events_listed": f"{len(shown)} of {len(f['events'])}" + ("; those that matter most were kept" if len(shown) < len(f["events"]) else ""), "events": [f"{'step' if f['how'] == 'emulated' else 'line'} {x['ref']} {x['act']}: {x['target']}" + (f" [{x['detail']}]" if x["detail"] else "") + (f" [in {x['origin']}, called by the emulator]" if x.get("origin") else "") + (f" x{x['times']}" if x.get("times", 1) > 1 else "")
                                                                              + (f" (failed: {x['failed']})" if x["failed"] else "") for x in shown],
                     "indicators": [f"{x['value']} ({x['type']}, {'used' if x['seen'] == 'used' else 'in memory'}" + (", NOT written in the file" if x.get("in_file") is False else "") + ")" for x in f["indicators"][:60]],
                     "odd_memory": [f"{x.get('region')} {x.get('rights')}" + (" holds a program" if x.get("program_header") else "") for x in f["odd_memory"][:20]],
                     "files_left": [f"{x.get('path')} {x.get('sha256')}" for x in f["files_left"][:40]]}
        else:
            body |= {"findings": [", ".join(f"{a.replace('_', ' ')} {b['value']} (line {b['line']})" for a, b in r.items() if isinstance(b, dict)) for r in f["records"][:60]]}
        out[f"evidence_{n}_{k}"] = {**body, "notes": f["notes"], "caution": f["caution"]}
    out["links_between_sources"] = [f"{x['value']}: " + "; ".join(f"{s['where']} ({s['ref']})" for s in x["seen"]) + f". {x['meaning']}" for x in ev["links"][:60]] or "no value appears in more than one source"
    return out


def _chosen(events: list, most: int) -> list:
    """At most `most` events in their order. When some must go, those that point to a technique stay."""
    if len(events) <= most:
        return events
    from app.services.behavior import event_techniques

    first = [i for i, e in enumerate(events) if e["cat"] not in ("discovery", "time", "api") and event_techniques(e)][:most]
    keep = set(first)
    for i in range(len(events)):
        if len(keep) >= most:
            break
        keep.add(i)
    return [events[i] for i in sorted(keep)]


def _behavior(b: dict) -> dict:
    """Section 9b: every ATT&CK technique with its level of support, and what to do."""
    warn = {"warning_from_the_recording": [f"The program {a['what']}: {a['id']} {a['name']} ({a['evidence']})" for a in b["alarm"]] or "none"} if b.get("dynamic") else {}
    out = {**warn, "meaning": b["meaning"], "techniques": {f"{r['level'].upper()} {r['id']} {r['name']}": [f"{e['level']} ({e['source']}): {e['text']}" for e in r["evidence"][:4]] for r in b["techniques"]} or "none"}
    if b["hidden"]:
        out["not_written_in_the_file"] = [f"{h['value']} ({h['where']}, {h['ref']})" for h in b["hidden"][:40]]
    if b["actions"]["now"]:
        out["do_now"] = b["actions"]["now"]
    if b["actions"]["watch"]:
        out["watch_for"] = b["actions"]["watch"]
    if b["timeline"]:
        out["time_line_utc"] = [f"{r['time']} {r['source']} ({r['ref']}): {r['what']} {r['target']}" for r in b["timeline"][:80]] + ([f"… and {b['timeline_total'] - 80} more; the program shows them"] if b["timeline_total"] > 80 else [])
    if b["steps"]:
        out["order_of_steps"] = [f"{r['source']} ({r['ref']}): {r['what']} {r['target']}" for r in b["steps"][:80]] + ([f"… and {b['steps_total'] - 80} more; the program shows them"] if b["steps_total"] > 80 else [])
    return out


def build_report(info: dict, st: dict, evidence: dict | None = None, behavior: dict | None = None) -> dict:
    tri, struct = st["triage"], st.get("structure") or {}
    iocs = st["iocs"]
    member = st.get("member_facts") or {}
    categories = sorted({i["category"] for i in st["import_indicators"]} | set(member.get("categories") or []))
    imported: dict = {}
    for i in st["imports"]:  # the same library can be listed twice: loaded at the start, and later (delay-loaded)
        imported[i["dll"]] = imported.get(i["dll"], []) + i["functions"]
    is_pe = tri["file_type"]["format"] == "PE"
    protocols = sorted({u.split(":", 1)[0].lower() for u in iocs["urls"]})
    run_keys = [k for k in iocs["registry_keys"] if "currentversion\\run" in k.lower()]
    return {
        "analysis_id": st["analysis_id"],
        "generated_at": st["analyzed_at"],
        "scope": "static analysis only (no execution)" if not evidence else "static analysis, plus recordings of the running program (section 9a)",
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
                **({"elf": {k: v for k, v in st["elf"].items() if k not in ("sections", "segments")}} if st.get("elf") else {}),
                "overlay": struct.get("overlay"),
                "digital_signature": struct.get("signature"),
                "imported_functions": imported,
                "exported_functions": st["exports"],
                "strings_of_interest": iocs,
                "archive_members": (st.get("archive") or {}).get("entries"),
            },
            "4_code_analysis": {
                "obfuscation_techniques": [i for i in st["packing"]["indicators"] if i["type"] != "pyinstaller_bundle"] or "no packing indicators found",
                "archive_indicators": (st.get("archive") or {}).get("indicators"),
                "suspicious_code_segments": "see the code map in the Disassembly tab",
                "embedded_resources": _resource_summary(st.get("resources")),
                "pyinstaller_contents": _pyi_summary(st["packing"].get("pyinstaller")),
            },
            "5_behavioral_indicators": {
                "potential_capabilities": categories or ND,
                "note": "inferred from imported API names only; unverified",
                "targeted_os": "Windows" if is_pe else "Linux" if tri["file_type"]["format"] == "ELF" else ", ".join(member.get("systems") or []) or ND,
                "persistence_mechanisms": run_keys or ND,
            },
            "6_network_indicators": {
                "domains_ips": {"urls": iocs["urls"], "ipv4": iocs["ipv4"]},
                "protocols": protocols or ND,
                **({"found_in_file": {v: st["found_in"][v] for v in (iocs["urls"] + iocs["ipv4"])[:100] if v in st["found_in"]}} if st.get("found_in") else {}),
                "c2_communication": ND,
            },
            "7_detection_and_signatures": {
                "av_detection": NP,
                "yara_rules": [r["rule"] for r in (st.get("yara") or {}).get("rules", [])] or "no rule generated (no specific string; imports alone are not enough)",
                "mitre_attack": [f"{m['technique_id']} {m['name']}" for m in st.get("mitre", [])] or _weak(st),
                "rules_matched": [f"{h['rule_id']} {h['name']} ({h['strength']})" for h in st.get("heuristics") or []] or "none",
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
                    "Run it in the sandbox (Behavior tab), or in an isolated VM with a snapshot, to see what it does." if not evidence else "Compare the recordings in section 9a with a run in a full Windows or Linux VM; a sandbox can miss behaviour.",
                    "Check the hashes against antivirus databases.",
                    "Confirm packing indicators with a packer detector before drawing conclusions.",
                ],
            },
            "9_additional_notes": st["limitations"],
            **({"9a_recorded_evidence": _evidence(evidence)} if evidence else {}),
            **({"9b_behavior_and_protection": _behavior(behavior)} if behavior else {}),
            "10_plain_explanation": _explain(st, behavior, bool(evidence)),
            "11_verdict_light": verdict_light(st),
        },
    }


def _weak(st: dict) -> str:
    ids = sorted({t for h in st.get("heuristics") or [] for t in h["techniques"]})
    return "none kept" + (f"; only weak rules point to {', '.join(ids)}, see section 9b or the Behavior tab" if ids else "")


def _resource_summary(res: dict | None):
    if not res:
        return "none (not a PE file)" if res is None else ND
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
        elif key.startswith(("9a_", "9b_")):
            L += _evidence_md(body)
        else:
            for k, v in body.items():
                if k == "yara_rules" and isinstance(v, list):  # kept exactly, or the rule would not match; every line is printable ASCII
                    L.append("- **yara rules**:")
                    for rule in v:
                        L += ["", "```yara", *rule.split("\n"), "```", ""]
                    continue
                L.append(f"- **{k.replace('_', ' ')}**: {_fmt(v)}")
        L.append("")
    return visible("\n".join(L))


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
