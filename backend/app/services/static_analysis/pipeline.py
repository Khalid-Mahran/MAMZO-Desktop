"""Static analysis pipeline. Reads bytes only; it never executes, loads or imports the sample.

Coverage follows the 8 steps of lecture 4 (Steps of Static Analysis).
"""
from datetime import datetime, timezone

import pefile

from app.services.static_analysis import archive, dotnet, elf_parse, decode_strings, golang, packing, pe_extra, pe_parse, strings_iocs, triage

MIN_STRING_LEN = 5
MAX_STRINGS = 5000   # strings shown
IOC_STRINGS = 100000  # strings searched for IOCs (wider than the list shown)

LIMITATIONS = [
    "The static part reads bytes and runs nothing.",
    "Structure and imports are parsed for PE and ELF files; ZIP files are opened in memory (nested archives too); other archive types are not.",
    "Import and IOC findings are indicators for the analyst, not a verdict.",
    "Generated YARA rules are drafts and are not validated against clean software.",
]

COVERAGE = {
    "1_preparation": "outside this API: isolated VM + snapshot",
    "2_initial_triage": "implemented (hashes, file type)",
    "3_structural_analysis": "implemented for PE and ELF",
    "4_import_and_api_analysis": "implemented for PE and ELF",
    "5_strings_and_resources": "implemented (strings, IOCs, resource list with entropy)",
    "6_code_level_insights": "partial (entry-point listing and a map of call places, decode loops and hidden text with Capstone; no control-flow graph, no decompiler)",
    "7_packing_and_entropy": "implemented (entropy, UPX and PyInstaller markers, overlay, signature presence)",
    "8_documentation_and_reporting": "implemented (Word, Markdown, JSON and Experiment report)",
}


def _certificate(structure: dict | None) -> tuple:
    """The range of the signature. When bytes are hidden beside it, it is searched like the rest."""
    s = (structure or {}).get("signature") or {}
    v = s.get("verification") or {}
    return (s["offset"], s["offset"] + s["size"]) if s.get("present") and s.get("offset") and v.get("unreadable") is False and not v.get("hidden_bytes") else (0, 0)


def _made_with(data, kind: str, extra: dict | None) -> str | None:
    if kind not in ("pe", "elf"):
        return None
    return "Go" if golang.is_go(data) else ".NET" if (extra or {}).get("dotnet") else "NSIS installer" if kind == "pe" and data.find(b"\xef\xbe\xad\xdeNullsoftInst") >= 0 else None


def _loaded(data, kind: str) -> tuple:
    """([(address, file offset, size)], 32 or 64, is it x64)"""
    try:
        if kind == "elf":
            e = elf_parse.load(data)
            return [(s["va"], s["offset"], s["file_size"]) for s in e["segments"] if s["type"] == 1], e["bits"], e["machine"] == 62
        pe = pefile.PE(data=data, fast_load=True)
        try:
            return [(pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections], 64 if pe.OPTIONAL_HEADER.Magic == 0x20B else 32, pe.FILE_HEADER.Machine == 0x8664
        finally:
            pe.close()
    except (pefile.PEFormatError, elf_parse.ElfError):
        return [], 64, False


def analyze_artifact(analysis_id: str, filename: str, detected_type: str, data: bytes) -> dict:
    """Base analysis of ONE file (no nesting, no graph)."""
    file_type = triage.sniff_type(data)
    structure, imports, exports, indicators, arch, resources, extra, elf = None, [], [], [], None, None, None, None

    if detected_type == "pe":
        try:
            pe = pe_parse.load(data)
            try:
                structure = pe_parse.describe_structure(pe)
                imports = pe_parse.list_imports(pe)
                exports = pe_parse.list_exports(pe)
                imports += dotnet.native_functions(pe)
                indicators = pe_parse.import_indicators(imports)
                resources = pe_parse.list_resources(pe)
                extra = pe_extra.describe(pe, data)
                if extra.get("timestamp_is_hash") and structure:
                    structure["timestamp_utc"], structure["timestamp_note"] = None, "not a time: in this reproducible build the field holds a hash"
                file_type["description"] = f"PE{structure['bits'] or '?'} executable (Windows)"
            finally:
                pe.close()
        except pefile.PEFormatError as exc:
            structure = {"parse_error": str(exc)}
    elif detected_type == "elf":
        try:
            elf = elf_parse.describe(data)
            imports, indicators, exports = elf_parse.imports_exports(data)
            file_type["description"] = f"ELF{elf['bits']} {elf['type']} for {elf['machine']} (Linux/Unix)"
        except elf_parse.ElfError as exc:
            elf = {"parse_error": str(exc)}
    elif detected_type == "zip":
        file_type = {**file_type, "format": "ZIP"}
        arch = archive.list_zip(data)

    # ZIP members are compressed, so strings from the container itself would be noise.
    full = {"ascii": [], "utf16": [], "truncated": False} if detected_type == "zip" else strings_iocs.extract_strings(data, MIN_STRING_LEN, IOC_STRINGS, whole=True, skip=_certificate(structure))
    strings = {"ascii": [s[:300] for s in full["ascii"][:MAX_STRINGS]], "utf16": [s[:300] for s in full["utf16"][:MAX_STRINGS]],
               "truncated": full["truncated"] or len(full["ascii"]) > MAX_STRINGS or len(full["utf16"]) > MAX_STRINGS}
    pk = packing.assess(data, structure)
    for s in (elf or {}).get("segments", []):
        if "x" in s["rights"] and (s["entropy"] or 0) > 7.0 and s["file_size"] > 1024:
            pk["indicators"].append({"type": "high_section_entropy", "section": f"segment at {s['address']}", "detail": f"entropy {s['entropy']} > 7.0 in executable bytes"})
            pk["assessment"] = "indicators present: confirm with a packer detector (e.g. Detect-It-Easy)"
    decoded = decode_strings.find(data) if detected_type == "pe" else None
    totals: dict = {}
    base = strings_iocs.find_iocs(full, totals)
    made_with = _made_with(data, detected_type, extra)
    if made_with == "Go":
        base["urls"], open_end = golang.true_urls(data, base["urls"], *_loaded(data, detected_type))
        base["gateway_urls"] = [u for u in base["urls"] if strings_iocs._is_gateway(u)]
    if len(exports) >= 2000:
        totals["exported functions"] = "more than 2000"
    iocs = packing.merge_script_iocs({k: list(v) for k, v in base.items()}, pk)
    if decoded:
        for k, vals in decode_strings.iocs_from(decoded).items():
            for v in vals:
                if v not in iocs.setdefault(k, []) and len(iocs[k]) < 200:
                    iocs[k].append(v)
    not_plain = sorted({v for k, vals in iocs.items() for v in vals if v not in base.get(k, [])})[:400]
    return {
        "analysis_id": analysis_id,
        "filename": filename,
        "analyzed_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "detected_type": detected_type,
        "triage": {"size_bytes": len(data), "hashes": triage.compute_hashes(data), "file_type": file_type},
        "structure": structure,
        "pe_extra": extra,
        "made_with": made_with,
        "open_end": sorted(open_end) if made_with == "Go" else [],
        "elf": elf,
        "imports": imports,
        "import_indicators": indicators,
        "exports": exports,
        "archive": arch,
        "resources": resources,
        "packing": pk,
        "strings": strings,
        "iocs": iocs,
        "decoded_strings": decoded,
        "iocs_not_in_file": not_plain,
        "coverage": COVERAGE,
        "limitations": LIMITATIONS,
        "cut_lists": totals,
    }


SCHEMA_VERSION = 16


def _add_members(result: dict, evidence: list) -> None:
    """The indicators of the files inside an archive belong in its report too, each with the name of the file it is in."""
    where, cats, systems, imports = {}, set(), set(), []
    for ev in evidence:
        imports += [{"file": ev["name"], **i} for i in ev["import_indicators"]][:300 - len(imports)]
        cats.update(i["category"] for i in ev["import_indicators"])
        systems.update(["Windows"] if ev["is_pe"] else ["Linux"] if ev.get("is_elf") else [])
        for k, vals in ev["iocs"].items():
            have = result["iocs"].setdefault(k, [])
            for v in vals:
                if v not in have and len(have) < 200:
                    have.append(v)
                if len(where) < 1000:
                    where.setdefault(v, ev["name"])
    result["found_in"] = where
    result["iocs_not_in_file"] = sorted({v for vals in result["iocs"].values() for v in vals})[:400]  # compressed: not plain in the archive itself
    result["member_facts"] = {"categories": sorted(cats), "systems": sorted(systems), "imports": imports}


def analyze(
    analysis_id: str,
    filename: str,
    detected_type: str,
    data: bytes,
    max_depth: int = 10,
    max_nodes: int = 500,
    zip_password: bytes | None = None,
) -> dict:
    """Full ecosystem analysis: root file + safely listed nested artifacts + graph + rules."""
    from app.services.static_analysis import ecosystem, ml_ember, rules, yara_gen

    result = analyze_artifact(analysis_id, filename, detected_type, data)
    ml = ml_ember.score(data) if detected_type == "pe" else {"available": False, "reason": "only scored for single PE files"}
    eco = ecosystem.build(result, data, max_depth=max_depth, max_nodes=max_nodes, password=zip_password)
    hits = rules.evaluate(eco["evidence"])
    result.update(
        {
            "schema_version": SCHEMA_VERSION,
            "graph": eco["graph"],
            "heuristics": hits["heuristics"],
            "mitre": hits["mitre"],
            "ml": ml,
            "risk": rules.risk_terms(hits["heuristics"], ml),
            "yara": yara_gen.generate(eco["evidence"]),
        }
    )
    if detected_type == "zip":
        _add_members(result, eco["evidence"])
        packed = [ev["name"].split("!", 1)[-1] for ev in eco["evidence"] if any(p["type"] in ("packer_section_name", "known_packer_section") or p["type"] == "upx_marker" and "probably packed" in p["detail"] for p in ev["packing_indicators"])]
        result["packing"]["inside"] = packed[:50]
        from app.services.static_analysis import deadline, documents

        with deadline.earlier(3):
            result["answer"] = documents.examine(filename, bytes(data) if len(data) <= documents.TOTAL_BYTES else b"", {"format": "ZIP" if len(data) <= documents.TOTAL_BYTES else "HUGE"}, zip_password)
        result["packing"]["assessment"] = "only the archive itself was measured here; " + (f"packed programs inside: {', '.join(packed[:10])}" + (f" and {len(packed) - 10} more" if len(packed) > 10 else "") if packed else "the programs inside show no packer names")
    result["coverage"] = {**COVERAGE, **EXTRA_COVERAGE}
    result["limitations"] = [f"Only the first {len(result['exports']) if k == 'exported functions' else 200} of {n} {k} are listed." for k, n in result["cut_lists"].items()] + ([f"This is a Go program. Go keeps its texts without separators, and for {len(result['open_end'])} address(es) the end could not be told: the last letters can belong to another text."] if result.get("open_end") else []) + LIMITATIONS_V2
    return _redact_tree(result)


def _redact_tree(o):
    """Last line of defence: any webhook or bot token left in ANY text field (zip member names, section names, graph labels, file name) is hashed."""
    from app.services.static_analysis.sanitize import redact_secrets
    if isinstance(o, str):
        return redact_secrets(o)
    if isinstance(o, list):
        return [_redact_tree(x) for x in o]
    if isinstance(o, dict):
        return {(redact_secrets(k) if isinstance(k, str) else k): _redact_tree(v) for k, v in o.items()}
    return o


EXTRA_COVERAGE = {
    "ecosystem_graph": "implemented (in-memory ZIP extraction, SHA-256 visited set, depth and node caps)",
    "mitre_mapping": "implemented as indicator mapping from imports/strings (not observed behavior)",
    "yara_generation": "implemented (rule from imports/strings of each PE artifact)",
    "ml_classifier": "pre-trained EMBER2024 LightGBM (PE files up to 50 MB); bundled in the packaged apps; drives the verdict; not merged with the rules",
    "shap_explainability": "not implemented (depends on the ML classifier)",
    "disassembly": "entry-point listing and code map (Capstone), no control-flow graph",
    "authenticode": "offline check: does the signature fit this file, who signed it. Certificate chain, revocation and timestamp are not checked",
    "pyinstaller_upx": "detected from markers; PyInstaller scripts are decompressed in memory only (size-limited): nothing is written to disk, imported or run",
    "risk_score": "model score x100 (EMBER2024 only); not a probability; rules and threat-intel are not mixed in",
}

LIMITATIONS_V2 = [
    "This is the static part: it reads bytes and runs nothing. A run in the sandbox is separate, starts only when the user asks for it, and is reported in section 9a.",
    "Only ZIP containers are opened. PyInstaller and UPX are detected (PyInstaller contents are listed), but nothing is unpacked.",
    "A digital signature is checked offline (it fits the file or not, and who signed it). The signer is not checked against a trust store, so a signature that fits does not mean trusted.",
    "Import, string and ATT&CK findings are indicators, not proof of behavior and not a verdict.",
    "Strong and weak are rule-confidence labels, not maliciousness. Measured by the author: on 222 clean Windows files from Python packages 47% had a weak hit and 1 file a strong hit; on 123 course malware PE files 106 had any rule and 9 a strong rule. Ordinary software triggers them, so they are not part of the verdict.",
    "The verdict and Risk score come from the pre-trained public EMBER2024 model (bundled in the packaged apps; from source it needs the model file and the thrember and lightgbm packages). It scores single PE files up to 50 MB only (Linux programs, ZIP files and larger files get no verdict), and its output is a raw, uncalibrated model estimate, not a probability and not proof. It was checked on small sample sets that do not cover packed, .NET or commercial files.",
    "The model estimate is not combined with the rule hits. No SHAP. Antivirus and threat-intelligence lookups are optional and only use the hash.",
]
