"""Named heuristic rules and MITRE ATT&CK mapping (paper phase 9, rule-based part only).

Every hit lists its evidence. Mapping is from import and string INDICATORS, not from observed
behavior. No numeric score is produced: the paper's weights (c1..c6) and the ML term are not
defined in the project documents we have, so we do not invent them.
"""

TECHNIQUES = {
    "T1055": "Process Injection",
    "T1622": "Debugger Evasion",
    "T1027": "Obfuscated Files or Information",
    "T1027.002": "Obfuscated Files or Information: Software Packing",
    "T1027.007": "Obfuscated Files or Information: Dynamic API Resolution",
    "T1036.001": "Masquerading: Invalid Code Signature",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1105": "Ingress Tool Transfer",
    "T1112": "Modify Registry",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1106": "Native API",
    "T1055.012": "Process Injection: Process Hollowing",
    "T1056.001": "Input Capture: Keylogging",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1057": "Process Discovery",
}


import re

from app.services.static_analysis import capabilities

_RUNKEY = re.compile(r"\\Run(?:Once|Services|ServicesOnce|Ex|OnceEx)?(?:\\|$|\s)", re.I)


NOISY_WHEN_WEAK = {"T1622", "T1027", "T1112", "T1105", "T1057"}


def _funcs(art: dict, category: str) -> set:
    return {i["function"] for i in art["import_indicators"] if i["category"] == category}


def _hit(rule_id, name, strength, techniques, evidence):
    return {"rule_id": rule_id, "name": name, "strength": strength, "techniques": techniques, "evidence": evidence}


def evaluate(artifacts: list) -> dict:
    heuristics = []
    for art in artifacts:
        who = art["name"]

        inj_strong = len(_funcs(art, "process_injection")) >= 2  # H-INJECT below already reports that: do not count it twice
        for c in capabilities.evaluate(set(art.get("import_names") or [])):
            if c["rule_id"] == "C-INJECT" and inj_strong:
                continue
            heuristics.append(_hit(c["rule_id"], c["name"], c["strength"], [c["technique"]] if c["technique"] else [],
                                   [{"artifact": who, "detail": ", ".join(c["functions"])}]))

        inj = _funcs(art, "process_injection")
        if inj:
            heuristics.append(_hit("H-INJECT", "Process injection APIs", "strong" if len(inj) >= 2 else "weak",
                                   ["T1055"], [{"artifact": who, "detail": ", ".join(sorted(inj))}]))
        ana = _funcs(art, "anti_analysis")
        if ana:
            heuristics.append(_hit("H-ANTIDEBUG", "Debugger check API", "weak", ["T1622"],
                                   [{"artifact": who, "detail": ", ".join(sorted(ana))}]))
        net = _funcs(art, "network")
        if net:
            techs = ["T1105"] if any(f.startswith("URLDownloadToFile") for f in net) else []
            heuristics.append(_hit("H-NETWORK", "Network APIs", "weak", techs,
                                   [{"artifact": who, "detail": ", ".join(sorted(net))}]))
        pex = _funcs(art, "process_execution")
        if pex:
            heuristics.append(_hit("H-EXEC", "Process execution APIs", "weak", [],
                                   [{"artifact": who, "detail": ", ".join(sorted(pex))}]))

        reg_api = _funcs(art, "registry_modification")
        run_keys = [k for k in art["iocs"].get("registry_keys", []) if _RUNKEY.search(k)]
        if reg_api and run_keys:
            heuristics.append(_hit("H-PERSIST", "Registry write plus Run key string", "strong", ["T1112", "T1547.001"],
                                   [{"artifact": who, "detail": f"{', '.join(sorted(reg_api))}; {run_keys[0][:120]}"}]))
        elif reg_api:
            heuristics.append(_hit("H-REGWRITE", "Registry write API", "weak", ["T1112"],
                                   [{"artifact": who, "detail": ", ".join(sorted(reg_api))}]))
        elif run_keys:
            heuristics.append(_hit("H-RUNKEY", "Run key string", "weak", ["T1547.001"],
                                   [{"artifact": who, "detail": run_keys[0][:120]}]))

        pk = art["packing_indicators"]
        names = [p for p in pk if p["type"] == "packer_section_name" or (p["type"] == "upx_marker" and "banner and" in p["detail"])]
        one_marker = [p for p in pk if p["type"] == "upx_marker" and "banner and" not in p["detail"]]
        entropy_hits = [p for p in pk if p["type"] == "high_section_entropy"]
        if names:
            heuristics.append(_hit("H-PACKER", "UPX marker or UPX-style section name", "strong", ["T1027.002"],
                                   [{"artifact": who, "detail": p.get("section") or p["detail"]} for p in names]))
        elif one_marker:
            heuristics.append(_hit("H-UPXSTR", "Single UPX marker (banner or magic only)", "weak", ["T1027.002"],
                                   [{"artifact": who, "detail": p["detail"]} for p in one_marker]))
        elif entropy_hits:
            heuristics.append(_hit("H-ENTROPY", "High-entropy section", "weak", ["T1027"],
                                   [{"artifact": who, "detail": p.get("section", "")} for p in entropy_hits]))

        # LoadLibrary + GetProcAddress is in nearly every program, so by itself it is only a weak note with no ATT&CK claim.
        # It is strong only next to a packing sign or injection APIs.
        dyn = _funcs(art, "dynamic_api_resolution")
        if dyn:
            corroborated = bool(inj or names or entropy_hits or [p for p in pk if p["type"] == "known_packer_section"])
            heuristics.append(_hit("H-DYNAPI", "Runtime API resolution", "strong" if corroborated and len(dyn) >= 2 else "weak",
                                   ["T1027.007"] if corroborated and len(dyn) >= 2 else [],
                                   [{"artifact": who, "detail": ", ".join(sorted(dyn))}]))

        known = [p for p in pk if p["type"] == "known_packer_section"]
        if known:
            heuristics.append(_hit("H-PACKER2", "Section name of a known packer or protector (not UPX)", "weak", ["T1027.002"],
                                   [{"artifact": who, "detail": f"{p['packer']}: {p.get('section')}"} for p in known]))

        if art.get("signature_integrity") in ("file_modified_after_signing", "signature_broken"):
            heuristics.append(_hit("H-SIGBAD", "Signature present but does not fit the file", "weak", ["T1036.001"],
                                   [{"artifact": who, "detail": art["signature_integrity"].replace("_", " ")}]))

    # A weak hit on a very common API must not put an ATT&CK technique on the report by itself.
    mitre: dict[str, dict] = {}
    for h in heuristics:
        for t in h["techniques"]:
            if h["strength"] == "weak" and t in NOISY_WHEN_WEAK and not any(
                    o["strength"] == "strong" and t in o["techniques"] for o in heuristics):
                continue
            m = mitre.setdefault(t, {"technique_id": t, "name": TECHNIQUES[t], "rules": [], "evidence_count": 0,
                                     "basis": "import/string indicator, not observed behavior"})
            if h["rule_id"] not in m["rules"]:
                m["rules"].append(h["rule_id"])
            m["evidence_count"] += len(h["evidence"])
    return {"heuristics": heuristics, "mitre": sorted(mitre.values(), key=lambda m: m["technique_id"])}


def risk_terms(heuristics: list) -> dict:
    """The paper's consensus terms, reported separately. Only the heuristic term has data."""
    return {
        "score": None,
        "reason": "not computed: ML term, heuristic weights and threat-intel are not defined yet",
        "terms": {
            "ml_probability": None,
            "heuristic_hits": {
                "strong": sum(1 for h in heuristics if h["strength"] == "strong"),
                "weak": sum(1 for h in heuristics if h["strength"] == "weak"),
            },
            "threat_intel_boost": None,
            "trust_penalty": None,
        },
    }
