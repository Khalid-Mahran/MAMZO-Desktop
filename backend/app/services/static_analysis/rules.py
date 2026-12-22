"""Named heuristic rules and MITRE ATT&CK mapping (paper phase 9, rule-based part only).

Every hit lists its evidence. Mapping is from import and string INDICATORS, not from observed
behavior. No combined score is produced: the paper's weights (c1..c6) are not defined in the project
documents we have, so we do not invent them. The verdict and the Risk score use the EMBER2024 estimate alone.
"""

import math

TECHNIQUES = {
    "T1055": "Process Injection",
    "T1622": "Debugger Evasion",
    "T1027": "Obfuscated Files or Information",
    "T1027.002": "Obfuscated Files or Information: Software Packing",
    "T1027.007": "Obfuscated Files or Information: Dynamic API Resolution",
        "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1105": "Ingress Tool Transfer",
    "T1112": "Modify Registry",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1106": "Native API",
    "T1055.012": "Process Injection: Process Hollowing",
    "T1056.001": "Input Capture: Keylogging",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1057": "Process Discovery",
    "T1567": "Exfiltration Over Web Service",
    "T1555.003": "Credentials from Password Stores: Credentials from Web Browsers",
}


import re

from app.services.static_analysis import capabilities, strings_iocs

_RUNKEY = re.compile(r"\\Run(?:Once|Services|ServicesOnce|Ex|OnceEx)?(?:\\|$|\s)", re.I)


NOISY_WHEN_WEAK = {"T1622", "T1027", "T1112", "T1105", "T1057", "T1055", "T1056.001", "T1547.001", "T1555.003", "T1567", "T1543.003", "T1027.002"}


def _funcs(art: dict, category: str) -> set:
    return {i["function"] for i in art["import_indicators"] if i["category"] == category}


def _hit(rule_id, name, strength, techniques, evidence):
    return {"rule_id": rule_id, "name": name, "strength": strength, "techniques": techniques, "evidence": evidence}


def _steps(art: dict) -> dict:
    """Which attack steps this one file shows, from the same indicators the single-file rules use."""
    iocs = art["iocs"]
    run_keys = [k for k in iocs.get("registry_keys", []) if _RUNKEY.search(k)]
    net = _funcs(art, "network")
    return {
        "inject": len(_funcs(art, "process_injection")) >= 2,  # one injection API is common in debuggers, AV and accessibility tools
        "network": bool(net),
        "download": any(f.startswith("URLDownloadToFile") for f in net),
        "execute": bool(_funcs(art, "process_execution")),
        "persist": bool(run_keys),
        "steal": bool(iocs.get("browser_data_paths")),
        "send": bool(iocs.get("exfil_endpoints")) or (bool(net) and bool(iocs.get("gateway_urls"))),
    }


# Each chain needs every step, found in at least two different files. Indicators only, no weights.
CHAINS = [
    ("X-LOADER-NET", "Co-occurring indicators: several injection APIs in one file, network APIs in another", ("inject", "network")),
    ("X-DROP-PERSIST", "Co-occurring indicators: file download API, process execution and a Run key string in different files", ("download", "execute", "persist")),
    ("X-STEAL-SEND", "Co-occurring indicators: browser data path strings in one file, a webhook or gateway URL in another", ("steal", "send")),
]


def _chains(artifacts: list) -> list:
    per: dict = {}
    for art in artifacts:
        key = art.get("node_id") or art.get("sha256") or art["name"]  # two files can share a name
        cur = per.setdefault(key, {"name": art["name"] or "(unnamed)", "steps": {}})
        for k, v in _steps(art).items():
            cur["steps"][k] = cur["steps"].get(k, False) or v
    out = []
    for rule_id, name, steps in CHAINS:
        who = {s: sorted(p["name"] for p in per.values() if p["steps"].get(s)) for s in steps}
        if not all(who.values()):
            continue
        if any(all(p["steps"].get(st) for st in steps) for p in per.values()):
            continue  # one file holds every step: that is not a cross-file finding
        out.append(_hit(rule_id, name, "weak", [], [{"artifact": ", ".join(v[:3]), "detail": s} for s, v in who.items()]))
    return out


def evaluate(artifacts: list) -> dict:
    heuristics = []
    for art in artifacts:
        who = art["name"]

        caps = capabilities.evaluate(set(art.get("import_names") or []))
        inj_cap = any(c["rule_id"] in ("C-INJECT", "C-HOLLOW") for c in caps)  # these need three or four API groups together
        for c in caps:
            heuristics.append(_hit(c["rule_id"], c["name"], c["strength"], [c["technique"]] if c["technique"] else [],
                                   [{"artifact": who, "detail": ", ".join(c["functions"])}]))

        inj = _funcs(art, "process_injection")
        if set(inj) == {"SetThreadContext"}:  # alone it is part of the Go runtime and of crash handlers
            inj = []
        if inj and not inj_cap:  # one or two such APIs also appear in debuggers, hooking libraries and security products
            heuristics.append(_hit("H-INJECT", "Process injection APIs (not enough together for a capability)", "weak",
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
            odd = any(re.search(r"(?i)\\(temp|appdata|users\\public)\\", k) for k in art["iocs"].get("file_paths", []))  # installers also set Run keys: strong only with a user-writable path
            heuristics.append(_hit("H-PERSIST", "Autostart indicators: registry write plus Run key string", "strong" if odd else "weak", ["T1112", "T1547.001"],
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
            sect = any(p["type"] == "packer_section_name" for p in names)  # banner and magic strings alone also appear in UPX itself and in security tools
            heuristics.append(_hit("H-PACKER", "UPX marker or UPX-style section name (UPX is also used by legitimate software)", "strong" if sect else "weak", ["T1027.002"],
                                   [{"artifact": who, "detail": p.get("section") or p["detail"]} for p in names]))
        elif one_marker:
            heuristics.append(_hit("H-UPXSTR", "Single UPX marker (banner or magic only)", "weak", ["T1027.002"],
                                   [{"artifact": who, "detail": p["detail"]} for p in one_marker]))
        elif entropy_hits:
            heuristics.append(_hit("H-ENTROPY", "High-entropy section", "weak", ["T1027"],
                                   [{"artifact": who, "detail": p.get("section", "")} for p in entropy_hits]))

        # LoadLibrary + GetProcAddress is in nearly every program. Importing them does not show API hashing or hidden resolution,
        # so this stays a weak note with no ATT&CK claim, whatever else is present.
        dyn = _funcs(art, "dynamic_api_resolution")
        if dyn:
            heuristics.append(_hit("H-DYNAPI", "Runtime API resolution", "weak", [],
                                   [{"artifact": who, "detail": ", ".join(sorted(dyn))}]))

        known = [p for p in pk if p["type"] == "known_packer_section"]
        if known:
            heuristics.append(_hit("H-PACKER2", "Section name of a known packer or protector (not UPX)", "weak", ["T1027.002"],
                                   [{"artifact": who, "detail": f"{p['packer']}: {p.get('section')}"} for p in known]))

        iocs = art["iocs"]
        hooks = iocs.get("exfil_endpoints", [])
        bpaths = iocs.get("browser_data_paths", [])
        gates = iocs.get("gateway_urls", [])
        steal_api = "CryptUnprotectData" in set(art.get("import_names") or [])
        cred_paths = [b for b in bpaths if re.search(r"Login Data|key4\.db|logins\.json|leveldb", b, re.I)]
        if hooks:
            strong_exfil = bool(cred_paths) and steal_api
            heuristics.append(_hit("H-EXFIL", "Chat webhook or bot endpoint string present" + (" next to browser credential access" if strong_exfil else ""),
                                   "strong" if strong_exfil else "weak", ["T1567"] if strong_exfil else [],
                                   [{"artifact": who, "detail": h[:120]} for h in hooks[:5]]))
        if bpaths:
            strong_b = bool(cred_paths) and steal_api and bool(hooks or (gates and net))  # any network API alone is also true of browsers and backup tools
            heuristics.append(_hit("H-BROWSERDATA", "Possible credential-store access: browser or chat-app data path strings" + (" with a decryption API and a send-out indicator" if strong_b else ""),
                                   "strong" if strong_b else "weak", ["T1555.003"] if strong_b else [],
                                   [{"artifact": who, "detail": b[:120]} for b in bpaths[:5]]))
        marks = iocs.get("family_markers", [])
        if marks:
            specific = [m for m in marks if m not in strings_iocs.CONTEXT_MARKERS]  # Chromium and Tor text is also in browsers and privacy apps
            heuristics.append(_hit("H-MARKERS", "Strings seen in stealer or ransomware code, also found in AV, backup and browser software (" + ", ".join(marks[:4]) + ")",
                                   "strong" if len(specific) >= 2 else "weak", [], [{"artifact": who, "detail": m} for m in marks[:6]]))
        if gates:
            heuristics.append(_hit("H-GATEWAY", "URL ending in a script or blob name (.php .asp .bin)", "weak", [],
                                   [{"artifact": who, "detail": g[:120]} for g in gates[:5]]))

        if art.get("signature_integrity") in ("file_modified_after_signing", "signature_broken"):
            heuristics.append(_hit("H-SIGBAD", "Signature present but does not fit the file", "weak", [],
                                   [{"artifact": who, "detail": art["signature_integrity"].replace("_", " ")}]))

    heuristics += _chains(artifacts)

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


VERDICT_MALICIOUS = 0.90
NO_SIGN = "No strong sign (this does not mean safe)"


def risk_terms(heuristics: list, ml: dict | None = None) -> dict:
    """The paper's consensus terms, reported separately. Only the heuristic term has data."""
    prob = ml["malicious_probability"] if ml and ml.get("available") else None
    if prob is None:
        verdict = {"label": "No verdict", "basis": "No model score for this file" + (f" ({ml.get('reason')})" if ml and ml.get("reason") else "") + ". Rules alone are not a verdict."}
    else:
        label = "Likely malicious" if prob >= VERDICT_MALICIOUS else "Suspicious" if prob >= 0.5 else NO_SIGN
        verdict = {"label": label, "basis": f"EMBER2024 pre-trained model estimate {int(prob * 1000) / 1000:.3f}. Likely malicious at 0.90 or more, Suspicious from 0.50. "
                   "Measured by the author, not by the model's creators: on 222 clean Windows files from Python packages 0 reached 0.90 and 2 reached 0.50; "
                   "on 258 malware files from the course set 211 (82%) reached 0.90 and 25 stayed below 0.50; on 46 more clean files from real tools 1 reached 0.90 (WinSW, a false positive); on 62 other small developer and admin programs, mostly unsigned, 4 reached 0.90 and 22 reached 0.50. "
                   "The sets are small, do not cover packed, .NET or commercial files, and the public course malware was not checked against the model's training data, so 82% is probably an upper bound. "
                   "A low score does not mean the file is safe: packed, .NET and new malware can score low. This is a model score, not a probability and not proof."}
    return {
        "verdict": verdict,
        "model_score_100": min(100, math.floor(round(prob * 100, 6))) if prob is not None else None,  # rounded down, so the score never reads above the line the label used
        "score": None,
        "reason": "Rule results have no score; no combined score: the weights that would merge the ML term, heuristics and threat-intel are not defined. " + ("The verdict above uses the ML estimate alone" if verdict else "There is no verdict without a model score"),
        "terms": {
            "ml_probability": ml["malicious_probability"] if ml and ml.get("available") else None,
            "ml_note": "uncalibrated estimate from a public pre-trained model, not a verdict" if ml and ml.get("available") else None,
            "heuristic_hits": {
                "strong": sum(1 for h in heuristics if h["strength"] == "strong"),
                "weak": sum(1 for h in heuristics if h["strength"] == "weak"),
            },
            "threat_intel_boost": None,
            "trust_penalty": None,
        },
    }
