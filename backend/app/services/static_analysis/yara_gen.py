"""YARA rule generation from the indicators of each PE artifact (paper phase 9, rule-based).

Rules use only strings and imports we actually found. They are a starting point for an analyst:
review them and test against clean files before use.
"""
import re

MAX_STRINGS = 8
MAX_IMPORTS = 4
WANTED = ("process_injection", "network", "anti_analysis", "dynamic_api_resolution")
_SAFE = re.compile(r"^[\x20-\x7e]{5,200}$")


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _rule(art: dict) -> str | None:
    cands = art["iocs"]["urls"] + art["iocs"]["registry_keys"] + art["iocs"]["file_paths"]
    strings = [s for s in cands if _SAFE.match(s)][:MAX_STRINGS]
    imports, seen = [], set()
    for i in art["import_indicators"]:
        if i["category"] in WANTED and (i["dll"].lower(), i["function"]) not in seen:
            seen.add((i["dll"].lower(), i["function"]))
            imports.append(i)
        if len(imports) >= MAX_IMPORTS:
            break
    if not strings and not imports:
        return None
    name = "MAMZO_" + art["sha256"][:12]
    lines = ['import "pe"', "", f"rule {name} {{", "  meta:",
             f'    description = "Indicators from {_esc(art["name"][:80])}"',
             f'    sha256 = "{art["sha256"]}"', '    generated_by = "MAMZO static analysis"',
             '    note = "auto-generated from imports and strings; review before use"']
    if strings:
        lines.append("  strings:")
        lines += [f'    $s{n} = "{_esc(s)}" ascii wide' for n, s in enumerate(strings)]
    cond = ["uint16(0) == 0x5A4D"]
    if strings:
        cond.append("1 of ($s*)")
    for i in imports:
        cond.append(f'pe.imports("{_esc(i["dll"])}", "{_esc(i["function"])}")')
    lines += ["  condition:", "    " + "\n    and ".join(cond), "}"]
    return "\n".join(lines)


def generate(artifacts: list, max_rules: int = 5) -> dict:
    rules = []
    for art in artifacts:
        text = _rule(art)
        if text:
            rules.append({"artifact": art["name"], "sha256": art["sha256"], "rule": text})
        if len(rules) >= max_rules:
            break
    return {
        "rules": rules,
        "note": "Generated from indicators found in this sample. Test against clean files before use.",
    }
