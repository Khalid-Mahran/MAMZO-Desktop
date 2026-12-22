"""YARA rule generation from the indicators of each PE artifact (paper phase 9, rule-based).

Rules use only strings and imports we actually found. They are a starting point for an analyst:
review them and test against clean files before use.
"""
import re

from app.services.static_analysis.strings_iocs import _is_gateway

MAX_STRINGS = 8
MAX_IMPORTS = 4
WANTED = ("process_injection", "network", "anti_analysis", "hooking", "service_control", "crypto", "kernel")
# Things nearly every Windows program contains: a rule built on them matches clean files.
GENERIC_IMPORTS = {"InternetOpen", "InternetOpenA", "InternetOpenW", "connect", "send", "recv", "WSAStartup", "OpenProcessToken",
                   "IsDebuggerPresent", "OutputDebugStringA", "OutputDebugStringW", "CryptAcquireContextA", "CryptAcquireContextW",
                   "getaddrinfo", "gethostbyname"}
GENERIC_STRINGS = ("schemas.microsoft.com", "schemas.openxmlformats", "www.w3.org", "microsoft.com/", "windowsupdate",
                   "google\\update", "google.com/", "verisign.com", "digicert.com", "symantec.com", "sectigo.com",
                   "github.com", "python.org", "apache.org", "currentversion\\run", "software\\microsoft\\windows\\currentversion\\explorer", "openssl.org", "mozilla.org", "thawte", "usertrust", "sectigo", "comodo", "ocsp.", "nsis.sf.net", "sysprep", "gnu.org",
                   "numpy.org", "scipy.org", "launchpad.net", "qt.io", "curl.se", "curl.haxx.se", "spdx.org", "kitware.com", "adobe.com", "pypi.org", "readthedocs", "debian.org", "ubuntu.com", "sourceforge.net", "rust-lang.org", "golang.org", "zlib.net", "unicode.org",
                   "stackoverflow.com", "sqlite.org", "boost.org", "llvm.org", "khronos.org", "ietf.org", "iana.org", "wikipedia.org", "bugzilla", "example.com", "globalsign.", "letsencrypt", "entrust.net", "godaddy.com", "wixtoolset", "electronjs.org", "chromium.org", "nodejs.org", "java.com", "oracle.com", "opensource.org", "creativecommons.org")
_SAFE = re.compile(r"^[\x20-\x7e]{5,200}\Z")
_SYSTEM_PATH = re.compile(r"(?i)^[a-z]:\\(?:windows|program files|programdata|users)\\")  # system folders: clean software has such paths too


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _rule(art: dict) -> str | None:
    cands = art["iocs"]["urls"] + art["iocs"]["registry_keys"] + art["iocs"]["file_paths"]
    hidden = set(art.get("iocs_not_in_file") or [])  # decoded or decompressed indicators are not plain text in the file
    strings = [s for s in cands if s not in hidden and len(s) >= 12 and not re.match(r"^[A-Za-z]:\\\w+$", s) and not _SYSTEM_PATH.match(s) and _SAFE.match(s) and not any(g in s.lower() for g in GENERIC_STRINGS)][:MAX_STRINGS]
    imports, seen = [], set()
    for i in art["import_indicators"]:
        if not (_SAFE.match(i["dll"]) and _SAFE.match(i["function"])) or i["function"] in GENERIC_IMPORTS or i.get("managed"):  # a function that .NET declares is not in the import table
            continue
        if i["category"] in WANTED and (i["dll"].lower(), i["function"]) not in seen:
            seen.add((i["dll"].lower(), i["function"]))
            imports.append(i)
        if len(imports) >= MAX_IMPORTS:
            break
    # Imports alone are too common to identify anything (three WinINet or service APIs match every updater or installer): a specific string is required.
    if not strings:
        return None
    # One ordinary web address is in many unrelated programs: a second string, a watched import or a drop-point style address is needed.
    if len(strings) == 1 and not imports and re.match(r"https?://", strings[0], re.I) and not _is_gateway(strings[0]) and not re.match(r"https?://\d", strings[0]) and (art.get("is_pe", True) or art.get("is_elf")):
        return None
    name = "MAMZO_" + art["sha256"][:12]
    is_pe = art.get("is_pe", True)  # a script or config inside a ZIP has no MZ header and no imports
    shown = _esc(re.sub(r"[^\x20-\x7e]", "?", art["name"][:80]))
    lines = (['import "pe"', ""] if is_pe else []) + [f"rule {name} {{", "  meta:",
             f'    description = "Indicators from {shown}"',
             f'    sha256 = "{art["sha256"]}"', '    generated_by = "MAMZO static analysis"',
             '    note = "auto-generated from imports and strings; review before use"']
    if strings:
        lines.append("  strings:")
        lines += [f'    $s{n} = "{_esc(s)}" ascii wide' for n, s in enumerate(strings)]
    cond = ["uint16(0) == 0x5A4D"] if is_pe else ["uint32(0) == 0x464C457F"] if art.get("is_elf") else []
    if strings:
        cond.append("all of ($s*)" if len(strings) <= 2 else "2 of ($s*)")
    for i in (imports if is_pe else []):
        kind = "pe.IMPORT_ANY, " if i.get("delayed") else ""  # the short form does not see delay-loaded libraries
        cond.append(f'pe.imports({kind}"{_esc(i["dll"])}", "{_esc(i["function"])}")')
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
