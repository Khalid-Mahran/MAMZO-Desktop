"""Plain-language explanation of a verdict, built only from facts already in the analysis.

Nothing here is a new finding: every sentence is produced from a field the analysis already holds, and the text
never says more than that field does (a capability is "can", never "did"; a missing model score gives no verdict).
"""
from app.services.static_analysis import inspector

_HEAD = {
    "red": "The model rates this program as likely malicious.",
    "amber": "The model rates this program as suspicious.",
    "green": "The model found no strong sign of malware. This does not mean the file is safe.",
    "grey": "No verdict could be given for this file.",
}
_ACTION = {
    "red": "Do not open it on a normal computer. Keep it away from other people, and check its hash on VirusTotal if you can share the hash.",
    "amber": "Treat it with care: do not open it on a normal computer until someone has checked it further.",
    "green": "If the file came from an unknown source, still check where it came from before you open it.",
    "grey": "Ask someone to check it with another tool.",
}
_STRONG = ("C-INJECT", "C-HOLLOW")
_EN_CAP = {
    "C-INJECT": "inject code into another program", "C-HOLLOW": "empty another program and run its own code in it (process hollowing)", "C-KEYLOG": "watch the keyboard (key loggers use these functions, and so do some normal window programs)",
    "C-DLEXEC": "download something and then start a program", "C-SERVICE": "install and start a Windows service", "C-SOCKET": "connect to another computer over the network", "C-HTTP": "talk to web sites",
    "C-PROCENUM": "list the running programs", "C-ENCFILES": "go through files and encrypt data (this can be ransomware; it is not proof)", "C-PRIV": "switch on a right that it already has", "C-ANTIDBG": "check whether an analysis tool is watching it",
}
_SIG = {
    "valid_for_this_file": "It carries a digital signature that fits this file: the signed parts were not changed after signing. Whether the signer can be trusted is not checked.",
    "file_modified_after_signing": "It carries a digital signature, but the signature does NOT fit this file: the file was changed after signing, or the signature was copied from another program. Do not trust the name of the publisher.",
    "signature_broken": "It carries a digital signature that is broken. Do not trust the name of the publisher.",
}


def not_read(st: dict) -> str | None:
    """A sentence when a part of an archive was not read. A quiet result would look like a clean one."""
    if (st.get("archive") or {}).get("parse_error"):
        return "This ZIP is damaged and could not be opened. NOTHING in it was checked."
    g = st.get("graph") or {}
    total, locked = g.get("unread") or 0, g.get("unread_locked") or 0
    aes = sum(t.get("reason") == "aes_encryption_not_supported" for t in g.get("truncated") or [])
    if locked:
        return f"{locked} file(s) inside need the right password and were NOT checked."
    if aes:
        return f"{aes} file(s) inside use AES encryption, which is not supported, and were NOT checked."
    if total:
        return f"{total} file(s) inside were skipped or cut and were NOT fully checked."
    return None


def explain(st: dict, behavior: dict | None = None, ran: bool = False) -> dict:
    ml = st.get("ml") or {}
    prob = ml.get("malicious_probability") if ml.get("available") else None
    light = inspector.light_for(prob)
    pct = inspector.percent_of(prob) if prob is not None else None
    en = []

    gap = not_read(st)
    if gap:
        en.append(gap)
    if pct is not None:
        en.append(f"Model score: {pct}% (EMBER2024). It is a score, not the chance that the file is malware.")

    caps = [h for h in (st.get("heuristics") or []) if str(h.get("rule_id", "")).startswith("C-")]
    archive = st.get("detected_type") == "zip"
    who: dict = {}  # one sentence for each ability, the strongest first; in an archive it names the files
    for h in sorted(caps, key=lambda h: h.get("strength") != "strong"):
        names = who.setdefault(h["rule_id"], (h, []))[1]
        names += [n for n in (str(e.get("artifact") or "").rsplit("!", 1)[-1] for e in h.get("evidence") or []) if n and n not in names]
    for h, names in list(who.values())[:8]:
        e = _EN_CAP.get(h["rule_id"], h["name"])
        if archive and names:
            more = len(names) - 3
            en.append(f"By imported functions, {', '.join(names[:3])}{f' and {more} more' if more > 0 else ''} can {e}. This says what the program is able to do, not that it did it.")
        else:
            en.append(f"By its imported functions it can {e}. This says what it is able to do, not that it did it.")
    auto = [h for h in st.get("heuristics") or [] if h.get("rule_id") == "H-PERSIST" and h.get("strength") != "strong"]
    if auto and archive:
        names = list(dict.fromkeys(str(e.get("artifact") or "").rsplit("!", 1)[-1] for h in auto for e in h.get("evidence") or []))
        en.append(f"{', '.join(names[:3])}{f' and {len(names) - 3} more' if len(names) > 3 else ''} can write to the registry and hold the name of a key that starts programs at logon. Installers do this too.")
    elif auto:
        en.append("It can write to the registry and holds the name of a key that starts programs at logon. Installers do this too.")

    strong = [h for h in (st.get("heuristics") or []) if h.get("strength") == "strong" and h not in caps]
    if strong:
        strong = list({h["rule_id"]: h for h in strong}.values())
        names = "; ".join(str(h["name"]) for h in strong[:5])
        en.append(f"Strong rule(s) matched: {names}. A rule is a hint from the file, not proof.")
    alarm = list(dict.fromkeys(a["what"] for a in (behavior or {}).get("alarm") or []))
    if alarm:
        en.append("Warning from the recording: the program " + ", ".join(alarm) + ". Most ordinary programs do not do this (installers and updaters can). Treat the file as suspicious, whatever colour the light has.")
    did = [f"{t['name']} ({t['id']})" for t in (behavior or {}).get("techniques") or [] if t["level"] == "seen"]
    if did:
        en.append("While it ran, the recording showed: " + "; ".join(did[:10]) + ".")

    pk = st.get("packing") or {}
    kinds = {i["type"] for i in pk.get("indicators") or []}
    run = {s["name"] for s in (st.get("structure") or {}).get("sections") or [] if "X" in str(s.get("flags", "")).upper().replace("EXECUTE", "X") or s.get("executable")}
    hides = kinds & {"known_packer_section", "packer_section_name"} or any(i["type"] == "upx_marker" and "probably packed" in str(i.get("detail")) for i in pk.get("indicators") or []) or any(i["type"] == "high_section_entropy" and (i["section"] in run or str(i["section"]).startswith("segment")) for i in pk.get("indicators") or [])
    if "pyinstaller_bundle" in kinds:
        en.append("It is a Python program built with PyInstaller, which many normal programs use.")
    if "high_section_entropy" in kinds and not hides:
        en.append("A data part of the file is compressed or encrypted. Pictures and other packed data look like this too.")
    if hides:
        en.append("The file looks packed or hides its code, which malware often does but legitimate software also does.")

    ov = (st.get("structure") or st.get("elf") or {}).get("overlay") or {}
    if (ov.get("size") or 0) >= 1024 and ov.get("looks_like") == "symbol table of the compiler" and ov["size"] > 4 << 20:
        en.append(f"{ov['size']} bytes stand behind the end of the program and are declared as a symbol table of the compiler. That is a lot for one.")
    elif (ov.get("size") or 0) >= 1024 and ov.get("entropy") != 0 and ov.get("looks_like") != "symbol table of the compiler" and "pyinstaller_bundle" not in kinds:
        en.append(f"{ov['size']} bytes stand behind the end of the program" + (f" (they begin like a {ov['looks_like']})" if ov.get("looks_like") else "") + ". Installers keep their files there, and some programs hide data there.")

    sig = (st.get("structure") or {}).get("signature") or {}
    if sig.get("present") and (sig.get("verification") or {}).get("unreadable", not sig.get("verification")):
        en.append("The place for a digital signature is filled, but no signature could be read there. Treat the file as unsigned.")
    elif sig.get("present"):
        e = _SIG.get((sig.get("verification") or {}).get("integrity"), "It carries a digital signature, but this tool could not check it.")
        en.append(e)
        if (sig.get("verification") or {}).get("hidden_bytes"):
            n = sig["verification"]["hidden_bytes"]
            en.append(f"{n} extra bytes stand in the table of the signature. The signature does not cover them, so something can be hidden there.")
    elif st.get("detected_type") == "pe":
        en.append("The file holds no digital signature, so there is no named publisher to check. (Windows keeps the signature of many of its own files in a separate catalog, which is not read here.)")

    iocs = st.get("iocs") or {}
    n_urls, n_ips, n_hosts = len(iocs.get("urls") or []), len(iocs.get("ipv4") or []), len(iocs.get("hosts") or [])
    if n_hosts:
        en.append(f"Its text contains {n_hosts} host name(s) written alone, for example {iocs['hosts'][0]}.")
    if n_urls or n_ips:
        en.append(f"Its text contains {n_urls} web address(es) and {n_ips} IP address(es); check where they point before trusting it.")
    if iocs.get("exfil_endpoints") or iocs.get("browser_data_paths"):
        en.append("It mentions places that data thieves use (upload endpoints or browser data folders).")

    if st.get("resources") and any(e.get("embedded_pe") for e in (st["resources"].get("entries") or [])):
        en.append("It contains another program inside its resources.")

    if not en:
        en.append("The rules found nothing that stands out in this file, and there is no model score for it.")
    act = "amber" if alarm and light in ("green", "grey") else light
    return {
        "light": light,
        "summary": _HEAD[light],
        "reasons": en,
        "what_to_do": _ACTION[act],
        "caution": "The light comes from the bytes of the file and does not use the recording. No verdict does not mean safe." if ran and light == "grey" else "The file was only read, not run. No verdict does not mean safe." if light == "grey" else "The verdict comes from the bytes of the file, not from running it. It can miss new, packed or .NET malware.",
    }
