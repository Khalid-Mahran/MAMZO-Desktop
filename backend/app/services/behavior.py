"""Puts everything about one sample side by side: ATT&CK techniques with how well each one is supported, what to watch and how to protect,
one time line, and the values that are not written in the file.

Three levels, and they never mix:
  seen : a recording or the sandbox shows the program doing it
  can  : the program has the functions for it (imports or call places in the code)
  hint : one function, text in the file or a code pattern points to it
The verdict light is not touched by any of this.
"""
import re
from datetime import datetime, timezone

from app.services.evidence import pcap

LEVELS = ("seen", "can", "hint")
# Actions that ordinary programs rarely take. A recording that shows one is reported beside the light as a warning; there is no weight and no
# second score. The list was chosen by meaning, not fitted: no file system, process list, web request or registry write alone is in it.
ALARM = {"T1547": "starts itself again after a restart", "T1053": "starts itself again after a restart", "T1543": "starts itself again after a restart", "T1546": "starts itself again after a restart",
         "T1055": "puts code into another program", "T1056.001": "watches the keyboard", "T1070.004": "deletes its own file", "T1490": "removes backups or recovery",
         "T1486": "encrypts files", "T1036.005": "names itself like a Windows program", "T1140": "uses an address that is not written in its file"}
NAMES = {
    "T1055": "Process Injection", "T1055.012": "Process Hollowing", "T1622": "Debugger Evasion", "T1027": "Obfuscated Files or Information", "T1027.002": "Software Packing", "T1140": "Deobfuscate/Decode Files or Information",
    "T1071.001": "Web Protocols", "T1105": "Ingress Tool Transfer", "T1112": "Modify Registry", "T1547.001": "Registry Run Keys / Startup Folder", "T1053.003": "Cron", "T1547.004": "Winlogon Helper DLL", "T1546.004": "Unix Shell Configuration Modification", "T1547.013": "XDG Autostart Entries", "T1543.003": "Windows Service", "T1543.002": "Systemd Service",
    "T1056.001": "Keylogging", "T1113": "Screen Capture", "T1115": "Clipboard Data", "T1057": "Process Discovery", "T1082": "System Information Discovery", "T1033": "System Owner/User Discovery", "T1087.001": "Local Account",
    "T1016": "System Network Configuration Discovery", "T1614.001": "System Language Discovery", "T1497.003": "Time Based Checks", "T1678": "Delay Execution", "T1053.005": "Scheduled Task", "T1055.004": "Asynchronous Procedure Call", "T1490": "Inhibit System Recovery", "T1059.003": "Windows Command Shell", "T1059.001": "PowerShell", "T1059.004": "Unix Shell",
    "T1070.004": "File Deletion", "T1036": "Masquerading", "T1036.005": "Match Legitimate Resource Name or Location", "T1222.002": "Linux and Mac File and Directory Permissions Modification", "T1567": "Exfiltration Over Web Service", "T1555.003": "Credentials from Web Browsers",
    "T1106": "Native API", "T1027.007": "Dynamic API Resolution", "T1055.008": "Ptrace System Calls", "T1620": "Reflective Code Loading",
}
# technique -> (what to watch, how to protect). Sysmon numbers are the event ids of Microsoft Sysmon.
ADVICE = {
    "T1055": ("Sysmon 8 (CreateRemoteThread) and 10 (ProcessAccess) from a program that is not a debugger.", "Turn on the attack-surface and memory protection rules of the endpoint product."),
    "T1055.008": ("ptrace calls from a program that is not a debugger (auditd).", "Set kernel.yama.ptrace_scope to 1 or more."),
    "T1622": ("Little to watch; expect the sample to behave differently under a debugger.", "Analyse it again with an anti-anti-debug plugin or in an emulator."),
    "T1027": ("New programs with very high entropy.", "Block unsigned programs from user folders."),
    "T1027.002": ("New programs with packer section names.", "Unpack it in the VM and analyse the result as its own file."),
    "T1140": ("Addresses that appear in memory or in the network but not in the file.", "Add the decoded addresses to the block list, not only the text of the file."),
    "T1071.001": ("Web requests from a program that is not a browser; the same gap between requests; the user agent.", "Block the addresses at the proxy or firewall, and look for them in older proxy logs."),
    "T1105": ("Sysmon 11 (file created) for programs and scripts written by a program that also uses the network.", "Block program downloads for normal users at the proxy."),
    "T1112": ("Sysmon 12 to 14 (registry) for the keys in the evidence.", "Limit who can change machine keys."),
    "T1547.001": ("Sysmon 13 (registry value set) on ...\\CurrentVersion\\Run, and Sysmon 11 (file created) in the Startup folder.", "Remove the value and the file it points to; list the autostart entries of all machines with Autoruns."),
    "T1546.004": ("Changes in ~/.bashrc, ~/.profile and /etc/profile.d.", "Remove the added lines; compare the file with the one of a clean user."),
    "T1547.013": ("New files in ~/.config/autostart.", "Remove the entry and the program it starts."),
    "T1547.004": ("Sysmon 13 on ...\\Winlogon\\Shell and Userinit.", "Set the value back to the one of a clean machine and remove the file it points to."),
    "T1053.003": ("Changes in /etc/cron*, /var/spool/cron and in the crontab of each user.", "Remove the line; allow cron only for named users (cron.allow)."),
    "T1543.003": ("System log event 7045 (a service was installed).", "Remove the service; do not give normal users administrator rights."),
    "T1543.002": ("New files in /etc/systemd/system and ~/.config/systemd.", "Disable and remove the unit."),
    "T1056.001": ("Programs that set a keyboard hook.", "Change the passwords typed on that machine from another machine."),
    "T1113": ("Repeated screen copies by a program without a window.", "Treat what was on the screen as known to others."),
    "T1115": ("Clipboard reads by a program in the background.", "Treat copied passwords as known to others."),
    "T1057": ("Normal for many tools; useful together with other signs.", "No direct protection."),
    "T1082": ("Normal for many programs; useful together with other signs.", "No direct protection."),
    "T1033": ("Normal for many programs; useful together with other signs.", "No direct protection."),
    "T1087.001": ("Reads of /etc/passwd by a program that does not need it.", "No direct protection; keep /etc/shadow readable by root only."),
    "T1016": ("Useful together with other signs.", "No direct protection."),
    "T1614.001": ("A language check followed by an early exit.", "Analyse it again with another language setting."),
    "T1497.003": ("Many reads of the clock in a short time.", "Analyse it again on a real machine that is kept for this."),
    "T1678": ("Long sleeps at the start.", "Record for longer, or use a sandbox that shortens sleeps."),
    "T1053.005": ("Security log event 4698 (a scheduled task was created) and Sysmon 1 for schtasks.exe.", "Remove the task and the file it starts; list the tasks of all machines."),
    "T1055.004": ("Sysmon 10 (ProcessAccess) from a program that is not a debugger.", "Turn on the memory protection rules of the endpoint product."),
    "T1490": ("Sysmon 1 for vssadmin, wmic, wbadmin and bcdedit.", "Keep a copy of the data that this machine cannot change, and test it."),
    "T1059.003": ("Sysmon 1: cmd.exe started by the sample or by a document.", "Block scripts and shells for users that do not need them."),
    "T1059.001": ("PowerShell script block logging (event 4104).", "Use constrained language mode and signed scripts."),
    "T1059.004": ("Shells started by a program that is not a terminal or a service.", "Mount /tmp and user upload folders with noexec."),
    "T1070.004": ("A program that deletes its own file or files it has just written.", "Collect files and logs to another machine as they are written."),
    "T1222.002": ("chmod +x in /tmp, /var/tmp and /dev/shm.", "Mount these folders with noexec."),
    "T1036": ("Programs named like a Windows file in another folder.", "Compare path and signature, not only the name."),
    "T1036.005": ("Programs named almost like a Windows file.", "Compare path and signature, not only the name."),
    "T1567": ("Traffic to chat webhooks and bot addresses from a program that is not the chat client.", "Report the webhook to the service; block it at the proxy."),
    "T1555.003": ("Programs other than the browser that open Login Data, key4.db or Cookies.", "Change the saved passwords from a clean machine and sign out all sessions."),
    "T1620": ("A program image in memory that no file on disk explains.", "Take the image from the dump and analyse it as its own file."),
    "T1106": ("Useful together with other signs.", "No direct protection."), "T1027.007": ("Useful together with other signs.", "No direct protection."), "T1055.012": ("Sysmon 1 and 10: a normal program started suspended by the sample.", "Turn on the memory protection of the endpoint product."),
}
_RUN = re.compile(r"\\currentversion\\(?:policies\\explorer\\)?run(?:onceex|once|servicesonce|services)?(?:\\|$)|\\start menu\\programs\\startup\\", re.I)
_WINLOGON = re.compile(r"\\winlogon\\(?:shell|userinit|notify)", re.I)
_SERVICE = re.compile(r"\\services\\[^\\]+\\(?:imagepath|servicedll|parameters\\servicedll)", re.I)
_CRONDIR = re.compile(r"/etc/cron|/var/spool/cron|crontabs", re.I)
_UNIT = re.compile(r"systemd/(?:system|user)/.*\.(?:service|timer)", re.I)
_SHELLRC = re.compile(r"/\.(?:bashrc|bash_profile|profile|zshrc|bash_login)$|^/etc/profile", re.I)
_XDG = re.compile(r"/autostart/[^/]+\.desktop$", re.I)
_CATEGORY = {"network": None, "process_injection": "T1055", "anti_analysis": "T1622"}
_SYSTEM_NAMES = ("svchost.exe", "explorer.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "spoolsv.exe", "rundll32.exe", "taskhost.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "wininit.exe", "regsvr32.exe", "ctfmon.exe")


def autostart_id(path: str):
    """The ATT&CK id of a place that starts programs, or None."""
    low = path.lower()
    for rx, tid in ((_RUN, "T1547.001"), (_WINLOGON, "T1547.004"), (_SERVICE, "T1543.003"), (_CRONDIR, "T1053.003"), (_UNIT, "T1543.002"), (_SHELLRC, "T1546.004"), (_XDG, "T1547.013")):
        if rx.search(low):
            return tid
    return None


def command_techniques(text: str) -> list:
    """What a command line does, also behind cmd /c."""
    out = []
    for rx, tid in ((r"\bschtasks(?:\.exe)?\b.*\s/create\b", "T1053.005"), (r"\breg(?:\.exe)?\s+add\b.*\\currentversion\\(?:policies\\explorer\\)?run", "T1547.001"), (r"\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?create\b", "T1543.003"),
                    (r"\b(?:powershell|pwsh)(?:\.exe)?\b", "T1059.001"), (r"\bvssadmin(?:\.exe)?\b.*\bdelete\b|\bwbadmin(?:\.exe)?\b.*\bdelete\b|\bbcdedit(?:\.exe)?\b.*\brecoveryenabled\s+no\b|\bshadowcopy\b.*\bdelete\b", "T1490")):
        if re.search(rx, text[:2000], re.I | re.S):
            out.append(tid)
    return out


def event_techniques(e: dict) -> list:
    """ATT&CK ids that ONE recorded event supports by itself."""
    cat, act, tgt = e["cat"], e["act"], e["target"] or ""
    low = tgt.lower()
    if e.get("failed") and cat not in ("network", "inject") and act != "try to write" and "debugger" not in act:  # under a recorder the debugger check always fails, and that is the point of it
        return []
    out = []
    if cat == "registry" and act in ("write a value", "create a key"):
        if act == "write a value":
            own = re.match(r"(?i)(?:HKEY_CURRENT_USER|HKCU|HKEY_USERS\\[^\\]+)\\Software\\(?!Microsoft\\|Classes\\|Policies\\)", tgt)  # a program that keeps its own settings
            out.append(autostart_id(tgt) or (None if own else "T1112"))
    elif cat == "persist":
        out.append({"write a scheduled-job line": "T1053.003", "install a service": "T1543.003"}.get(act))
    elif cat == "file":
        if act in ("write", "create", "create or open for writing", "copy", "rename", "create a link", "try to write"):
            to = e["detail"][3:] if act in ("rename", "copy") and (e.get("detail") or "").startswith("to ") else tgt
            out.append(autostart_id(to))
        if act == "make executable":
            out.append("T1222.002")
        if low == "/etc/passwd" and act == "read":
            out.append("T1087.001")
    elif cat == "network":
        if act in ("web request", "open a web address"):
            out.append("T1071.001")
        if act == "download to a file":
            out += ["T1105", "T1071.001"]
    elif cat == "process":
        base = "cmd" if (e.get("detail") or "") in ("system", "_wsystem", "_popen", "_wpopen") else re.split(r"[\\/]", low)[-1]
        if act.startswith("run"):
            out += command_techniques(f"{tgt} {e.get('detail') or ''}")
        if act.startswith("run") and base == "crontab" and not re.search(r"\s-[lV]\b", e.get("detail") or ""):
            out.append("T1053.003")
        elif "only in memory" in act:
            out.append("T1620")
        elif act.startswith("run"):
            out.append("T1059.003" if base.startswith("cmd") else "T1059.001" if base.startswith(("powershell", "pwsh")) else "T1059.004" if base in ("sh", "bash", "dash", "zsh", "busybox") else None)
    elif cat == "inject":
        out.append("T1055.008" if "ptrace" in act else "T1055.004" if act.startswith("queue code") else "T1055")
    elif cat == "evasion" and ("debugger" in act):
        out.append("T1622")
    elif cat == "input":
        out.append({"hook the keyboard": "T1056.001", "read the clipboard": "T1115"}.get(act) or ("T1056.001" if act == "read the state of a key" and e.get("times", 1) >= 50 else None))
    elif cat == "discovery":
        out.append("T1057" if "processes" in act else "T1033" if "user" in act else "T1016" if "network cards" in act else "T1614.001" if "language" in act else "T1082")
    elif cat == "time" and act == "sleep":
        if tgt == "forever" or _slept(e) >= 60:
            out.append("T1678")
    return list(dict.fromkeys(t for t in out if t))


def _slept(e: dict) -> float:
    s = re.match(r"([\d.]+) s$", e["target"] or "") if e["act"] == "sleep" else None
    return float(s[1]) * e.get("times", 1) if s and s[1].count(".") < 2 else 0


def _near(a: str, b: str) -> bool:
    """One or two letters away, not equal."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    prev = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i]
        for j, y in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (x != y)))
        prev = cur
    swap = len(a) == len(b) and sum(x != y for x, y in zip(a, b)) == 2 and sorted(a) == sorted(b)
    return prev[-1] == 1 or swap or (prev[-1] == 2 and a.translate(str.maketrans("0135", "oles")) == b.translate(str.maketrans("0135", "oles")))


def imitates(name: str):
    n = re.split(r"[\\/]", name.lower())[-1]
    return next((s for s in _SYSTEM_NAMES if n.endswith(".exe") and n != "service.exe" and _near(n, s)), None) if n not in _SYSTEM_NAMES else None


def _iso(t):
    try:
        return datetime.fromtimestamp(float(t), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _ref(kind: str, f: dict, e: dict) -> str:
    if f.get("how") == "emulated":
        return f"step {e['ref']}" + (f", address {e['address']}" if e.get("address") else "")
    return f"line {e['ref']}"


def build(st: dict, items: list, code: dict | None = None) -> dict:
    """`st` = the static result, `items` = the evidence of the analysis, `code` = the code map when it was made."""
    tech: dict = {}

    def put(tid, level, source, text):
        if tid not in NAMES:
            return
        t = tech.setdefault(tid, {"id": tid, "name": NAMES[tid], "levels": {}, "evidence": []})
        n = t["levels"].get(level, 0)
        t["levels"][level] = n + 1
        if n < 6:
            t["evidence"].append({"level": level, "source": source, "text": text})

    for h in st.get("heuristics") or []:
        cap = h["rule_id"].startswith("C-")  # one function or a high entropy alone is a hint
        for tid in h["techniques"]:
            put(tid, "can" if cap else "hint", "file", f"{h['name']}: " + "; ".join(str(e["detail"])[:120] for e in h["evidence"][:2]))
    keys = sorted({i["function"] for i in (st.get("import_indicators") or []) + ((st.get("member_facts") or {}).get("imports") or []) if i["category"] == "hooking"})
    if keys and not any(h["rule_id"] == "C-KEYLOG" for h in st.get("heuristics") or []):
        put("T1056.001", "hint", "file", f"it imports {', '.join(keys[:4])}; key loggers use this, and so do some window programs")
    sites = (code or {}).get("call_sites") or []
    inject = {s["function"] for s in sites if s["category"] == "process_injection"}
    for s in sites:
        tid = _CATEGORY.get(s["category"])
        if tid and not (tid == "T1055" and inject == {"SetThreadContext"}):  # alone it is also part of the Go runtime and of crash handlers
            put(tid, "can" if (tech.get(tid) or {"levels": {}})["levels"].get("can") else "hint", "code", f"{s['function']} is called at {', '.join(p['address'] for p in s['places'][:4])}")
    if (code or {}).get("decode_loops") and st.get("made_with") != "Go":  # the Go library brings its own checksums and ciphers
        loops = code["decode_loops"]
        put("T1140", "hint", "code", f"{len(loops)} loop(s) with XOR, the first at {loops[0]['address']} (key {loops[0]['key']}); checksums look like this too")
    for n in [st.get("filename") or ""] + [p for p in (st.get("iocs") or {}).get("file_paths") or []]:
        real = imitates(n)
        if real:
            put("T1036.005", "hint", "file", f"the name {n[-80:]} is almost {real}")

    line, steps, hidden, box, contacted = [], [], {}, [], {}
    for it in items:
        f, k, tag = it["findings"], it["kind"], it["name"]
        if k in ("sandbox", "strace", "speakeasy"):
            for e in f["events"]:
                for tid in event_techniques(e):
                    put(tid, "can" if e.get("origin") else "seen", tag, (f"in {e['origin']}, called by the emulator: " if e.get("origin") else "") + f"{e['act']}: {e['target'][:140]}" + (f", refused with {e['failed']}" if e.get("failed") else "") + f" ({_ref(k, f, e)})")
                if e["cat"] in ("process", "file") and imitates(e["target"]):
                    put("T1036.005", "seen", tag, f"{e['act']}: {e['target'][:140]}, almost {imitates(e['target'])} ({_ref(k, f, e)})")
                row = {"source": tag, "what": e["act"], "target": e["target"], "ref": _ref(k, f, e), "times": e.get("times", 1)}
                if e["act"] in ("rename", "copy") and e.get("detail"):
                    row["target"] += " " + e["detail"]
                if e.get("failed"):
                    row["what"] += f" (failed: {e['failed']})"
                when = _iso(e["time"]) if isinstance(e["time"], float) else None
                (line if when else steps).append({**row, "time": when})
            made, name = {e["target"] for e in f["events"] if e["act"].startswith("run") or e["act"] == "make executable"}, (st.get("filename") or "").lower()
            for e in f["events"]:
                base = re.split(r"[\\/]", e["target"].lower())[-1]
                if e["act"] == "start the sample":
                    made.add(e["target"])
                elif not e.get("origin") and e["act"] in ("delete", "delete at the next start") and not e.get("failed") and (e["target"] in made or (name and base == name)):
                    put("T1070.004", "seen", tag, f"it deletes {'its own file' if name and base == name else 'a program it had placed'}: {e['target'][:140]} ({_ref(k, f, e)})")
                    break
            mine = [e for e in f["events"] if not e.get("origin")]
            waited = sum(_slept(e) for e in mine)
            if waited >= 60 and "T1678" not in tech:
                put("T1678", "seen", tag, f"it sleeps {waited:g} seconds in all")
            if sum(e.get("times", 1) for e in mine if e["act"] == "read the state of a key") >= 50 and "seen" not in (tech.get("T1056.001") or {"levels": {}})["levels"]:
                put("T1056.001", "seen", tag, "it reads the state of many keys again and again")
            acts = {e["act"] for e in mine}
            if {"write into another process", "change a thread of another process"} <= acts:
                put("T1055.012", "seen", tag, "it writes into another process and then changes where the thread of that process goes on" + (", after removing the image of the process" if "remove the image of a process" in acts else ""))
            clock = sum(e.get("times", 1) for e in mine if e["act"] == "read the clock") if any(e.get("origin") for e in f["events"]) else f["counts"].get("read the clock", 0)
            if clock >= 1000:
                put("T1497.003", "seen", tag, f"it reads the clock {clock} times")
            odd = [m for m in f.get("odd_memory") or [] if m.get("program_header")]
            if odd:
                put("T1620", "seen", tag, f"a program image in memory without a file at {odd[0]['region']}")
            for x in f["indicators"]:
                if x["seen"] == "used" and x["type"] in ("url", "host", "ip"):
                    contacted.setdefault(x["value"], {"value": x["value"], "type": x["type"]})
                if x.get("in_file") is False and x["type"] in ("url", "host", "ip"):
                    hidden.setdefault(x["value"], {"value": x["value"], "type": x["type"], "where": f"{tag}: " + ("used by the program" if x["seen"] == "used" else "text in its memory"), "ref": str(x["ref"] or "")})
            if f.get("notes"):
                box += [{"source": tag, "text": n} for n in f["notes"][:6]]
        elif k == "trace":
            for e in f["autostart_writes"]:
                put(autostart_id(e["path"]) or autostart_id(e.get("detail") or "") or "T1547.001", "seen", tag, f"{e['operation']} {e['path'][:140]} (record {e['record']})")
            for g, rows in f["events"].items():
                for e in rows:
                    if g == "processes" and e["operation"] == "Process Create":
                        for tid in event_techniques({"cat": "process", "act": "run", "target": e["path"], "detail": e.get("detail") or ""}):
                            put(tid, "seen", tag, f"started {e['path'][:140]} (record {e['record']})")
                    if g != "modules":
                        ok = (e["result"] or "").upper() in ("SUCCESS", "")
                        utc = (e["time"] or "").endswith("Z") and "T" in e["time"]
                        (line if utc else steps).append({"time": e["time"] if utc else None, "source": tag, "what": e["operation"] + ("" if ok else f" (result: {e['result']})"), "target": e["path"], "ref": f"record {e['record']}", "times": 1})
        elif k == "dump":
            for x in f["urls"] + f["ips"]:
                if x.get("in_file") is False:
                    hidden.setdefault(x["value"], {"value": x["value"], "type": "url" if "://" in x["value"] else "ip", "where": f"{tag}: text in its memory", "ref": x["address"]})
            if f["unlisted_images"] and f.get("module_count"):
                put("T1620", "hint", tag, f"a program image at {f['unlisted_images'][0]['address']} is not in the module list; normal software can do this too")
        elif k == "pcap":
            for r in f["http"]:
                if r["request_utc"]:
                    line.append({"time": r["request_utc"], "source": tag, "what": r["method"], "target": r["url"] + (f" -> {r['status']}" if r["status"] else " (answered, but not with HTTP)" if r.get("answer") == "other" else " (answer not in the capture)" if r.get("answer") == "unknown" else " (no answer)"), "ref": f"frame {r['request_frame']}", "times": 1})
            for r in f["dns"]:
                if r["time_utc"]:
                    line.append({"time": r["time_utc"], "source": tag, "what": "DNS lookup", "target": r["name"], "ref": f"frame {r['first_frame']}", "times": 1})
            for r in f["tls"]:
                if r["time_utc"]:
                    line.append({"time": r["time_utc"], "source": tag, "what": "TLS connection", "target": r["server_name"], "ref": f"frame {r['first_frame']}", "times": 1})
    used = [h for h in hidden.values() if "used by" in h["where"] and h["type"] != "ip"]  # a bare address can also come from DNS or from the settings of the machine
    if used:
        put("T1140", "seen", "comparison", f"{used[0]['value']} is used by the program but is not written in its file ({used[0]['where']})")
    elif hidden:
        h = next(iter(hidden.values()))
        put("T1140", "hint", "comparison", f"{h['value']} is not found in the file; it can also come from DNS, from a library or from the system")
    if any(t.startswith("T1055.0") for t in tech) and "T1055" in tech and "seen" not in tech["T1055"]["levels"] and "T1055.012" in tech:
        tech.pop("T1055")  # the more exact technique says it already
    rows = []
    for t in tech.values():
        lv = next(x for x in LEVELS if x in t["levels"])
        w, p = ADVICE.get(t["id"], ("", ""))
        rows.append({**t, "level": lv, "watch": w, "protect": p, "evidence": sorted(t["evidence"], key=lambda e: LEVELS.index(e["level"]))[:8]})
    rows.sort(key=lambda r: (LEVELS.index(r["level"]), r["id"]))
    line.sort(key=lambda r: r["time"])
    alarm = []
    for t in rows:
        k = t["id"] if t["id"] in ALARM else t["id"].split(".")[0]
        if t["level"] == "seen" and k in ALARM:
            e = next(e for e in t["evidence"] if e["level"] == "seen")
            alarm.append({"id": t["id"], "name": t["name"], "what": ALARM[k], "evidence": f"{e['source']}: {e['text']}"})
    return {
        "alarm": alarm,
        "contacted": list(contacted.values())[:50], "techniques": rows, "counts": {x: sum(1 for r in rows if r["level"] == x) for x in LEVELS}, "hidden": list(hidden.values())[:200], "timeline": line[:1000], "timeline_total": len(line), "steps": steps[:1000], "steps_total": len(steps), "notes": box[:20],
        "dynamic": any(i["kind"] in ("sandbox", "strace", "speakeasy", "trace") and i["findings"].get("how") != "did not start" for i in items),
        "meaning": "seen = a recording shows it. can = the program has the functions for it. hint = one function, text or a code pattern points to it. The verdict light does not change.",
    }


def _inside(h: dict) -> bool:
    """An address of a private network: blocking it would hit the user's own router."""
    import ipaddress

    try:
        return h["type"] == "ip" and not ipaddress.ip_address(h["value"].split(":")[0]).is_global
    except ValueError:
        return False


def action_list(b: dict) -> dict:
    """What to do, from the best supported findings only."""
    seen = [r for r in b["techniques"] if r["level"] == "seen"]
    can = [r for r in b["techniques"] if r["level"] == "can"]
    now = [f"Block and search for: {h['value']}" for h in b.get("contacted") or [] if not _inside(h)][:10]
    now += [f"{r['id']} {r['name']}: {r['protect']}" for r in seen if r["protect"] and not r["protect"].startswith("No direct")]
    return {"now": now[:20], "watch": [f"{r['id']} {r['name']}: {r['watch']}" for r in (seen + can) if r["watch"] and not r["watch"].startswith(("Little", "Useful", "Normal"))][:25]}


def ioc_rows(st: dict, items: list) -> list:
    """[type, value, where, in the file?] for the CSV."""
    rows, seen = [], {}

    def put(t, v, where, infile):
        old = seen.get((t, v))
        if old is not None:  # the same value from another source: both are named
            if where not in old[2] and len(old[2]) < 300:
                old[2] += "; " + where
            old[3] = old[3] or infile
        elif v and len(rows) < 5000:
            seen[(t, v)] = [t, v, where, infile]
            rows.append(seen[(t, v)])

    for k, v in st["triage"]["hashes"].items():
        put(k, v, "the sample", "")
    not_plain = set(st.get("iocs_not_in_file") or [])
    for k, t in (("urls", "url"), ("ipv4", "ip"), ("hosts", "host"), ("emails", "email"), ("registry_keys", "registry"), ("file_paths", "path"), ("exfil_endpoints", "webhook"), ("browser_data_paths", "browser data"), ("family_markers", "marker")):
        for v in (st.get("iocs") or {}).get(k) or []:
            put(t, v, "text in the file", "compressed in the archive" if st.get("detected_type") == "zip" else "decoded" if v in not_plain else "yes")
    for it in items:
        f, k, tag = it["findings"], it["kind"], it["name"]
        yes = lambda x: {True: "yes", False: "no"}.get(x.get("in_file"), "")
        if k in ("sandbox", "strace", "speakeasy"):
            for x in f["indicators"]:
                put(x["type"], x["value"], f"{tag}: {'used' if x['seen'] == 'used' else 'in memory'}", yes(x))
            for e in f["events"] if f.get("how") == "emulated" else []:
                if e["cat"] == "file" and e["act"] in ("create", "write", "copy", "rename"):
                    to = (e.get("detail") or "")[3:] if e["act"] in ("copy", "rename") else e["target"]
                    put("path", to, f"{tag}: file it makes", "")
            for x in f.get("files_left") or []:
                put("sha256", x.get("sha256"), f"{tag}: file left at {x.get('path')}", "")
        elif k == "pcap":
            for r in f["http"]:
                put("url", r["url"], f"{tag}: frame {r['request_frame']}", "")
            for r in f["dns"]:
                put("host", r["name"], f"{tag}: DNS, frame {r['first_frame']}", "")
            for r in f["tls"]:
                put("host", r["server_name"], f"{tag}: TLS, frame {r['first_frame']}", "")
            for r in f["conversations"]:
                if pcap.to_everybody(r["server"]):
                    continue  # local announcements of the machine: nothing to block
                put("ip", r["server"], f"{tag}: {r.get('proto', 'TCP')} port {r['port']}" + ("" if r.get("answered", True) else ", refused" if r.get("refused") else ", no answer"), "")
        elif k == "trace":
            for r in f["remote_endpoints"]:
                put("endpoint", r["remote"], f"{tag}: record {r['first_record']}", "")
        elif k == "dump":
            for x in f["urls"] + f["ips"]:
                put("url" if "://" in x["value"] else "ip", x["value"], f"{tag}: memory address {x['address']}", yes(x))
        elif k == "memtext":
            for r in f["records"]:
                put("malware name", r["malware_name"]["value"], f"{tag}: line {r['malware_name']['line']}", "")
    return rows


def to_csv(rows: list) -> str:
    import csv
    import io

    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["type", "value", "where", "in_file"])
    for r in rows:
        w.writerow([("'" + str(c)) if str(c)[:1] and str(c)[:1] in "=+-@\t\r" else c for c in r])  # a value of the sample must not become a formula
    return out.getvalue()
