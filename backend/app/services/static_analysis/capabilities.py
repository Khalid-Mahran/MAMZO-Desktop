"""Capability rules in the spirit of capa, kept small and honest.

A capability needs SEVERAL independent API groups to match together, so one common API alone never fires one.
The result still says what the sample CAN do according to its imports, not that it did. No score is produced.
"""
# Each rule: id, name, ATT&CK id or None, list of groups. Every group must have at least one member imported.
RULES = [
    ("C-INJECT", "Inject code into another process", "T1055",
     [("VirtualAllocEx", "NtAllocateVirtualMemory"), ("WriteProcessMemory", "NtWriteVirtualMemory"),
      ("CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext")]),
    ("C-HOLLOW", "Process hollowing (start suspended, replace the image, resume)", "T1055.012",
     [("CreateProcess",), ("NtUnmapViewOfSection", "ZwUnmapViewOfSection"), ("WriteProcessMemory", "NtWriteVirtualMemory"),
      ("SetThreadContext", "ResumeThread")]),
    ("C-KEYLOG", "Keyboard hook and key state functions (key loggers use them; so do some window programs)", "T1056.001",
     [("SetWindowsHookEx",), ("GetAsyncKeyState", "GetKeyboardState")]),
    ("C-DLEXEC", "Network read plus process creation APIs (possible download-and-execute)", "T1105",
     [("URLDownloadToFile", "URLDownloadToCacheFile", "InternetReadFile", "WinHttpReadData"),
      ("CreateProcess", "ShellExecute", "WinExec")]),
    ("C-SERVICE", "Install and start a Windows service", "T1543.003",
     [("OpenSCManager",), ("CreateService",), ("StartService",)]),
    ("C-SOCKET", "Raw socket client (resolve a name, connect, send or receive)", None,
     [("WSAStartup",), ("connect",), ("send", "recv", "WSASend", "WSARecv"), ("gethostbyname", "getaddrinfo", "inet_addr", "GetAddrInfoW")]),
    ("C-HTTP", "HTTP client (open a session, connect, send and read)", None,
     [("InternetOpen", "WinHttpOpen"), ("InternetConnect", "WinHttpConnect", "InternetOpenUrl"),
      ("HttpSendRequest", "InternetReadFile", "WinHttpSendRequest", "WinHttpReadData")]),
    ("C-PROCENUM", "List running processes", "T1057",
     [("CreateToolhelp32Snapshot", "EnumProcesses", "NtQuerySystemInformation"), ("Process32First", "Process32Next", "EnumProcessModules")]),
    ("C-ENCFILES", "Walk files and encrypt data (possible file encryptor; not proof)", None,
     [("FindFirstFile",), ("FindNextFile",), ("CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "CryptImportKey"), ("MoveFile", "DeleteFile", "WriteFile")]),
    ("C-PRIV", "Enable a privilege on its own token", None,
     [("OpenProcessToken",), ("LookupPrivilegeValue",), ("AdjustTokenPrivileges",)]),
]


def _has(names: set, token: str) -> str | None:
    """The imported name that matches token (exact, ANSI/wide suffix, or Ex variants), else None."""
    for cand in (token, token + "A", token + "W", token + "Ex", token + "ExA", token + "ExW"):
        if cand in names:
            return cand
    return None


def evaluate(names: set) -> list:
    """Hits for one artifact. names = every imported function name."""
    hits = []
    for rid, title, tech, groups in RULES:
        evidence, ok = [], True
        for g in groups:
            found = next((m for m in (_has(names, t) for t in g) if m), None)
            if found is None:
                ok = False
                break
            evidence.append(found)
        if ok and len(set(evidence)) == len(evidence):  # one API cannot satisfy two groups
            # Injection and hollowing import combinations are uncommon in ordinary software but debuggers, EDR and trainers have them; the label says capability, not behavior.
            strength = "strong" if rid in ("C-INJECT", "C-HOLLOW") else "weak"
            hits.append({"rule_id": rid, "name": title, "technique": tech, "functions": evidence, "strength": strength})
    dbg = [m for m in (_has(names, t) for t in ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                                                 "NtSetInformationThread", "OutputDebugString")) if m]
    if len(dbg) >= 2:  # two different debugger checks
        hits.append({"rule_id": "C-ANTIDBG", "name": "Several debugger checks", "technique": "T1622", "functions": dbg, "strength": "weak"})
    return hits

