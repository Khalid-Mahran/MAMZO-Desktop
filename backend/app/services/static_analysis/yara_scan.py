"""Scan a sample with YARA rules: the user's own file, or the small set below. The rules in the set describe behaviour, not families."""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

MAX_RULES = 4 * 1024 * 1024
MAX_DATA = 256 * 1024 * 1024
SECONDS = 40
TOTAL_SECONDS = 60  # compiling hostile rules can take minutes and gigabytes, so all of it runs in a process of its own with limits
MEMORY = 2 * 1024 ** 3
OWN = r'''
rule MAMZO_keyboard_log : hint { strings: $a = "GetAsyncKeyState" $b = "SetWindowsHookEx" $c = "[ENTER]" nocase $d = "[BACKSPACE]" nocase $e = "[CAPSLOCK]" nocase condition: 1 of ($a,$b) and 2 of ($c,$d,$e) }
rule MAMZO_ransom_note : hint { strings: $a = "your files have been encrypted" nocase wide ascii $b = "all your files" nocase wide ascii $c = "decrypt" nocase wide ascii $d = "bitcoin" nocase wide ascii $e = ".onion" nocase wide ascii condition: 1 of ($a,$b) and 2 of ($c,$d,$e) }
rule MAMZO_deletes_shadow_copies : strong { strings: $a = /vssadmin(\.exe)?["]? delete shadows/ nocase wide ascii $b = "wmic shadowcopy delete" nocase wide ascii $c = /bcdedit(\.exe)? \/set .{0,40}recoveryenabled no/ nocase wide ascii condition: any of them }
rule MAMZO_coin_miner : hint { strings: $a = "stratum+tcp://" nocase wide ascii $b = "stratum+ssl://" nocase wide ascii $c = "xmrig" nocase wide ascii $d = "donate-level" nocase wide ascii $e = "cryptonight" nocase wide ascii condition: 1 of ($a,$b) or 2 of ($c,$d,$e) }
rule MAMZO_powershell_hidden_download : strong { strings: $p = "powershell" nocase wide ascii $h = /-w(indowstyle)?\s+h(idden)?/ nocase wide ascii $e = /-e(nc|ncodedcommand)\s+[A-Za-z0-9+\/=]{40}/ nocase wide ascii $d = "DownloadString" nocase wide ascii $f = "DownloadFile" nocase wide ascii condition: $p and ($e or ($h and 1 of ($d,$f))) }
rule MAMZO_linux_bot : hint { strings: $a = "/bin/busybox" $b = "enable\x00" $c = "system\x00" $d = "/dev/watchdog" $e = "/proc/net/tcp" $f = "TSource Engine Query" condition: uint32(0) == 0x464c457f and ($f or 4 of ($a,$b,$c,$d,$e)) }
rule MAMZO_linux_autostart : hint { strings: $a = "/etc/cron.d/" $b = "/etc/rc.local" $c = "crontab -" $d = "/etc/ld.so.preload" $e = "[Service]" $f = "/etc/systemd/system/" condition: uint32(0) == 0x464c457f and 2 of them }
rule MAMZO_vm_check : hint { strings: $a = "VBoxGuest" nocase wide ascii $b = "VMwareService" nocase wide ascii $c = "vboxservice.exe" nocase wide ascii $d = "SbieDll.dll" nocase wide ascii $e = "wine_get_unix_file_name" $f = "vmtoolsd.exe" nocase wide ascii condition: 3 of them }
rule MAMZO_direct_disk_write : hint { strings: $a = "\\\\.\\PhysicalDrive" nocase wide ascii condition: uint16(0) == 0x5a4d and $a }
rule MAMZO_mutual_program_kill_list : hint { strings: $a = "taskkill /f /im" nocase wide ascii $b = "net stop" nocase wide ascii $c = "sc delete" nocase wide ascii condition: #a + #b + #c > 5 }
'''


class YaraError(Exception):
    """Safe to show."""


def available() -> bool:
    try:
        import yara  # noqa: F401
        return True
    except ImportError:
        return False


def child_main() -> None:
    try:
        import resource

        if sys.platform != "darwin":
            resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    except Exception:  # noqa: BLE001 - no such limit on this system
        pass
    with open(0, "rb", closefd=False) as f:
        n = json.loads(f.readline())
        rules = f.read(n).decode("utf-8") if n is not None else None
        data = f.read()
    try:
        out = _scan(data, rules)
    except YaraError as e:
        out = {"error": str(e)}
    except MemoryError:
        out = {"error": "The rules need too much memory."}
    with open(1, "w", encoding="utf-8", closefd=False) as f:
        f.write(json.dumps(out))


def scan(data, rules_text: str | None = None) -> dict:
    raw = None if rules_text is None else rules_text.encode("utf-8", "replace")
    if raw is not None and len(raw) > MAX_RULES:
        raise YaraError("The rule file is larger than 4 MB.")
    from app.services.static_analysis.ml_ember import _ENV_KEEP

    env = {k: v for k, v in os.environ.items() if k in _ENV_KEEP}
    if getattr(sys, "frozen", False):
        for k in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH"):
            env.pop(k, None)
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        cmd = [sys.executable, "--yara-child"]
    else:
        cmd = [sys.executable, "-E", "-c", f"import sys; sys.path.insert(0, {str(Path(__file__).resolve().parents[3])!r}); from app.services.static_analysis.yara_scan import child_main; child_main()"]
    head = json.dumps(None if raw is None else len(raw)).encode() + b"\n" + (raw or b"")
    with tempfile.TemporaryDirectory() as cwd:
        try:
            r = subprocess.run(cmd, input=head + bytes(data[:MAX_DATA]), capture_output=True, timeout=TOTAL_SECONDS, cwd=cwd, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired:
            raise YaraError(f"The rules took longer than {TOTAL_SECONDS} seconds and were stopped.")
    try:
        out = json.loads(r.stdout)
    except ValueError:
        raise YaraError("The scan was stopped, most likely because the rules need too much memory.")
    if "error" in out:
        raise YaraError(out["error"])
    return out


def _scan(data, rules_text: str | None = None) -> dict:
    try:
        import yara
    except ImportError:
        raise YaraError("The yara-python package is not installed.")
    own = rules_text is None
    text = OWN if own else rules_text
    if "\0" in text or text.count("\ufffd") > 20:
        raise YaraError("This is not a text file with YARA rules.")
    try:
        rules = yara.compile(source=text, includes=False)  # no include: a rule file must not read other files
    except (yara.Error, UnicodeEncodeError, ValueError) as e:
        raise YaraError("The rules do not compile: " + re.sub(r"\s+", " ", str(e))[:200])
    count = sum(1 for _ in rules)
    if not count:
        raise YaraError("There are no rules in this file.")
    from app.services.static_analysis.sanitize import scrub

    try:
        hits = rules.match(data=data, timeout=SECONDS, console_callback=lambda text: None)  # console.log would write into the answer
    except yara.TimeoutError:
        raise YaraError(f"The scan took longer than {SECONDS} seconds and was stopped.")
    except yara.Error as e:
        raise YaraError("The scan failed: " + str(e)[:200])
    out = []
    for h in hits[:200]:
        places = []
        for s in h.strings:
            for i in s.instances[:3]:
                places.append({"name": s.identifier, "offset": hex(i.offset), "text": scrub("".join(chr(c) if 32 <= c < 127 else "." for c in i.matched_data[:80]))})
            if len(places) >= 12:
                break
        out.append({"rule": h.rule, "tags": list(h.tags), "description": scrub(str(h.meta.get("description") or ""))[:300], "places": places[:12]})
    return {"source": "MAMZO's own small set" if own else "your rule file", "rules": count, "matches": out, "more": max(0, len(hits) - 200), "note": "A match says the pattern is in the file. Clean software can match too, above all rules marked hint."}
