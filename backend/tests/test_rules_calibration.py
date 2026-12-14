"""Rules must not shout about things nearly every program does."""
import json
import os
import tempfile

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("SECRET_KEY", "test")
os.environ.setdefault("QUARANTINE_DIR", tempfile.mkdtemp())

from app.services.static_analysis import rules, yara_gen  # noqa: E402


def art(imports=(), keys=(), pk=(), urls=()):
    return {"name": "a.exe", "sha256": "0" * 64, "import_indicators": [{"dll": d, "function": f, "category": c, "note": ""} for d, f, c in imports],
            "iocs": {"registry_keys": list(keys), "urls": list(urls), "file_paths": []}, "packing_indicators": list(pk)}


DYN = [("KERNEL32.dll", "GetProcAddress", "dynamic_api_resolution"), ("KERNEL32.dll", "LoadLibraryA", "dynamic_api_resolution")]


def test_getprocaddress_plus_loadlibrary_alone_is_weak_and_makes_no_attack_claim():
    out = rules.evaluate([art(DYN)])
    h = [x for x in out["heuristics"] if x["rule_id"] == "H-DYNAPI"][0]
    assert h["strength"] == "weak" and h["techniques"] == [] and out["mitre"] == []


def test_dynamic_resolution_is_strong_next_to_a_packing_sign():
    pk = [{"type": "high_section_entropy", "detail": "7.9", "section": ".text"}]
    h = [x for x in rules.evaluate([art(DYN, pk=pk)])["heuristics"] if x["rule_id"] == "H-DYNAPI"][0]
    assert h["strength"] == "strong" and h["techniques"] == ["T1027.007"]


def test_run_key_must_be_a_real_run_key_not_runtime():
    assert not [x for x in rules.evaluate([art(keys=[r"HKLM\Software\Microsoft\.NETFramework\Runtime"])])["heuristics"] if x["rule_id"] == "H-RUNKEY"]
    assert [x for x in rules.evaluate([art(keys=[r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"])])["heuristics"] if x["rule_id"] == "H-RUNKEY"]


def test_network_and_exec_apis_alone_claim_no_technique():
    out = rules.evaluate([art([("WININET.dll", "InternetOpenA", "network"), ("KERNEL32.dll", "CreateProcessA", "process_execution")])])
    assert out["mitre"] == []


def test_yara_skips_generic_strings_and_imports():
    a = art([("WS2_32.dll", "connect", "network"), ("WS2_32.dll", "send", "network")], urls=["http://schemas.microsoft.com/SMI/2005/WindowsSettings"])
    assert yara_gen._rule(a) is None
    b = art(urls=["http://evil-c2.example.net/gate.php"])
    assert "evil-c2.example.net" in yara_gen._rule(b)


def test_pe_extra_on_plain_pe_and_dotnet_absent():
    import importlib.util

    spec = importlib.util.spec_from_file_location("smoke_test", os.path.join(os.path.dirname(__file__), "..", "..", "packaging", "smoke_test.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    from app.services.static_analysis.pipeline import analyze_artifact

    r = analyze_artifact("x", "t.exe", "pe", mod.tiny_pe())
    x = r["pe_extra"]
    assert x["dotnet"] is None and isinstance(x["anomalies"], list) and "imphash" in x


def _names(*n):
    return set(n)


def test_capabilities_need_every_group_and_distinct_apis():
    from app.services.static_analysis import capabilities as cap

    assert not cap.evaluate({"VirtualAllocEx", "WriteProcessMemory"})              # no thread/APC step
    hit = cap.evaluate({"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"})
    assert [h["rule_id"] for h in hit] == ["C-INJECT"] and hit[0]["strength"] == "strong"
    assert not cap.evaluate({"GetProcAddress", "LoadLibraryA", "CreateProcessA", "VirtualAlloc"})  # common APIs alone: nothing
    sock = cap.evaluate({"WSAStartup", "connect", "send", "gethostbyname"})
    assert sock[0]["rule_id"] == "C-SOCKET" and sock[0]["strength"] == "weak" and sock[0]["technique"] is None
    assert cap.evaluate({"CreateProcessW", "ShellExecuteW"}) == []                  # one API cannot satisfy two groups of one rule


def test_capability_hits_flow_into_heuristics_and_attack():
    a = art()
    a["import_names"] = ["OpenSCManagerA", "CreateServiceW", "StartServiceA"]
    out = rules.evaluate([a])
    assert any(h["rule_id"] == "C-SERVICE" for h in out["heuristics"])
    assert [m["technique_id"] for m in out["mitre"]] == ["T1543.003"]


def test_decode_single_byte_xor_and_base64_urls():
    import base64

    from app.services.static_analysis import decode_strings

    key = 0x35
    enc = bytes(b ^ key for b in b"http://xor-c2.example.net/a.php\x00")
    b64 = base64.b64encode(b"http://b64-c2.example.org/x")
    blob = b"\x00" * 64 + enc + b"\x00" * 64 + b64 + b"\x00" * 16
    f = decode_strings.find(blob)
    assert any(h["key"] == "0x35" and "xor-c2.example.net" in h["decoded"] for h in f["xor"])
    assert any("b64-c2.example.org" in h["decoded"] for h in f["base64_urls"])
    urls = decode_strings.iocs_from(f)["urls"]
    assert any("xor-c2.example.net" in u for u in urls) and any("b64-c2.example.org" in u for u in urls)
    assert decode_strings.find(b"\x00" * 1000)["xor"] == []


def test_marshal_scan_is_linear_on_hostile_bytes():
    import time

    from app.services.static_analysis import packing

    t = time.monotonic()
    packing.marshal_strings(b"z\xff" * 400_000)
    assert time.monotonic() - t < 5


def test_defang_covers_case_ftp_keys_and_control_chars():
    from app.services import analysis_runner  # noqa: F401
    from app import mcp_server as m

    out = m._defang({"HTTP://k.example": ["Ftp://x", "javascript:alert(1)", "a\nb‮<img src=x>"]})
    body = json.dumps(out)
    assert "HTTP://" not in body and "Ftp://" not in body and "javascript:" not in body.lower() and "<img" not in body and "\\n" not in body


def test_weak_noisy_techniques_do_not_reach_attack_alone_and_boring_iocs_are_dropped():
    from app.services.static_analysis import strings_iocs as si

    out = rules.evaluate([art([("KERNEL32.dll", "IsDebuggerPresent", "anti_analysis")])])
    assert out["mitre"] == []
    f = si.find_iocs({"ascii": ["http://ocsp.thawte.com/x", "http://evil.example.net/a", "2.5.29.15", "6.9.1.5", "10.0.0.5"], "utf16": []})
    assert f["urls"] == ["http://evil.example.net/a"] and f["ipv4"] == ["10.0.0.5"]
