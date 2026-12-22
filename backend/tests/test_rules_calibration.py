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


def test_dynamic_resolution_stays_weak_even_next_to_a_packer_section_name():
    pk = [{"type": "known_packer_section", "detail": "ASPack .aspack", "packer": "ASPack", "section": ".aspack"}]  # a section name is forgeable and the two APIs are everywhere
    h = [x for x in rules.evaluate([art(DYN, pk=pk)])["heuristics"] if x["rule_id"] == "H-DYNAPI"][0]
    assert h["strength"] == "weak" and h["techniques"] == []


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
    assert [m["technique_id"] for m in out["mitre"]] == []  # a service installer is common: weak, so no ATT&CK claim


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


def _art(name, cats=(), iocs=None):
    base = {"urls": [], "registry_keys": [], "file_paths": []}
    base.update(iocs or {})
    return {"node_id": name, "name": name, "sha256": name, "iocs": base, "packing_indicators": [],
            "import_indicators": [{"category": c, "function": f"F{c}"} for c in cats]}


def test_special_iocs_are_found_and_defined():
    from app.services.static_analysis import strings_iocs as si
    hook = "https://discord.com/api/webhooks/123456789012345678/" + "a" * 40
    r = si.find_iocs({"ascii": [hook, "http://evil.example.net/gate.php?id=1", "http://evil.example.net/readme.html",
                                r"C:\Users\x\AppData\Local\Google\Chrome\User Data\Default\Login Data"], "utf16": []})
    assert r["exfil_endpoints"] == ["https://discord.com/api/webhooks/123456789012345678/⟦redacted:sha256-e33cdf9c⟧"]
    assert hook not in str(r)  # the secret is never kept whole
    assert not any("redacted" in u for u in r["urls"])  # listed only as an exfil endpoint
    assert r["gateway_urls"] == ["http://evil.example.net/gate.php?id=1"]
    assert r["browser_data_paths"] == ["\\User Data\\Default", "\\Login Data"]


def test_webhook_in_a_file_is_a_strong_exfil_hit():
    hook = "https://discord.com/api/webhooks/123456789012345678/****bbbb"
    out = rules.evaluate([_art("a.exe", iocs={"exfil_endpoints": [hook]})])
    assert any(h["rule_id"] == "H-EXFIL" and h["strength"] == "weak" for h in out["heuristics"])  # a webhook string alone is not theft
    assert not any(m["technique_id"] == "T1567" for m in out["mitre"])
    both = _art("s.exe", iocs={"exfil_endpoints": [hook], "browser_data_paths": [r"C:\\x\\Login Data"]})
    both["import_names"] = ["CryptUnprotectData"]
    out2 = rules.evaluate([both])
    assert any(h["rule_id"] == "H-EXFIL" and h["strength"] == "strong" for h in out2["heuristics"])


def test_chain_needs_steps_in_different_files():
    one_api = rules.evaluate([_art("a.dll", cats=["process_injection"]), _art("b.dll", cats=["network"])])
    assert not any(h["rule_id"].startswith("X-") for h in one_api["heuristics"])  # one injection API is common
    inj = _art("loader.dll", cats=["process_injection"])
    inj["import_indicators"].append({"category": "process_injection", "function": "Other"})
    split = rules.evaluate([inj, _art("stage2.dll", cats=["network"])])
    assert any(h["rule_id"] == "X-LOADER-NET" for h in split["heuristics"])
    one = rules.evaluate([_art("all.exe", cats=["process_injection", "network"])])
    assert not any(h["rule_id"].startswith("X-") for h in one["heuristics"])  # one file is not a cross-file finding
    alone = rules.evaluate([_art("a.dll", cats=["process_injection"]), _art("b.dll", cats=["anti_analysis"])])
    assert not any(h["rule_id"].startswith("X-") for h in alone["heuristics"])


def test_ml_is_optional_and_never_breaks_the_analysis(tmp_path, monkeypatch):
    from app.services.static_analysis import ml_ember
    monkeypatch.setenv("MAMZO_EMBER_MODEL", str(tmp_path / "missing.model"))
    r = ml_ember.score(b"MZ" + b"\0" * 100)
    assert r["available"] is False and "model file not found" in r["reason"]
    model = tmp_path / "EMBER2024_PE.model"
    model.write_bytes(b"x")
    monkeypatch.setenv("MAMZO_EMBER_MODEL", str(model))
    monkeypatch.setattr(ml_ember, "_predict", lambda path, data: 0.91234)
    refused = ml_ember.score(b"MZ")  # a file that is not the published model is never used
    assert refused["available"] is False and "not the file the EMBER2024 authors published" in refused["reason"]
    monkeypatch.setattr(ml_ember, "_hash_matches", lambda path: True)
    ok = ml_ember.score(b"MZ")
    assert ok["available"] and ok["malicious_probability"] == 0.9123 and ok["leans"] == "in the Likely malicious range (0.90 or more)" and ok["calibrated"] is False
    monkeypatch.setattr(ml_ember, "_predict", lambda path, data: (_ for _ in ()).throw(ValueError("bad")))
    assert ml_ember.score(b"MZ")["available"] is False
    monkeypatch.setattr(ml_ember, "_predict", lambda path, data: (_ for _ in ()).throw(ImportError("x", name="thrember")))
    assert "thrember" in ml_ember.score(b"MZ")["reason"]


def test_ml_probability_goes_into_risk_terms_but_no_score():
    out = rules.risk_terms([], {"available": True, "malicious_probability": 0.7})
    assert out["terms"]["ml_probability"] == 0.7 and out["score"] is None
    assert rules.risk_terms([])["terms"]["ml_probability"] is None


def test_telegram_needs_its_prefix_and_tokens_are_masked():
    from app.services.static_analysis import strings_iocs as si
    token = "123456789:" + "A" * 35
    assert si.find_iocs({"ascii": [token], "utf16": []})["exfil_endpoints"] == []  # looks like many other keys
    r = si.find_iocs({"ascii": ["https://api.telegram.org/bot" + token + "/sendMessage"], "utf16": []})
    assert r["exfil_endpoints"] == ["https://api.telegram.org/bot123456789:⟦redacted:sha256-015c5063⟧"]
    assert token not in str(r)


def test_gateway_and_browser_paths_stay_quiet_on_ordinary_text():
    from app.services.static_analysis import strings_iocs as si
    quiet = si.find_iocs({"ascii": ["https://vendor.com/help/index.aspx", "https://vendor.com/update/latest.bin", "Login Data", "Web Data",
                                    "Enter your Login Data below"], "utf16": []})
    assert quiet["gateway_urls"] == [] and quiet["browser_data_paths"] == []
    loud = si.find_iocs({"ascii": ["http://evil.example.net/gate.php", "http://10.1.2.3/a/b/panel.php,", r"C:\Users\x\AppData\Local\Google\Chrome\User Data\Default\Login Data"], "utf16": []})
    assert "http://evil.example.net/gate.php" in loud["gateway_urls"] and "http://10.1.2.3/a/b/panel.php" in loud["gateway_urls"]
    assert len(loud["browser_data_paths"]) >= 2


def test_slack_webhook_is_masked():
    from app.services.static_analysis import strings_iocs as si
    h = "https://hooks.slack.com/services/T01234567/B01234567/" + "x" * 24
    r = si.find_iocs({"ascii": [h], "utf16": []})
    assert r["exfil_endpoints"] == ["https://hooks.slack.com/services/T01234567/B01234567/⟦redacted:sha256-a649dbb0⟧"] and "x" * 24 not in str(r)


def test_chain_with_same_name_files_and_split_assignment():
    a = _art("a.dll", cats=["process_injection"]); a["import_indicators"].append({"category": "process_injection", "function": "G"})
    a["node_id"] = "n1"
    b = _art("a.dll", cats=["network"]); b["node_id"] = "n2"  # same name, different file: the steps really are split
    out = rules.evaluate([a, b])
    assert any(h["rule_id"] == "X-LOADER-NET" for h in out["heuristics"])
    # one file holding every step is not a cross-file finding
    c = _art("c.dll", cats=["process_injection", "network"]); c["import_indicators"].append({"category": "process_injection", "function": "G"})
    c["node_id"] = "n3"
    d = _art("d.dll", cats=["network"]); d["node_id"] = "n4"
    assert not any(h["rule_id"] == "X-LOADER-NET" for h in rules.evaluate([c, d])["heuristics"])
    e = _art("", cats=["network"])
    assert isinstance(rules.evaluate([a, e])["heuristics"], list)  # an empty name does not crash


def test_analyze_puts_ml_in_the_result_and_the_word_report(monkeypatch, tmp_path):
    from tests.test_packing_docx import tiny_pe
    from app.services.static_analysis import ml_ember, pipeline, report_docx
    monkeypatch.setattr(ml_ember, "score", lambda data: {"available": True, "malicious_probability": 0.42, "calibrated": False, "threshold": 0.5,
                                                         "leans": "below the 0.5 line", "model": "m", "source": "s", "note": "n"})
    st = pipeline.analyze("a", "x.exe", "pe", tiny_pe())
    assert st["ml"]["malicious_probability"] == 0.42 and st["risk"]["terms"]["ml_probability"] == 0.42 and st["risk"]["score"] is None
    assert st["schema_version"] == 11


def test_real_predict_reports_missing_package_and_bad_output(monkeypatch, tmp_path):
    from app.services.static_analysis import ml_ember
    model = tmp_path / "m.model"; model.write_bytes(b"x")
    monkeypatch.setenv("MAMZO_EMBER_MODEL", str(model))
    monkeypatch.setattr(ml_ember, "_hash_matches", lambda path: True)
    import subprocess

    def fake(code, out=b"", err=b"", timeout=False):
        class P:  # a fake child process
            pid = 1
            returncode = code
            def __init__(self, *a, **k): pass
            def communicate(self, input=None, timeout=None):
                if timeout is not None and fake.t:
                    fake.t = False
                    raise subprocess.TimeoutExpired("x", 1)
                return out, err
            def kill(self): pass
        fake.t = timeout
        monkeypatch.setattr(subprocess, "Popen", P)
        monkeypatch.setattr(ml_ember.os, "killpg", lambda *a: None, raising=False)  # does not exist on Windows
    fake(1, err=b"ModuleNotFoundError: No module named 'thrember'")
    assert "thrember" in ml_ember.score(b"MZ")["reason"]
    fake(0, out=b'{"p": NaN}')
    assert ml_ember.score(b"MZ")["available"] is False
    fake(0, out=b'{"p": true}')
    assert ml_ember.score(b"MZ")["available"] is False
    fake(0, out=b'{"p": "0.95"}')
    assert ml_ember.score(b"MZ")["available"] is False
    fake(0, out=b'{"p": 0.25}')
    assert ml_ember.score(b"MZ")["malicious_probability"] == 0.25
    fake(0, out=b'{"p": 0.89996}')  # below 0.90: it must not be rounded up into Likely malicious
    r = ml_ember.score(b"MZ")
    assert r["malicious_probability"] == 0.8999 and "Suspicious" in r["leans"]
    fake(0, timeout=True)
    assert ml_ember.score(b"MZ")["available"] is False


def test_no_secret_survives_anywhere_in_the_result():
    import base64, json
    from tests.test_signature_packers import tiny_pe
    from app.services.static_analysis import pipeline
    secret = "A1b2C3d4" * 6
    hook = "https://discord.com/api/webhooks/123456789012345678/" + secret
    tg = "https://api.telegram.org/bot123456789:" + "Zz9" * 12 + "/sendMessage"
    b64 = base64.b64encode(("https://discord.com/api/webhooks/123456789012345678/" + secret).encode())
    xored = bytes(c ^ 0x5A for c in b"https://api.telegram.org/bot123456789:" + b"Zz9" * 12)
    data = tiny_pe() + b"\0" + hook.encode() + b"\0" + tg.encode() + b"\0" + b64 + b"\0" + xored + b"\0"
    st = pipeline.analyze("t", "t.exe", "pe", data)
    dump = json.dumps(st, default=str)
    assert secret not in dump and "Zz9Zz9Zz9" not in dump
    assert any("⟦redacted:" in x for x in st["iocs"]["exfil_endpoints"])
    assert any("⟦redacted:" in h["decoded"] for h in st["decoded_strings"]["base64_urls"]) and st["decoded_strings"]["xor"]  # the decoders really ran


def test_redaction_truncation_scheme_spoof_and_names():
    from app.services.static_analysis import sanitize, strings_iocs as si, pipeline
    sec = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789" * 2
    # a secret cut by the string limit is still hashed (redaction runs before truncation)
    cut = si.extract_strings(b"A" * 238 + b"https://discord.com/api/webhooks/123456789012345678/" + sec.encode(), 5, 500)["ascii"][0]
    assert "AbCdEfGhIj" not in cut
    # no scheme, JSON-escaped slashes, bare Telegram token, very long token
    for t in ("discord.com/api/webhooks/123456789012345678/" + sec, "https:\\/\\/discord.com\\/api\\/webhooks\\/123456789012345678\\/" + sec,
              "1234567890:AA" + "b" * 33, "api.telegram.org/bot123456789:" + "Q" * 70):
        assert "AbCdEfGhIj" not in sanitize.redact_secrets(t) and "bbbbbbbbbb" not in sanitize.redact_secrets(t) and "QQQQQQQQQQ" not in sanitize.redact_secrets(t)
    once = sanitize.redact_secrets("https://discord.com/api/webhooks/123456789012345678/" + sec)
    assert sanitize.redact_secrets(once) == once  # idempotent
    # a zero-width character inside a secret does not rebuild it in the defanged text
    zw = "https://discord.com/api/webhooks/123456789012345678/" + sec[:10] + "\u200b" + sec[10:]
    assert sec[:10] not in sanitize.defang_text(zw)
    # a sample cannot forge a redacted endpoint
    fake = si.find_iocs({"ascii": [sanitize.scrub("x.com/\u27e6redacted:sha256-deadbeef\u27e7")], "utf16": []})
    assert fake["exfil_endpoints"] == []
    # secrets in names (a zip member) are caught by the central pass
    assert "AbCdEfGhIj" not in pipeline._redact_tree({"a": [{"name": "discord.com/api/webhooks/123456789012345678/" + sec + ".txt"}]})["a"][0]["name"]


def test_markers_rule_runs_and_context_markers_never_make_it_strong():
    a = art(); a["iocs"] = {**a["iocs"], "family_markers": ["Chromium encryption component reference", "onion address"]}
    h = [x for x in rules.evaluate([a])["heuristics"] if x["rule_id"] == "H-MARKERS"][0]
    assert h["strength"] == "weak" and h["techniques"] == []
    b = art(); b["iocs"] = {**b["iocs"], "family_markers": ["shadow copy deletion", "ransom note text"]}
    assert [x for x in rules.evaluate([b])["heuristics"] if x["rule_id"] == "H-MARKERS"][0]["strength"] == "strong"


def test_redaction_is_linear_and_closes_encoded_forms():
    import time
    from app.services.static_analysis import sanitize
    for x in ("a" * 1000000, "bot123456:" + "a" * 1000000 + "!", "12345678:" * 100000, "webhooks/" * 100000):
        t0 = time.time(); sanitize.redact_secrets(x)
        assert time.time() - t0 < 3
    sec = "AbCdEfGhIjKlMnOpQrStUvWxYz0123"
    base = "discord.com/api/webhooks/123456789012345678/"
    for t in ("https://" + base + "ABC\u200bDEFGHIJKLMNOPQRSTUV", "https%253A%252F%252Fdiscord.com%252Fapi%252Fwebhooks%252F123456789012345678%252F" + sec,
              "\uff48\uff54\uff54\uff50\uff53://" + base + sec, base[:-1] + "\\" + sec, base + "ABCDEFGHIJ%2FKLMNOPQRSTUV", "bot123456789:" + sec + "\u2026"):
        r = sanitize.redact_secrets(t)
        assert sec[:10] not in r and "ABCDEFGHIJ" not in r and "KLMNOPQRSTUV" not in r and "ABC\u200bDEF" not in r, t


def test_boring_url_filter_matches_the_host_only():
    from app.services.static_analysis.strings_iocs import _boring_url

    for u in ("http://login.microsoft.com.evil-cdn.ru/payload.exe", "http://evil.ru/cert.php", "http://c2.evil.ru/crl.exe", "http://[::1/x"):
        assert not _boring_url(u)
    for u in ("http://crl.microsoft.com/pki/x.crl", "http://ocsp.digicert.com", "http://www.w3.org/2000/svg"):
        assert _boring_url(u)


def test_yara_needs_a_specific_string_and_skips_system_paths():
    from app.services.static_analysis import yara_gen

    imports = [{"dll": "WININET.dll", "function": f, "category": "network", "note": ""} for f in ("InternetConnectA", "HttpOpenRequestA", "HttpSendRequestA")]
    base = {"name": "a.exe", "sha256": "1" * 64, "import_indicators": imports}
    assert yara_gen._rule({**base, "iocs": {"urls": [], "registry_keys": [], "file_paths": [r"C:\Windows\System32\cmd.exe", r"C:\ProgramData\Vendor\x.ini"]}}) is None
    r = yara_gen._rule({**base, "iocs": {"urls": ["http://evil.example.ru/gate.php"], "registry_keys": [], "file_paths": []}})
    assert r and "all of ($s*)" in r


def test_node_endpoint_output_is_redacted(tmp_path):
    from app.services.static_analysis.pipeline import _redact_tree

    tok = "A" * 68
    out = _redact_tree({"packing": {"pyinstaller": {"archive": {"entries": [{"name": f"https://discord.com/api/webhooks/123456789012345678/{tok}/data.bin"}]}}}})
    assert tok not in str(out)


def test_slack_webhook_with_backslashes_is_redacted():
    from app.services.static_analysis.sanitize import redact_secrets

    secret = "abcdefghijklmnopqrstuvwx"
    assert secret not in redact_secrets(r"hooks.slack.com\services\T01234567\B01234567\abcdefghijklmnopqrstuvwx")


def test_yara_for_a_non_pe_member_has_no_mz_or_pe_conditions():
    from app.services.static_analysis import yara_gen

    r = yara_gen._rule({"name": "cfg.txt", "sha256": "2" * 64, "import_indicators": [], "is_pe": False,
                        "iocs": {"urls": ["http://evil.example.ru/gate.php"], "registry_keys": [], "file_paths": []}})
    assert r and "0x5A4D" not in r and 'import "pe"' not in r and "pe.imports" not in r


def test_user_manual_ships_with_the_ui_and_covers_the_ai_setup():
    from pathlib import Path

    ui = Path(__file__).resolve().parents[2] / "desktop" / "ui"
    text = (ui / "manual.md").read_text(encoding="utf-8")
    for needle in ("## 1. Install", "## 4. Get the API keys", "MAMZO_MCP_DIRS", "claude mcp add", "virustotal.com/gui/my-apikey", "hybrid-analysis.com"):
        assert needle in text
    assert 'id="manualbtn"' in (ui / "index.html").read_text(encoding="utf-8")


def test_verdict_uses_only_the_ml_estimate_with_thresholds():
    from app.services.static_analysis import rules

    def v(p):
        ml = {"available": True, "malicious_probability": p} if p is not None else None
        return rules.risk_terms([], ml)["verdict"]["label"]

    assert v(0.95) == "Likely malicious" and v(0.9) == "Likely malicious"
    assert v(0.7) == "Suspicious" and v(0.3) == "No strong sign (this does not mean safe)"
    assert v(None) == "No verdict"


def test_model_score_100_is_the_ml_estimate_only():
    from app.services.static_analysis import rules

    assert rules.risk_terms([], {"available": True, "malicious_probability": 0.918})["model_score_100"] == 91
    assert rules.risk_terms([], None)["model_score_100"] is None


def test_packaged_app_scores_by_starting_itself_in_child_mode(monkeypatch, tmp_path):
    import subprocess
    import sys

    from app.services.static_analysis import ml_ember

    model = tmp_path / "m.model"
    model.write_text("x")
    seen = {}

    class FakePopen:
        pid = 1
        returncode = 0
        def __init__(self, cmd, **kw):
            seen["cmd"], seen["env"] = cmd, kw["env"]
        def communicate(self, input=None, timeout=None):
            return b'{"p": 0.91}\n', b""

    monkeypatch.setenv("DYLD_LIBRARY_PATH", "/tmp/evil")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    assert ml_ember._predict(model, b"MZ") == 0.91
    assert seen["cmd"][1:] == ["--ember-child", str(model)] and seen["env"]["PYINSTALLER_RESET_ENVIRONMENT"] == "1" and "DYLD_LIBRARY_PATH" not in seen["env"]


def test_score_floor_is_exact_for_float_edge_values():
    from app.services.static_analysis import rules

    for p, want in ((0.29, 29), (0.57, 57), (0.58, 58), (0.9, 90), (0.8996, 89), (1.0, 100)):
        assert rules.risk_terms([], {"available": True, "malicious_probability": p})["model_score_100"] == want


def test_child_main_refuses_a_model_that_is_not_the_bundled_one(monkeypatch, tmp_path):
    import sys

    import pytest

    from app.services.static_analysis import ml_ember

    bundled = tmp_path / "models" / ml_ember.MODEL_NAME
    bundled.parent.mkdir()
    bundled.write_text("x")
    other = tmp_path / "other.model"
    other.write_text("x")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    with pytest.raises(SystemExit):
        ml_ember.child_main(str(other))


def test_ai_connect_adds_mamzo_to_claude_desktop_config_with_a_backup(monkeypatch, tmp_path):
    import json

    from fastapi.testclient import TestClient

    from app.api import aiconnect
    from app.main import app

    cfg = tmp_path / "claude_desktop_config.json"
    cfg.write_text(json.dumps({"mcpServers": {"other": {"command": "x"}}, "theme": "dark"}))
    monkeypatch.setattr(aiconnect, "desktop_config_path", lambda: cfg)
    monkeypatch.setattr(aiconnect, "samples_dir", lambda: tmp_path / "samples")
    c = TestClient(app)
    assert c.get("/api/ai/info").json()["configured_in_claude_desktop"] is False
    r = c.post("/api/ai/claude-desktop", json={"folders": []})
    assert r.status_code == 200 and r.json()["backup"]
    data = json.loads(cfg.read_text())
    assert data["theme"] == "dark" and "other" in data["mcpServers"] and data["mcpServers"]["mamzo"]["args"][-1] == "--mcp"
    assert data["mcpServers"]["mamzo"]["env"]["MAMZO_MCP_DIRS"] == str(tmp_path / "samples")
    cfg.write_text("{not json")
    assert c.post("/api/ai/claude-desktop", json={"folders": []}).status_code == 400
    assert cfg.read_text() == "{not json"
    assert c.post("/api/ai/claude-desktop", json={"folders": ["relative/path"]}).status_code == 400


def test_model_info_endpoint_reports_missing_model(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    from app.services.static_analysis import ml_ember
    monkeypatch.setattr(ml_ember, "model_path", lambda: None)
    j = TestClient(app).get("/api/model/info").json()
    assert j["exists"] is False and j["ready"] is False and j["name"] == "EMBER2024_PE.model"
    assert len(j["expected_sha256"]) == 64
