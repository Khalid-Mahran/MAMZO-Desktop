"""Overlay, signature presence, resources, UPX and PyInstaller markers, and the Word report. No network, nothing is executed."""
import importlib.util
import io
import os
import struct
import tempfile
import zipfile

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("SECRET_KEY", "test")
os.environ.setdefault("QUARANTINE_DIR", tempfile.mkdtemp())

import pefile  # noqa: E402
import pytest  # noqa: E402

from app.services.static_analysis import packing, pipeline, report, report_docx  # noqa: E402

SMOKE = os.path.join(os.path.dirname(__file__), "..", "..", "packaging", "smoke_test.py")


def tiny_pe() -> bytes:
    if not os.path.exists(SMOKE):
        pytest.skip("packaging/smoke_test.py not found")
    spec = importlib.util.spec_from_file_location("smoke_test", SMOKE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.tiny_pe()


def with_security_dir(pe_bytes: bytes, offset: int, size: int) -> bytes:
    pe = pefile.PE(data=pe_bytes)
    pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress = offset
    pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size = size
    out = pe.write()
    pe.close()
    return out


def analyze_pe(data: bytes) -> dict:
    return pipeline.analyze_artifact("t", "t.exe", "pe", data)


def fake_pyinstaller_archive(names=("struct", "app")) -> bytes:
    """A PyInstaller 2.1+ archive: payload, table of contents, 88-byte cookie. Same layout PyInstaller writes."""
    payload = b"\x00" * 100
    toc = b""
    for n in names:
        raw = n.encode() + b"\x00"
        raw += b"\x00" * ((-len(raw)) % 16)
        esize = 4 + 14 + len(raw)
        toc += struct.pack("!I", esize) + struct.pack("!IIIBc", 0, 10, 20, 1, b"s") + raw
    toc_off = len(payload)
    pkg_len = len(payload) + len(toc) + 88
    lib = b"python311.dll".ljust(64, b"\x00")
    cookie = struct.pack("!8sIIII", packing.PYI_MAGIC, pkg_len, toc_off, len(toc), 311) + lib
    return payload + toc + cookie


def test_plain_pe_has_no_overlay_signature_or_packing():
    st = analyze_pe(tiny_pe())
    assert st["structure"]["overlay"]["present"] is False
    assert st["structure"]["signature"]["present"] is False
    assert st["packing"]["indicators"] == []
    assert st["packing"]["pyinstaller"] is None and st["packing"]["upx"] is None


def test_overlay_is_measured_and_identified():
    st = analyze_pe(tiny_pe() + b"PK\x03\x04" + b"A" * 60)
    ov = st["structure"]["overlay"]
    assert ov["present"] and ov["size"] == 64 and ov["looks_like"] == "ZIP archive"


def test_signature_is_present_never_trusted_and_not_counted_as_overlay():
    base = tiny_pe()
    blob = b"\x01" * 200
    data = with_security_dir(base, len(base), len(blob)) + blob
    st = analyze_pe(data)["structure"]
    assert st["signature"]["present"] and st["signature"]["verified"] is False
    assert "NOT checked against a trust store" in st["signature"]["note"]
    assert st["signature"]["verification"]["integrity"] == "not_checked"  # a blob of 0x01 bytes is not a signature
    assert st["overlay"]["present"] is False  # the signature blob is not an overlay


def test_security_directory_outside_the_file_does_not_crash():
    st = analyze_pe(with_security_dir(tiny_pe(), 10**9, 500))["structure"]
    assert st["signature"]["present"] and "outside the file" in st["signature"]["note"]


def test_upx_both_markers_is_strong_one_marker_is_weak():
    from app.services.static_analysis import rules

    both = tiny_pe() + b"\x00UPX!\x00This file is packed with the UPX executable packer"
    one = tiny_pe() + b"\x00UPX!\x00"
    ev = lambda d: [{"node_id": "n", "name": "x", "sha256": "n", "import_indicators": [], "iocs": {}, "packing_indicators": analyze_pe(d)["packing"]["indicators"]}]
    h1 = {h["rule_id"]: h["strength"] for h in rules.evaluate(ev(both))["heuristics"]}
    h2 = {h["rule_id"]: h["strength"] for h in rules.evaluate(ev(one))["heuristics"]}
    assert h1.get("H-PACKER") == "weak"  # banner and magic as text only: upx.exe and security tools contain both
    assert "H-PACKER" not in h2 and h2.get("H-UPXSTR") == "weak"
    sec = [{"type": "packer_section_name", "section": "UPX0", "detail": "section name used by UPX"}]
    h3 = {h["rule_id"]: h["strength"] for h in rules.evaluate([{"node_id": "n", "name": "x", "sha256": "n", "import_indicators": [], "iocs": {}, "packing_indicators": sec}])["heuristics"]}
    assert h3.get("H-PACKER") == "strong"


def test_upx_marker_is_not_reported_as_high_entropy_section():
    from app.services.static_analysis import rules

    ind = analyze_pe(tiny_pe() + b"UPX!")["packing"]["indicators"]
    hits = rules.evaluate([{"node_id": "n", "name": "x", "sha256": "n", "import_indicators": [], "iocs": {}, "packing_indicators": ind}])["heuristics"]
    assert "H-ENTROPY" not in {h["rule_id"] for h in hits}


def test_pyinstaller_archive_is_listed_not_extracted():
    st = analyze_pe(tiny_pe() + fake_pyinstaller_archive())
    pyi = st["packing"]["pyinstaller"]
    assert pyi["cookie_found"] and pyi["archive"]["entry_count"] == 2
    assert [e["name"] for e in pyi["archive"]["entries"]] == ["struct", "app"]
    assert pyi["archive"]["python_library"] == "python311.dll"
    assert any(i["type"] == "pyinstaller_bundle" for i in st["packing"]["indicators"])


@pytest.mark.parametrize("cut", [0, 4, 20])
def test_damaged_pyinstaller_archive_never_crashes(cut):
    arc = bytearray(fake_pyinstaller_archive())
    arc[100 + cut:104 + cut] = b"\xff\xff\xff\xff"  # the table of contents starts after the 100-byte payload
    st = analyze_pe(tiny_pe() + bytes(arc))
    assert st["packing"]["pyinstaller"]["cookie_found"]


def test_pyinstaller_magic_with_garbage_does_not_crash():
    st = analyze_pe(tiny_pe() + packing.PYI_MAGIC + b"\xff" * 30)
    assert st["packing"]["pyinstaller"] is not None


def test_word_report_is_a_valid_docx_and_survives_hostile_text():
    data = tiny_pe() + b"\x00http://evil.example/\x07\x00bad"
    st = pipeline.analyze("a", "evil\x00\x07name.exe", "pe", data)
    rep = report.build_report({"filename": "x"}, st)
    out = report_docx.build("evil\x00\x07name.exe", st, rep)
    assert out[:2] == b"PK"
    with zipfile.ZipFile(io.BytesIO(out)) as z:
        xml = z.read("word/document.xml").decode("utf-8")
    assert st["triage"]["hashes"]["sha256"] in xml
    assert "\x00" not in xml and "\x07" not in xml


def test_pyinstaller_scripts_read_in_memory_and_iocs_merged():
    import zlib
    code = b"\xe3" + b"\x00" * 8 + b"z" + bytes([35]) + b"http://evil-c2.example.net/gate.php" + b"z" + bytes([12]) + b"192.168.77.5" + b"\x00"
    blob = zlib.compress(code)
    payload = blob
    name = b"app\x00".ljust(16, b"\x00")
    toc = struct.pack("!I", 4 + 14 + len(name)) + struct.pack("!IIIBc", 0, len(blob), len(code), 1, b"s") + name
    toc_off = len(payload)
    pkg_len = len(payload) + len(toc) + 88
    cookie = struct.pack("!8sIIII", packing.PYI_MAGIC, pkg_len, toc_off, len(toc), 311) + b"python311.dll".ljust(64, b"\x00")
    st = analyze_pe(tiny_pe() + payload + toc + cookie)
    ct = st["packing"]["pyinstaller"]["content"]
    sc = [x for x in ct["scripts"] if x["name"] == "app"][0]
    assert "http://evil-c2.example.net/gate.php" in sc["iocs"]["urls"] and "192.168.77.5" in sc["iocs"]["ipv4"]
    assert "http://evil-c2.example.net/gate.php" in st["iocs"]["urls"]


def test_pyinstaller_bad_or_oversized_entries_never_crash():
    st = analyze_pe(tiny_pe() + fake_pyinstaller_archive())  # entries claim 10 compressed bytes of zeros: not zlib
    ct = st["packing"]["pyinstaller"].get("content")
    assert ct is None or all("could not be decompressed" in n or "skipped" in n for n in ct["notes"])


def test_pyz_decoy_headers_cannot_stall_the_scan():
    import time
    import zlib

    decoy = b"\x78\x9c\x00" * 700_000           # ~2 MB of false zlib headers
    payload = decoy
    name = b"PYZ-00.pyz\x00".ljust(16, b"\x00")
    toc = struct.pack("!I", 4 + 14 + len(name)) + struct.pack("!IIIBc", 0, len(payload), len(payload), 0, b"z") + name
    pkg_len = len(payload) + len(toc) + 88
    cookie = struct.pack("!8sIIII", packing.PYI_MAGIC, pkg_len, len(payload), len(toc), 311) + b"python311.dll".ljust(64, b"\x00")
    t = time.monotonic()
    st = analyze_pe(tiny_pe() + payload + toc + cookie)
    assert time.monotonic() - t < 20
    assert any("header attempts" in n for n in st["packing"]["pyinstaller"]["content"]["notes"])


def test_markdown_report_cannot_be_broken_out_of_by_sample_text():
    from app.services.static_analysis import report as r

    out = r._fmt(["http://a`![x](https://evil.example/b.png?d=1)`"])
    assert "`![" not in out and "](" not in out and "https://" not in out and out.count("`") == 2
