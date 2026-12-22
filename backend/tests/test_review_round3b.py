"""Round 3: what the examiner and the administrator found."""
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

for k, v in {"DATABASE_URL": "sqlite://", "REDIS_URL": "redis://127.0.0.1:1/0", "SECRET_KEY": "test"}.items():
    os.environ.setdefault(k, v)

from app.services import behavior, history
from app.services.static_analysis import authenticode, codemap, disasm, entropy, explain, inspector, reference, report, strings_iocs, yara_gen

ROOT = Path(__file__).resolve().parents[2]
SRC = r"""
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
__attribute__((noinline)) int plain(int x){ switch(x){case 1:return 7;case 2:return 9;case 3:return 1;default:return x*3;} }
void *worker(void *p){ struct sockaddr_in a={0}; int s=socket(2,1,0); connect(s,(void*)&a,sizeof a); execl("/bin/true","x",(char*)0); return p; }
int main(int c,char**v){ pthread_t t; pthread_create(&t,0,worker,0); int r=plain(c); system(v[0]); pthread_join(t,0); return r; }
"""


@pytest.mark.skipif(not shutil.which("gcc") or sys.platform != "linux", reason="needs gcc")
@pytest.mark.parametrize("flags", [["-O0"], ["-O2"], ["-O2", "-s"], ["-O2", "-no-pie"]])
def test_a_thread_function_is_named_and_not_its_neighbour(tmp_path, flags):
    (tmp_path / "a.c").write_text(SRC)
    exe = tmp_path / "a"
    if subprocess.run(["gcc", *flags, "-w", "-o", exe, tmp_path / "a.c", "-lpthread"], capture_output=True).returncode:
        pytest.skip("this compiler cannot build it")
    got = codemap.build(exe.read_bytes(), "elf")
    at = {s["function"]: {p["inside"] for p in s["places"]} for s in got["call_sites"]}
    assert at["socket"] == at["connect"] == at["execl"] and len(at["socket"]) == 1 and at["system"] != at["socket"]
    if "-s" not in flags:
        names = {ln.split()[2]: int(ln.split()[0], 16) for ln in subprocess.run(["nm", exe], capture_output=True, text=True).stdout.splitlines() if len(ln.split()) == 3}
        assert at["socket"] == {hex(names["worker"])} and at["system"] == {hex(names["main"])}
    assert "__libc_start_main" in {i["note"] for i in disasm.disassemble_entry(exe.read_bytes())["instructions"]}


@pytest.mark.skipif(sys.platform != "linux", reason="uses a Linux program")
def test_a_changed_program_never_has_zero_differences():
    a = Path("/bin/true").read_bytes()
    said = lambda b: reference.compare(b, a, "elf", "elf")["changes"]  # noqa: E731
    assert any(c["what"].startswith("Data after") for c in said(a + b"x" * 3000))
    b = bytearray(a)
    off, n = struct.unpack_from("<Q", a, 32)[0], struct.unpack_from("<H", a, 56)[0]
    for i in range(n):
        if struct.unpack_from("<I", a, off + i * 56)[0] == 0x6474E551:
            struct.pack_into("<I", b, off + i * 56 + 4, 7)
    assert any("rights" in c["detail"] and c["notable"] for c in said(bytes(b)))
    assert said(a) == []


def test_bytes_hidden_in_the_table_of_the_signature_are_counted():
    sig = b"\x30\x82\x00\x10" + b"a" * 16
    entry = lambda body: struct.pack("<IHH", 8 + len(body), 0x200, 2) + body  # noqa: E731
    pad = lambda x: x + b"\0" * (-len(x) % 8)  # noqa: E731
    assert authenticode._unsigned_room(pad(entry(sig))) == 0
    assert authenticode._unsigned_room(pad(entry(sig + b"\0\0\0"))) == 0
    assert authenticode._unsigned_room(pad(entry(sig + b"evil" * 10))) == 40
    assert authenticode._unsigned_room(pad(entry(sig)) + b"evil" * 10) == 40


def test_documents_are_not_green():
    for name, data in (("a.pdf", b"%PDF-1.4\n1 0 obj <</OpenAction <</S/Launch>>>>\n%%EOF"), ("a.rtf", b"{\\rtf1 \\objdata 00}"), ("a.html", b"<html><script>x()</script></html>"),
                       ("a.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600), ("a.desktop", b"[Desktop Entry]\nExec=sh -c x\n"), ("tool", b"Invoke-Expression (New-Object Net.WebClient)\n")):
        assert inspector.inspect(name, data)["verdict"]["light"] == "grey", name
    assert inspector.inspect("note.txt", b"hello world\n" * 9)["verdict"]["light"] == "green"


def _st(**kw):
    return {"detected_type": "pe", "filename": "a.exe", "heuristics": [], "iocs": {}, "packing": {"indicators": []}, "structure": {}, **kw}


def test_one_weak_function_is_a_hint_and_not_an_ability():
    h = {"rule_id": "H-INJECT", "name": "x", "strength": "weak", "techniques": ["T1055"], "evidence": [{"artifact": "a", "detail": "SetThreadContext"}]}
    code = {"call_sites": [{"function": "SetThreadContext", "category": "process_injection", "places": [{"address": "0x1"}]}]}
    level = lambda hs: {t["id"]: t["level"] for t in behavior.build(_st(heuristics=hs), [], code)["techniques"]}  # noqa: E731
    assert level([h])["T1055"] == "hint"
    assert level([{**h, "rule_id": "C-INJECT", "strength": "strong"}])["T1055"] == "can"


def test_packing_words_fit_what_was_found():
    say = lambda i, flags="": " ".join(explain.explain(_st(packing={"indicators": i}, structure={"sections": [{"name": ".x", "executable": bool(flags)}]}))["reasons_en"])  # noqa: E731
    assert "hides its code" not in say([{"type": "pyinstaller_bundle", "section": None}]) and "PyInstaller" in say([{"type": "pyinstaller_bundle", "section": None}])
    assert "hides its code" not in say([{"type": "high_section_entropy", "section": ".x"}])
    assert "hides its code" in say([{"type": "high_section_entropy", "section": ".x"}], "x")
    assert "hides its code" in say([{"type": "upx_marker", "section": None, "detail": "UPX banner and UPX! magic found. The file was probably packed with UPX"}])
    assert "hides its code" not in say([{"type": "upx_marker", "section": None, "detail": "UPX! magic found."}])


def test_start_up_code_and_vendor_addresses_do_not_link_programs():
    base = {"sha256": "1", "imphash": None, "node_hashes": [], "network": ["https://numpy.org/doc", "http://ocsp.digicert.com0C"],
            "imports": [f"kernel32.dll.{x}" for x in ("sleep", "getlasterror", "virtualquery", "tlsgetvalue", "virtualprotect", "exitprocess")] + ["msvcrt.dll.malloc"]}
    assert history.compare(base, {**base, "sha256": "2"})["reasons"] == []
    own = base["imports"] + [f"wininet.dll.f{i}" for i in range(8)]
    assert [r["kind"] for r in history.compare({**base, "imports": own}, {**base, "sha256": "2", "imports": own})["reasons"]] == ["similar_imports"]


def test_a_rule_needs_more_than_one_ordinary_address():
    art = {"name": "a.exe", "sha256": "1" * 64, "import_indicators": [], "iocs": {"urls": ["https://vendor.example.net/docs/page"], "registry_keys": [], "file_paths": []}}
    assert yara_gen._rule(art) is None
    art["iocs"]["urls"].append("https://other.example.net/tasks")
    assert yara_gen._rule(art)


def test_the_rule_in_the_markdown_report_is_whole():
    rule = 'rule A {\n  strings:\n    $s0 = "https://evil.example.net/a_b*c" ascii wide\n  condition:\n    all of them\n}'
    md = report.to_markdown({"analysis_id": "x", "generated_at": "t", "scope": "s", "sections": {"7_detection_and_signatures": {"yara_rules": [rule]}}})
    assert "```yara\n" + rule + "\n```" in md


def test_small_numbers():
    assert str(entropy.shannon(b"\0" * 100)) == "0.0"
    tot = {}
    got = strings_iocs.find_iocs({"ascii": [f"http://h{i}.evil-domain.example/x" for i in range(260)] + ["http://crl.vendor.net0K"], "utf16": []}, tot)
    assert len(got["urls"]) == 200 and tot == {"web addresses": 261}


def _launch(*args, **env):
    return subprocess.run([sys.executable, str(ROOT / "desktop" / "launcher.py"), *args], capture_output=True, text=True, timeout=60, env={**os.environ, **env})


@pytest.mark.parametrize("args", [["-x"], ["scann", "x"], ["hello.exe"]])
def test_a_wrong_command_gets_an_answer(args, tmp_path):
    r = _launch(*args, XDG_DATA_HOME=str(tmp_path), APPDATA=str(tmp_path))
    assert r.returncode == 64 and "usage" in r.stderr


def test_version_is_printed(tmp_path):
    assert _launch("--version", XDG_DATA_HOME=str(tmp_path)).stdout.startswith("MAMZO ")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux window")
def test_without_a_browser_the_program_says_so_and_ends(tmp_path):
    r = _launch(XDG_DATA_HOME=str(tmp_path), PATH="/nonexistent", DISPLAY="", HOME=str(tmp_path))
    assert r.returncode == 1 and "no browser" in r.stderr


@pytest.mark.skipif(sys.platform != "linux", reason="Linux installer")
def test_an_upgrade_keeps_the_open_version_whole(tmp_path):
    src, home = tmp_path / "MAMZO", tmp_path / "home"
    src.mkdir(), home.mkdir()
    (src / "MAMZO").write_text("#!/bin/sh\necho one\n")
    (src / "old.so").write_text("x")
    (src / "MAMZO").chmod(0o755)
    shutil.copy(ROOT / "packaging" / "linux" / "install.sh", src / "install.sh")
    env = {"HOME": str(home), "PATH": os.environ["PATH"]}
    run = lambda: subprocess.run(["sh", str(src / "install.sh")], env=env, capture_output=True, text=True)  # noqa: E731
    assert run().returncode == 0
    app = home / ".local/share/MAMZO-app"
    with open(app / "old.so") as held:
        (src / "old.so").unlink()
        (src / "MAMZO").write_text("#!/bin/sh\necho two\n")
        r = run()
        assert r.returncode == 0 and "from before" in r.stdout and held.read() == "x"
    assert not (app / "old.so").exists() and "two" in (app / "MAMZO").read_text() and not list(app.parent.glob("*.new-*"))


def test_the_model_process_reads_a_two_digit_openssl_version():
    from app.services.static_analysis import ml_ember

    seen = {}
    sys.modules["oscrypto"] = type(sys)("oscrypto")
    try:
        code = ml_ember._FIX.replace("    import oscrypto.asymmetric", r"    seen['v'] = _re.search('\\b(\\d\\.\\d\\.\\d[a-z]*)\\b', 'OpenSSL 3.5.14 1 Dec 2026')[1]")
        exec(code, {"sys": sys, "seen": seen})
    finally:
        del sys.modules["oscrypto"]
    import re
    assert seen["v"] == "3.5.14" and re.search(r"a", "a") and re.search.__module__ == "re"
    assert ml_ember._FIX in ml_ember._CHILD
