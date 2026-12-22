"""Faults of review round 7: the old version against the new one, a last attack, and a lecturer's hour with the program."""
import os
import struct

for k, v in {"DATABASE_URL": "sqlite://", "REDIS_URL": "redis://127.0.0.1:1/0", "SECRET_KEY": "test"}.items():
    os.environ.setdefault(k, v)

from app.services import behavior
from app.services.static_analysis import disasm, explain, pe_parse, sanitize
from test_dynamic import tiny_elf
from test_evidence import C, REQ, S, _eth, _ip4, _tcp, pcap
from test_review_round4 import acts, read, rows
from test_review_round6 import api, emu, ev


def test_the_name_of_a_key_does_not_hide_the_texts_behind_it():
    s = ["-----BEGIN RSA PRIVATE KEY-----", "vssadmin delete shadows /all /quiet", "YourFilesAreEncrypted"]
    assert sanitize.hide_key_lines(list(s)) == s
    s = ["-----BEGIN RSA PRIVATE KEY-----", "Proc-Type: 4,ENCRYPTED", "QUJDREVGR0hJSktM", "-----END RSA PRIVATE KEY-----", "after"]
    got = sanitize.hide_key_lines(list(s))
    assert got[1] == s[1] and "redacted" in got[2] and got[4] == "after"
    assert sanitize.scrub("npm_config_user_agent hf_transfer_progress_callback") == "npm_config_user_agent hf_transfer_progress_callback" and "redacted" in sanitize.scrub("npm_" + "a1B2" * 9)


def test_a_file_without_a_start_is_named_for_what_it_is():
    e = bytearray(tiny_elf())
    e[24:32] = b"\0" * 8
    e[16] = 1
    assert disasm.disassemble_entry(bytes(e))["reason"] == disasm.NO_LINK
    e[16] = 3
    assert disasm.disassemble_entry(bytes(e))["reason"] == disasm.NO_ENTRY


def test_a_program_that_works_in_the_root_folder():
    got = acts('7 chdir("/") = 0\n7 openat(AT_FDCWD, "etc/passwd", O_RDONLY) = 3\n7 openat(AT_FDCWD, "tmp/x", O_WRONLY|O_CREAT, 0700) = 4\n7 execve("/tmp/x", ["x"], 0x7ff /* 1 var */) = 0\n')
    assert [x[1] for x in got] == ["/etc/passwd", "/tmp/x", "/tmp/x"] and got[-1][0] == "run a file it wrote"


def test_an_answer_that_is_not_http():
    a = lambda seq, fl, d=b"": _eth(_ip4(C, S, 6, _tcp(50000, 80, seq, fl, d)))  # noqa: E731
    b = lambda seq, fl, d=b"": _eth(_ip4(S, C, 6, _tcp(80, 50000, seq, fl, d)))  # noqa: E731
    f = read(pcap([a(0, 2), b(0, 18), a(1, 24, REQ), b(1, 24, b"\x01\x02binary answer")]))
    assert f["http"][0]["answer"] == "other" and not any("missing" in n for n in f["notes"])


def test_exports_never_count_as_seen():
    _, t, _ = emu(api(1, "kernel32.GetTickCount", calls=1200), ev(2, "file_delete", path="C:\\Windows\\a.exe"), kind="export", name="Go")
    assert "seen" not in t.values()


def test_a_sorted_trace_gets_no_invented_day():
    day = lambda times: [e["time"][8:10] for e in read(rows(times), "t.csv", process="a.exe", date="2026-12-09", utc_offset=0.0)["events"]["file_writes"]]  # noqa: E731
    assert day(["14:00:00", "09:30:00"]) == ["09", "09"] and day(["23:00:00", "09:30:00"]) == ["09", "10"]


def test_bytes_behind_the_end_are_judged_by_what_they_are():
    say = lambda **ov: " ".join(explain.explain({"detected_type": "elf", "elf": {"overlay": {"present": True, "offset": "0x1", **ov}}})["reasons_en"])  # noqa: E731
    assert "stand behind" not in say(size=9000, entropy=0) and "stand behind" in say(size=9000, entropy=7.9, looks_like=None)
    good = b"".join(struct.pack("<8sIhHBB", b"name", 0, 1, 0, 2, 0) for _ in range(5))
    assert pe_parse._symbols(good, 0, 5) and not pe_parse._symbols(os.urandom(0) + b"PK\x03\x04" + b"\xee" * 100, 0, 5)
    assert behavior.action_list({"techniques": [], "contacted": []})["now"] == []


def rule(rid, name, strength, *files):
    return {"rule_id": rid, "name": name, "strength": strength, "techniques": [], "evidence": [{"artifact": f"a.zip!{f}", "detail": "x"} for f in files]}


def test_an_injector_among_downloaders_is_named():
    st = {"detected_type": "zip", "heuristics": [rule("C-DLEXEC", "d", "weak", f"d{i}.exe") for i in range(7)] + [rule("C-INJECT", "i", "strong", "zinj.exe")]}
    e = explain.explain(st)
    can = [x for x in e["reasons_en"] if " can " in x]
    assert can[0].startswith("By imported functions, zinj.exe can inject") and "d0.exe, d1.exe, d2.exe and 4 more" in can[1] and len(can) == 2
    assert any("zinj.exe" in x and "حقن" in x for x in e["reasons_ar"])
    e = explain.explain({"detected_type": "pe", "heuristics": [rule("H-PERSIST", "p", "weak", "a.exe")]})
    assert any("starts programs at logon" in x for x in e["reasons_en"]) and any("تسجيل الدخول" in x for x in e["reasons_ar"])


def test_one_keyboard_function_is_a_hint():
    st = {"import_indicators": [{"dll": "user32.dll", "function": "SetWindowsHookExA", "category": "hooking", "note": ""}]}
    assert [(t["id"], t["level"]) for t in behavior.build(st, [])["techniques"]] == [("T1056.001", "hint")]


def test_an_archive_says_what_is_packed_inside(monkeypatch):
    import io
    import zipfile

    from app.services.static_analysis import pipeline
    from test_signature_packers import tiny_pe

    raw = tiny_pe()
    i = raw.index(b".text")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("p.exe", raw[:i] + b"UPX0\0" + raw[i + 5:])
        z.writestr("q.txt", "x")
    pk = pipeline.analyze("1", "a.zip", "zip", buf.getvalue())["packing"]
    assert pk["inside"] == ["p.exe"] and "p.exe" in pk["assessment"]


def test_a_box_of_an_earlier_program_is_waited_for(monkeypatch):
    import types

    import pytest

    from app.services.dynamic import sandbox

    monkeypatch.setattr(sandbox, "status", lambda: {"ready": True, "own_vm": True, "message": ""})
    monkeypatch.setattr(sandbox, "_call", lambda a, t: types.SimpleNamespace(stdout=b"abc\n", returncode=0))
    with pytest.raises(sandbox.SandboxError, match="still in the sandbox"):
        sandbox.run("trace", "a", b"x", 5)
    assert sandbox._one.acquire(blocking=False)
    sandbox._one.release()


def test_the_window_gets_the_place_of_every_section():
    from app.services.static_analysis import elf_parse, pe_parse
    from test_dynamic import tiny_elf
    from test_signature_packers import tiny_pe

    raw = tiny_pe()
    s = pe_parse.describe_structure(pe_parse.load(raw))["sections"]
    assert all(x["raw_offset"] % 512 == 0 and x["raw_offset"] + x["raw_size"] <= len(raw) for x in s)
    assert all({"offset", "in_file"} <= set(x) for x in elf_parse.describe(tiny_elf())["sections"])


def test_the_window_asks_no_other_computer_and_keeps_its_colours(tmp_path, monkeypatch):
    import re
    from pathlib import Path

    from app.services import app_settings

    ui = Path(__file__).resolve().parents[2] / "desktop" / "ui"
    page, css, js = ((ui / n).read_text(encoding="utf-8") for n in ("index.html", "style.css", "app.js"))
    assert "http" not in page and "http" not in css and "innerHTML =" not in js
    assert all((ui / f).is_file() for f in re.findall(r"url\(([^)]+)\)", css)) and (ui / "fonts" / "LICENSE.txt").is_file()
    assert set(re.findall(r'\$\("([\w-]+)"\)', js)) <= set(re.findall(r'id="([\w-]+)"', page))
    monkeypatch.setenv("MAMZO_SETTINGS", str(tmp_path / "s.json"))
    assert app_settings.save({"light_theme": True}) == {"history_enabled": True, "light_theme": True} == app_settings.load()
