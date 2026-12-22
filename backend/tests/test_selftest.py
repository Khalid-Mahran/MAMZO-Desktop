"""The self-test itself, and the warning from a recording that stands beside the light."""
from app import cli
from app.services import behavior, selftest
from app.services.dynamic import findings
from app.services.static_analysis import explain, report


def linux(text, program="/work/x"):
    return [{"kind": "sandbox", "name": "sandbox", "findings": findings.from_strace(text, {"program": program})}]


START = '7 execve("/work/x", ["x"], 0x1 /* 1 vars */) = 0\n'
ST = {"filename": "x", "heuristics": [], "iocs": {}}


def test_every_check_passes_and_the_exit_code_says_so(capsys):
    assert cli.main(["selftest"]) == 0
    out = capsys.readouterr().out
    assert "ALL CHECKS PASSED" in out and "FAIL" not in out and out.count("ok  ") == 6


def test_a_wrong_output_is_noticed(monkeypatch, capsys):
    from app.services.static_analysis import stix_export

    real = stix_export.build
    monkeypatch.setattr(stix_export, "build", lambda st: {**real(st), "id": "x"})
    assert cli.main(["selftest"]) == 1 and "no valid id" in capsys.readouterr().out


def test_stix_faults_are_found():
    o = {"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000001", "spec_version": "2.0", "created": "2026-01-01 10:00", "created_by_ref": "identity--00000000-0000-4000-8000-000000000002"}
    assert len(selftest.stix_faults({"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000003", "objects": [o]})) == 4


def test_a_seen_action_warns_and_the_light_stays():
    cron = START + '7 openat(AT_FDCWD, "/etc/cron.d/x", O_WRONLY|O_CREAT, 0644) = 3\n7 write(3, "* * * * * root /tmp/x", 21) = 21\n'
    b = behavior.build(ST, linux(cron))
    assert [a["what"] for a in b["alarm"]] == ["starts itself again after a restart"]
    e = explain.explain({"detected_type": "elf"}, b, True)
    assert any(x.startswith("Warning from the recording") for x in e["reasons_en"]) and any("تحذير من التسجيل" in x for x in e["reasons_ar"])
    assert "Treat it with care" in e["what_to_do_en"] and report.verdict_light(ST)["light"] == "grey"


def test_a_quiet_program_and_mere_functions_do_not_warn():
    assert behavior.build(ST, linux(START + '7 openat(AT_FDCWD, "/etc/hostname", O_RDONLY) = 3\n7 uname({sysname="Linux"}) = 0\n'))["alarm"] == []
    st = {**ST, "heuristics": [{"rule_id": "C-INJECT", "name": "i", "strength": "strong", "techniques": ["T1055"], "evidence": [{"artifact": "a", "detail": "x"}]}]}
    assert behavior.build(st, [])["alarm"] == []


def test_a_file_without_findings_is_still_explained():
    e = explain.explain({"detected_type": "elf"})
    assert len(e["reasons_en"]) == len(e["reasons_ar"]) == 1
