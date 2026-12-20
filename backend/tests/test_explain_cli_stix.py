"""Plain-language explanation, STIX export and the command line. The model is replaced by a fake score."""
import json
import os

import pytest

from tests.test_inspector import tiny_pe  # noqa: F401  (also sets the environment variables)
from app.services.static_analysis import explain, ml_ember, pipeline, report, stix_export
from app import cli


def _fake(monkeypatch, p):
    monkeypatch.setattr(ml_ember, "score", lambda data: {"available": True, "malicious_probability": p, "calibrated": False, "threshold": 0.5,
                                                         "leans": "x", "model": "fake", "source": "fake", "note": "fake"})


def _st(monkeypatch, p):
    _fake(monkeypatch, p)
    return pipeline.analyze("a" * 32, "a.exe", "pe", tiny_pe())


@pytest.mark.parametrize("p,light", [(0.95, "red"), (0.6, "amber"), (0.1, "green")])
def test_explanation_matches_the_light(monkeypatch, p, light):
    ex = explain.explain(_st(monkeypatch, p))
    assert ex["light"] == light
    assert ex["summary_en"] and ex["summary_ar"] and ex["what_to_do_en"] and ex["what_to_do_ar"]
    assert any("Model score" in r for r in ex["reasons_en"]) and len(ex["reasons_en"]) == len(ex["reasons_ar"])
    if light == "green":
        assert "does not mean" in ex["summary_en"]


def test_no_model_gives_no_verdict_text(monkeypatch):
    monkeypatch.setattr(ml_ember, "score", lambda data: {"available": False, "reason": "no model"})
    ex = explain.explain(pipeline.analyze("b" * 32, "a.exe", "pe", tiny_pe()))
    assert ex["light"] == "grey" and "No verdict" in ex["summary_en"]
    assert not any("Model score" in r for r in ex["reasons_en"])


def test_capabilities_are_worded_as_can_not_did(monkeypatch):
    st = _st(monkeypatch, 0.2)
    st["heuristics"] = [{"rule_id": "C-INJECT", "name": "Inject code into another process", "strength": "strong", "techniques": ["T1055"], "evidence": []}]
    ex = explain.explain(st)
    line = next(r for r in ex["reasons_en"] if "inject" in r.lower())
    assert "it can" in line and "not that it did" in line


def test_report_has_the_explanation_section(monkeypatch):
    rep = report.build_report({"filename": "a.exe"}, _st(monkeypatch, 0.95))
    assert rep["sections"]["10_plain_explanation"]["light"] == "red"
    assert "## 10. Plain Explanation" in report.to_markdown(rep)


def test_stix_bundle_is_valid_and_escapes_hostile_text(monkeypatch):
    st = _st(monkeypatch, 0.95)
    st["iocs"]["urls"] = ["http://x.test/a'] OR [url:value = 'b"]
    st["mitre"] = [{"technique_id": "T1055", "name": "Process Injection"}, {"technique_id": "T1055", "name": "dup"}]
    b = stix_export.build(st)
    assert b["type"] == "bundle" and b["id"].startswith("bundle--")
    kinds = [o["type"] for o in b["objects"]]
    assert kinds.count("attack-pattern") == 1 and kinds.count("indicator") == 2
    url = next(o for o in b["objects"] if "url:value" in o["pattern"])
    assert url["pattern"].count("]") == 1 or "\\'" in url["pattern"]  # the quote inside the value is escaped
    assert "\\'" in url["pattern"]
    ids = [o["id"] for o in b["objects"]]
    assert len(ids) == len(set(ids)) and stix_export.build(st) == b  # deterministic


def test_cli_exit_codes_and_output(monkeypatch, tmp_path, capsys):
    _fake(monkeypatch, 0.95)
    f = tmp_path / "s.exe"
    f.write_bytes(tiny_pe())
    out = tmp_path / "o.stix.json"
    assert cli.main(["scan", str(f), "--stix", str(out)]) == 2
    assert "RED" in capsys.readouterr().out
    assert json.loads(out.read_text())["type"] == "bundle"
    assert cli.main(["scan", str(f), "--lang", "ar"]) == 2
    capsys.readouterr()
    assert cli.main(["scan", str(f), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["sections"]["11_verdict_light"]["light"] == "red"
    _fake(monkeypatch, 0.1)
    assert cli.main(["scan", str(f)]) == 0
    assert cli.main(["scan", str(tmp_path / "missing")]) == 64


def test_cli_looks_inside_a_picture(monkeypatch, tmp_path, capsys):
    _fake(monkeypatch, 0.95)
    from tests.test_inspector import png as _png  # noqa: PLC0415
    f = tmp_path / "p.png"
    f.write_bytes(_png() + tiny_pe())
    assert cli.main(["scan", str(f)]) == 2
    assert "appended after the end" in capsys.readouterr().out
