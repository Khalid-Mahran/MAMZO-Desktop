"""Command line: python -m app.cli scan FILE [--lang en|ar] [--json] [--stix OUT.json]

Static only: the file is read as bytes, never run. Exit code 0 = green, 1 = amber, 2 = red, 3 = no verdict, 64 = bad input.
"""
import argparse
import hashlib
import json
import sys

from app.services import validation
from app.services.static_analysis import explain, inspector, pipeline, report, stix_export

_EXIT = {"green": 0, "amber": 1, "red": 2, "grey": 3}
_DOT = {"red": "RED", "amber": "AMBER", "green": "GREEN", "grey": "GREY"}


def _scan(path: str, lang: str, as_json: bool, stix_out: str | None) -> int:
    try:
        with open(path, "rb") as f:
            data = f.read(inspector.MAX_BYTES + 1)
    except OSError as e:
        print(f"cannot read {path}: {e.strerror}", file=sys.stderr)
        return 64
    if len(data) > inspector.MAX_BYTES:
        print("file is larger than 200 MB", file=sys.stderr)
        return 64
    name = validation.sanitize_filename(path.replace("\\", "/").split("/")[-1])
    try:
        kind = validation.detect_file_type(data[:8])
    except validation.ValidationError:
        res = inspector.inspect(name, data)  # not a PE or ZIP: look for hidden programs instead
        v = res["verdict"]
        if as_json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"{_DOT[v['light']]}  {v['label']}" + (f"  {v['percent']}%" if v.get("percent") is not None else ""))
            print(f"type: {res['file_type']['description']}   sha256: {res['hashes']['sha256']}")
            for f in res["findings"]:
                print(" -", f["text"] if isinstance(f, dict) else f)
            print(v["caution"])
        if stix_out:
            print("STIX export needs a full analysis of a PE or ZIP; not written.", file=sys.stderr)
        return _EXIT[v["light"]]
    st = pipeline.analyze(hashlib.sha256(data).hexdigest()[:32], name, kind, data)
    rep = report.build_report({"filename": name}, st)
    ex = rep["sections"]["10_plain_explanation"]
    lamp = rep["sections"]["11_verdict_light"]
    if as_json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        pct = lamp["malware_score_percent"]
        print(f"{_DOT[lamp['light']]}  " + ex["summary_" + lang] + (f"  [{pct}%]" if pct is not None else ""))
        for r in ex["reasons_" + lang]:
            print(" -", r)
        print(ex["what_to_do_" + lang])
        print(ex["caution_" + lang])
    if stix_out:
        with open(stix_out, "w", encoding="utf-8") as f:
            json.dump(stix_export.build(st), f, indent=2, ensure_ascii=False)
    return _EXIT[lamp["light"]]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="mamzo", description="Static malware triage. The file is never run.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan one file")
    s.add_argument("file")
    s.add_argument("--lang", choices=("en", "ar"), default="en")
    s.add_argument("--json", action="store_true", help="print the full report as JSON")
    s.add_argument("--stix", metavar="OUT", help="also write a STIX 2.1 bundle")
    a = ap.parse_args(argv)
    return _scan(a.file, a.lang, a.json, a.stix)


if __name__ == "__main__":
    sys.exit(main())
