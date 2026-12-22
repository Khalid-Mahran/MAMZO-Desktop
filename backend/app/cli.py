"""Command line: python -m app.cli scan FILE [--json] [--stix OUT.json]

Static only: the file is read as bytes, never run. `evidence` reads recordings made elsewhere. Exit code of scan: 0 = green (this does not mean safe), 1 = amber, 2 = red, 3 = no verdict, 64 = bad input.
"""
import argparse
import hashlib
import json
import os
import sys

from app.services import validation
from app.services.static_analysis import documents, explain, inspector, pipeline, report, stix_export

from app.version import VERSION

_EXIT = {"green": 0, "amber": 1, "red": 2, "grey": 3}
_DOT = {"red": "RED", "amber": "AMBER", "green": "GREEN", "grey": "GREY"}


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # the usual code 2 would read as "red"
        self.print_usage(sys.stderr)
        self.exit(64, f"{self.prog}: {message}\n")


def _scan(path: str, as_json: bool, stix_out: str | None) -> int:
    try:
        with open(path, "rb") as f:
            data = f.read(inspector.MAX_BYTES + 1)
    except OSError as e:
        print(f"cannot read {path}: {e.strerror}", file=sys.stderr)
        return 64
    if len(data) > inspector.MAX_BYTES:
        print("file is larger than 200 MB", file=sys.stderr)
        return 64
    if not data:
        print(f"{path} is empty", file=sys.stderr)
        return 64
    name = validation.sanitize_filename(path.replace("\\", "/").split("/")[-1])
    try:
        if data[:2] == b"PK" and documents.OFFICE_NAME.search(name):
            raise validation.ValidationError(415, "a document")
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
            ans = res.get("answer")
            for f in ans["findings"] if ans else []:
                print(f" - [{f['level']}] {f['where']}: {f['text']}")
            for u in ans["unread"] if ans else []:
                print(f" ! NOT checked: {u['where']}: {u['why']}")
            if ans:
                print(ans["label"] + ": " + ans["why"])
                for d in ans["do"]:
                    print("   ", d)
            print(v["basis"])
            print(v["caution"])
        if stix_out:
            print("STIX export needs a full analysis of a PE, ELF or ZIP; not written.", file=sys.stderr)
        return {"block": 2, "check": 1}.get((res.get("answer") or {}).get("step"), _EXIT[v["light"]]) if v["light"] == "grey" else _EXIT[v["light"]]
    st = pipeline.analyze(hashlib.sha256(data).hexdigest()[:32], name, kind, data)
    rep = report.build_report({"filename": name}, st)
    ex = rep["sections"]["10_plain_explanation"]
    lamp = rep["sections"]["11_verdict_light"]
    if as_json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        pct = lamp["malware_score_percent"]
        print(f"{_DOT[lamp['light']]}  " + ex["summary"] + (f"  [{pct}%]" if pct is not None else ""))
        for r in ex["reasons"]:
            print(" -", r)
        for t in st["graph"]["truncated"][:20]:
            print(f" ! NOT checked ({t['reason']}): {t['detail']}")
        if lamp["light"] == "grey":
            print(lamp["meaning"])
        print(ex["what_to_do"])
        print(ex["caution"])
    if stix_out:
        try:
            with open(stix_out, "w", encoding="utf-8") as f:
                json.dump(stix_export.build(st), f, indent=2, ensure_ascii=False)
        except OSError as e:
            print(f"cannot write {stix_out}: {e.strerror}", file=sys.stderr)
            return 64
    return _EXIT[lamp["light"]]


def _link(a) -> int:
    from app.services import links

    try:
        res = links.judge(a.url, a.look)
    except links.LinkError as err:
        print(err, file=sys.stderr)
        return 64
    if a.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"{res['label']}: {res['why']}")
        print(f"belongs to: {res['belongs_to']}" + ("" if res["asked_site"] else "   (only the address was read; --look asks the site)"))
        for f in res["findings"]:
            print(f" - [{f['level']}] {f['text']}")
        for w in res["way"]:
            print(f"   {w['status'] or 'no answer'}  {w['url']}")
        for k, v in res["page"].items():
            print(f"   {k}: {v}")
    return {"block": 2, "check": 1, "quiet": 0}[res["step"]]


def _selftest(files) -> int:
    from app.services import selftest

    own = []
    for path in files:
        try:
            with open(path, "rb") as f:
                data = f.read(inspector.MAX_BYTES + 1)
        except OSError as e:
            print(f"cannot read {path}: {e.strerror}", file=sys.stderr)
            return 64
        if len(data) > inspector.MAX_BYTES:
            print(f"{path} is larger than 200 MB", file=sys.stderr)
            return 64
        own.append((validation.sanitize_filename(path), data))
    return selftest.run(own)


def _evidence(a) -> int:
    import mmap

    from app.services import evidence
    from app.services.evidence import correlate
    from app.services.static_analysis.deadline import AnalysisTimeout

    opts = {"process": a.process, "pid": a.pid, "date": a.date, "utc_offset": a.utc_offset, "marker": a.marker}
    st, items = None, []
    try:
        if a.sample:
            with open(a.sample, "rb") as f:
                data = f.read(inspector.MAX_BYTES + 1)
            if len(data) > inspector.MAX_BYTES:
                raise evidence.EvidenceError("the sample is larger than 200 MB")
            name = validation.sanitize_filename(a.sample)
            st = pipeline.analyze(hashlib.sha256(data).hexdigest()[:32], name, validation.detect_file_type(data[:8]), data)
        for path in a.files:
            with open(path, "rb") as f:
                if not f.seek(0, 2):
                    raise evidence.EvidenceError(f"{path} is empty")
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    items.append(evidence.analyze(validation.sanitize_filename(path), mm, opts, sample=data if a.sample and st["detected_type"] != "zip" else None))
    except OSError as err:
        print(f"cannot read {err.filename}: {err.strerror}", file=sys.stderr)
        return 64
    except validation.ValidationError as err:
        print(f"sample: {err.detail}", file=sys.stderr)
        return 64
    except (evidence.EvidenceError, AnalysisTimeout) as err:
        print(str(err), file=sys.stderr)
        return 64
    ev = {"items": items, "links": correlate.correlate(st, items)}
    if a.json:
        print(json.dumps(ev, indent=2, ensure_ascii=False))
    else:
        print("\n".join(report._evidence_md(report._evidence(ev))))
    return 0


def main(argv=None) -> int:
    ap = _Parser(prog="mamzo", description="Static malware triage. This command reads the file and does not run it.")
    ap.add_argument("--version", action="version", version=f"MAMZO {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan one file")
    s.add_argument("file")
    s.add_argument("--json", action="store_true", help="print the full report as JSON")
    s.add_argument("--stix", metavar="OUT", help="also write a STIX 2.1 bundle")
    e = sub.add_parser("evidence", help="read recorded evidence (capture, Procmon CSV, process dump, findings text) and compare it with a sample")
    e.add_argument("files", nargs="+")
    e.add_argument("--sample", help="the PE, ELF or ZIP the evidence belongs to")
    e.add_argument("--process", default="", help="process name in the trace, for example sample.exe")
    e.add_argument("--pid", type=int)
    e.add_argument("--date", default="", help="capture date of the trace, YYYY-MM-DD")
    e.add_argument("--utc-offset", type=float, help="time zone of the recording machine, for example 2")
    e.add_argument("--marker", default="", help="exact text to look for in the dump")
    e.add_argument("--json", action="store_true")
    k = sub.add_parser("link", help="check a web address; the site is asked only with --look")
    k.add_argument("url")
    k.add_argument("--look", action="store_true", help="ask the site for the page from this computer and follow its redirects")
    k.add_argument("--json", action="store_true")
    t = sub.add_parser("selftest", help="check MAMZO from end to end with small harmless files; nothing is run")
    t.add_argument("files", nargs="*", help="own files to check as well, for example a clean and a malicious sample; they are only read")
    a = ap.parse_args(argv)
    if a.cmd == "link":
        return _link(a)
    if a.cmd == "selftest":
        return _selftest(a.files)
    if a.cmd == "evidence":
        return _evidence(a)
    return _scan(a.file, a.json, a.stix)


def entry(argv=None) -> int:
    """main() for a real console: never the exit code 1 of a crash, which would read as "amber"."""
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        code = main(argv)
        sys.stdout.flush()
        return code
    except BrokenPipeError:  # `| head` closed the pipe
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        return 64
    except Exception as e:  # noqa: BLE001
        print(f"the scan failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 64


if __name__ == "__main__":
    sys.exit(entry())
