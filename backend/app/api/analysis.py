"""GET /api/analysis/{analysis_id}/results and GET /api/reports/{analysis_id} (static analysis only)."""
import uuid

import zipfile

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import Investigation
from app.schemas.static_analysis import Graph, StaticResultOut, YaraOut
from app.services.analysis_runner import AnalysisError, _open_sample, get_or_run
from app.services.static_analysis import report as report_mod
from app.services.static_analysis import report_docx
from app.services.static_analysis import ecosystem, rules
from app.services.static_analysis.disasm import disassemble_entry
from app.services.static_analysis.deadline import AnalysisTimeout
from app.services.static_analysis.pipeline import _redact_tree, analyze_artifact
from app.services.static_analysis.strings_iocs import extract_strings, find_iocs
from app.services import zip_password
from app.services.static_analysis.zipio import open_zip

router = APIRouter()


def _result_for(db: Session, analysis_id: uuid.UUID) -> tuple[Investigation, dict]:
    item = db.get(Investigation, analysis_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    try:
        return item, get_or_run(db, item)
    except AnalysisError as err:
        raise HTTPException(status_code=err.status_code, detail=err.detail)


@router.get("/analysis/{analysis_id}/results", response_model=StaticResultOut)
def get_results(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    return _result_for(db, analysis_id)[1]


@router.get("/analysis/{analysis_id}/graph", response_model=Graph)
def get_graph(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    return _result_for(db, analysis_id)[1]["graph"]


@router.get("/analysis/{analysis_id}/mitre")
def get_mitre(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    res = _result_for(db, analysis_id)[1]
    return {"techniques": res["mitre"], "heuristics": res["heuristics"], "risk": res["risk"]}


@router.get("/analysis/{analysis_id}/yara", response_model=YaraOut)
def get_yara(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    return _result_for(db, analysis_id)[1]["yara"]


@router.get("/analysis/{analysis_id}/stix")
def get_stix(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    from app.services.static_analysis import stix_export

    return stix_export.build(_result_for(db, analysis_id)[1])


@router.get("/reports/experiment")
def experiment_report(ids: str, title: str = "Static analysis experiment", db: Session = Depends(get_db)):
    """One Word document for several already-analyzed samples (lab write-up)."""
    try:
        wanted = [uuid.UUID(x) for x in ids.split(",") if x.strip()]
    except ValueError:
        raise HTTPException(status_code=400, detail="ids must be a comma-separated list of analysis ids")
    if not 1 <= len(wanted) <= 100:
        raise HTTPException(status_code=400, detail="give between 1 and 100 analysis ids")
    from app.services.evidence import store

    items, ran = [], []
    for a in wanted:
        item, result = _result_for(db, a)
        items.append((item.filename, result))
        if store.load(item):
            ran.append(item.filename)
    body = report_docx.build_experiment(items, title[:120], tuple(ran))
    return Response(body, media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    headers={"Content-Disposition": 'attachment; filename="mamzo_experiment.docx"'})


@router.get("/reports/{analysis_id}")
def get_report(analysis_id: uuid.UUID, format: str = "json", db: Session = Depends(get_db)):
    if format not in ("json", "markdown", "docx"):
        raise HTTPException(status_code=400, detail="format must be 'json', 'markdown' or 'docx'")
    item, result = _result_for(db, analysis_id)
    from app.services.evidence import correlate, store

    ev = store.load(item)
    from app.api.evidence import cached_code
    from app.services import behavior

    b = behavior.build(result, ev, cached_code(item))
    rep = report_mod.build_report({"filename": item.filename}, result, {"items": ev, "links": correlate.correlate(result, ev)} if ev else None, {**b, "actions": behavior.action_list(b)})
    if format == "docx":
        body = report_docx.build(item.filename, result, rep)
        name = f"mamzo_report_{result['triage']['hashes']['sha256'][:12]}.docx"
        return Response(body, media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})
    if format == "markdown":
        return PlainTextResponse(report_mod.to_markdown(rep), media_type="text/markdown")
    return rep


@router.get("/analysis/{analysis_id}/disasm")
def get_disasm(analysis_id: uuid.UUID, member: str | None = None, db: Session = Depends(get_db)):
    item = db.get(Investigation, analysis_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    try:
        with _open_sample(item.stored_path) as data:
            if member:
                try:
                    z = open_zip(data)
                except (zipfile.BadZipFile, NotImplementedError, ValueError):
                    raise HTTPException(status_code=400, detail="Not a ZIP archive")
                with z:
                    try:
                        info = z.getinfo(member)
                    except KeyError:
                        raise HTTPException(status_code=404, detail="Member not found in archive")
                    if info.file_size > 50 * 1024 * 1024:
                        raise HTTPException(status_code=413, detail="Member too large")
                    pw = zip_password.get_password(analysis_id)
                    try:
                        data = z.read(info, pwd=pw if info.flag_bits & 0x1 else None)
                    except ecosystem.MEMBER_ERRORS:
                        raise HTTPException(status_code=422, detail="This member is damaged, encrypted or uses an unsupported compression")
            try:
                return disassemble_entry(data)
            except Exception:
                raise HTTPException(status_code=422, detail="Not a valid PE file")
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Sample file not found in quarantine")


@router.get("/analysis/{analysis_id}/node/{sha256}")
def get_node(analysis_id: uuid.UUID, sha256: str, db: Session = Depends(get_db)):
    """Details of one graph node, computed from the stored sample. Nothing is executed."""
    item, result = _result_for(db, analysis_id)
    node = next((n for n in result["graph"]["nodes"] if n["id"] == sha256), None)
    if node is None:
        raise HTTPException(status_code=404, detail="No such node in this graph")
    out = {"id": node["id"], "label": node["label"], "kind": node["kind"], "size_bytes": node.get("size_bytes"),
           "level": node.get("level"), "rules": node.get("rules")}
    if node["kind"] in ("url", "ip"):
        return _redact_tree(out)
    try:
        with _open_sample(item.stored_path) as data:
            blob = data if sha256 == result["triage"]["hashes"]["sha256"] else ecosystem.find_member(data, sha256, password=zip_password.get_password(analysis_id))
            if blob is None:
                raise HTTPException(status_code=404, detail="Could not extract this file from the archive")
            return _redact_tree(_node_details(out, node, sha256, blob))
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Sample file not found in quarantine")
    except AnalysisTimeout:
        raise HTTPException(status_code=504, detail="Analysis time limit reached")


def _node_details(out: dict, node: dict, sha256: str, blob) -> dict:
    if node["kind"] != "pe":
        out["iocs"] = find_iocs(extract_strings(blob, 5, 100_000, whole=True))
        return out
    from app.services import analysis_runner
    from app.services.static_analysis import deadline

    deadline.start(analysis_runner.TIME_LIMIT)
    res = analyze_artifact(sha256, node["label"], "pe", blob)
    ev = {"node_id": sha256, "name": node["label"], "sha256": sha256, "import_indicators": res["import_indicators"],
          "import_names": sorted({f for e in res.get("imports", []) for f in e["functions"]}),
          "signature_integrity": (((res.get("structure") or {}).get("signature") or {}).get("verification") or {}).get("integrity"),
          "packing_indicators": res["packing"]["indicators"], "iocs": res["iocs"]}
    hits = rules.evaluate([ev])
    out.update({"heuristics": hits["heuristics"], "mitre": hits["mitre"], "import_indicators": res["import_indicators"],
                "packing": res["packing"], "iocs": res["iocs"], "structure": res["structure"]})
    try:
        out["disasm"] = disassemble_entry(blob)
    except Exception:
        out["disasm"] = {"supported": False, "reason": "Could not disassemble this file", "instructions": [], "calls": []}
    return out
