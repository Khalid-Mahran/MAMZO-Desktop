"""Recorded evidence of an analysis (add, list, remove), the sandbox, and the view that puts all of it together."""
import contextlib
import json
import mmap
import os
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.analysis import _result_for
from app.core.database import get_db
from app.models.investigation import Investigation
from app.services import behavior, evidence
from app.services.analysis_runner import GONE, _open_sample, still_there, write_private
from app.services.dynamic import findings, sandbox
from app.services.evidence import EvidenceError, correlate, store
from app.services.static_analysis import codemap, deadline, elf_parse, reference, yara_scan
from app.services.static_analysis.deadline import AnalysisTimeout
from app.services.static_analysis.pipeline import SCHEMA_VERSION, _redact_tree
from app.services.validation import ValidationError, sanitize_filename

router = APIRouter()


def _keep(db, item, result, found: dict) -> None:
    try:
        correlate.correlate(result, [found])  # what cannot be shown must not be stored: it could not be removed again
        store.check(found)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
        raise EvidenceError("This file holds values that could not be read.")
    store.add(item, found)
    if not still_there(db, item):
        raise HTTPException(status_code=404, detail="This analysis was deleted")


def _view(item, result) -> dict:
    items = store.load(item)
    return {"items": items, "links": correlate.correlate(result, items)}


@router.get("/analysis/{analysis_id}/evidence")
def list_evidence(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    return _view(*_result_for(db, analysis_id))


@router.post("/analysis/{analysis_id}/evidence", status_code=201)
def add_evidence(analysis_id: uuid.UUID, file: UploadFile = File(...), process: str = Form("", max_length=260), pid: int | None = Form(None, ge=0, le=2**32 - 1),
                 date: str = Form("", max_length=10), utc_offset: float | None = Form(None, ge=-14, le=14), marker: str = Form("", max_length=200),
                 db: Session = Depends(get_db)):
    item, result = _result_for(db, analysis_id)
    opts = {"process": process, "pid": pid, "date": date, "utc_offset": utc_offset, "marker": marker}
    f = file.file
    try:
        name = sanitize_filename(file.filename)
        f.seek(0, 2)
        size = f.tell()
        f.seek(0)
        if size > evidence.MAX_BYTES:
            raise HTTPException(status_code=413, detail=f"File is larger than {evidence.MAX_BYTES // (1024 * 1024)} MB")
        with _sample(item) as data:
            if size < 1024 * 1024:
                found = evidence.analyze(name, f.read(), opts, sample=data)
            else:
                f.rollover()
                f.flush()
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    found = evidence.analyze(name, mm, opts, sample=data)
        _keep(db, item, result, found)
    except ValidationError as err:
        raise HTTPException(status_code=err.status_code, detail=err.detail)
    except EvidenceError as err:
        raise HTTPException(status_code=422, detail=str(err))
    except AnalysisTimeout:
        raise HTTPException(status_code=504, detail="Reading this file took too long and was stopped")
    return _view(item, result)


@router.delete("/analysis/{analysis_id}/evidence/{evidence_id}")
def remove_evidence(analysis_id: uuid.UUID, evidence_id: str, db: Session = Depends(get_db)):
    item, result = _result_for(db, analysis_id)
    if not store.remove(item, evidence_id):
        raise HTTPException(status_code=404, detail="No such evidence")
    return _view(item, result)


# ---- the sample itself, and results kept next to it ----
@contextlib.contextmanager
def _sample(item: Investigation):
    """The bytes of a program. None for a ZIP: a member is compressed, so searching the container would prove nothing."""
    if item.detected_type not in ("pe", "elf"):
        yield None
        return
    try:
        with _open_sample(item.stored_path) as data:
            yield data
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=GONE)


def _code_path(item) -> Path:
    return Path(item.stored_path + ".code.json")


def cached_code(item) -> dict | None:
    try:
        got = json.loads(_code_path(item).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return got["map"] if isinstance(got, dict) and got.get("schema") == SCHEMA_VERSION and isinstance(got.get("map"), dict) and "supported" in got["map"] else None


def _code(item) -> dict:
    got = cached_code(item)
    if got is None:
        with _sample(item) as data:
            if data is None:
                return {"supported": False, "reason": "Open one program of the archive as its own file to map its code."}
            got = _redact_tree(codemap.build(data, item.detected_type))
        with contextlib.suppress(OSError):  # only a copy to save time: a full disk must not hide the result
            write_private(_code_path(item), {"schema": SCHEMA_VERSION, "map": got})
        if not Path(item.stored_path).exists():  # deleted while the map was being built
            _code_path(item).unlink(missing_ok=True)
    return got


@router.get("/analysis/{analysis_id}/code")
def get_code(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    item, _ = _result_for(db, analysis_id)
    return _code(item)


@router.get("/analysis/{analysis_id}/behavior")
def get_behavior(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    item, result = _result_for(db, analysis_id)
    b = behavior.build(result, store.load(item), _code(item))
    return {**b, "actions": behavior.action_list(b)}


@router.get("/analysis/{analysis_id}/iocs.csv")
def get_iocs(analysis_id: uuid.UUID, db: Session = Depends(get_db)):
    item, result = _result_for(db, analysis_id)
    return Response(behavior.to_csv(behavior.ioc_rows(result, store.load(item))), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="mamzo_iocs_{result["triage"]["hashes"]["sha256"][:12]}.csv"'})


# ---- sandbox ----
@router.get("/sandbox")
def sandbox_status():
    return sandbox.status()


@router.post("/sandbox/prepare", status_code=202)
def sandbox_prepare():
    st = sandbox.status()
    if not st["running"] and not st["can_start"]:
        raise HTTPException(status_code=409, detail=st["message"])
    return st if st["ready"] else sandbox.prepare()


@router.post("/analysis/{analysis_id}/sandbox", status_code=201)
def sandbox_run(analysis_id: uuid.UUID, seconds: int = Form(30, ge=5, le=120), confirm: bool = Form(False), isolated_vm: bool = Form(False), db: Session = Depends(get_db)):
    """Run the sample in the container. Only on an explicit request with confirm=true; nothing else in MAMZO starts a sample."""
    item, result = _result_for(db, analysis_id)
    if not confirm:
        raise HTTPException(status_code=400, detail="The run was not confirmed.")
    if item.detected_type not in ("pe", "elf"):
        raise HTTPException(status_code=422, detail="Only a single Windows or Linux program can run in the sandbox. Take the program out of the archive and open it as its own file.")
    mode = "trace"
    if item.detected_type == "pe":  # Wine really runs the program, so it needs the same wall as a Linux program; the emulator does not
        mode = "windows" if isolated_vm or sandbox.status().get("own_vm") else "emulate"
    try:
        with _sample(item) as data:
            if len(data) > sandbox.MAX_SAMPLE:
                raise sandbox.SandboxError("The sandbox takes files up to 100 MB.")
            if mode == "trace" and elf_parse.load(data)["machine"] not in (3, 62):
                raise sandbox.SandboxError("The sandbox runs Linux programs for Intel and AMD processors only. This one is made for another processor.")
            found = why = None
            try:
                answer = sandbox.run(mode, item.filename, bytes(data), seconds, isolated_vm)
                deadline.start(90)
                found = findings.from_guest(mode, answer)
            except sandbox.SandboxError as err:
                if mode != "windows" or not str(err).startswith("Sandbox: "):
                    raise
                why = str(err)
            if mode == "windows" and (found is None or found["how"] == "did not start"):  # better a simulated run than none
                try:
                    second = findings.from_guest("emulate", sandbox.run("emulate", item.filename, bytes(data), seconds))
                except sandbox.SandboxError as err:
                    if found is None or not str(err).startswith("Sandbox: "):
                        raise
                    second = None
                    if ".NET" in str(err):
                        found["notes"] = ["This is a .NET program. The sandbox cannot run .NET programs yet, so nothing is known about its behaviour. Run it in an isolated Windows VM, record it there, and add the recording in the Evidence tab."]
                if second and (found is None or second["events"]):
                    second["notes"].insert(0, "Wine could not run this program" + (f" ({why[9:]})" if why else "") + ", so the emulator was used.")
                    found = second
            findings.mark_hidden(found, data)
        _keep(db, item, result, {"kind": "sandbox", "kind_label": evidence.KINDS["sandbox"], "name": "sandbox", "sha256": item.sha256, "size_bytes": item.size_bytes, "findings": found})
    except sandbox.SandboxError as err:
        raise HTTPException(status_code=409, detail=f"{err} The behaviour of this file was not checked, which says nothing about whether it is safe.")
    except EvidenceError as err:
        raise HTTPException(status_code=422, detail=str(err))
    except AnalysisTimeout:
        raise HTTPException(status_code=504, detail="The program ran, but reading its recording took too long.")
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):  # the guest handled a hostile file: its answer is not trusted to be well formed
        raise HTTPException(status_code=502, detail="The answer of the sandbox could not be read.")
    return _view(item, result)


# ---- YARA and comparison ----
@router.post("/analysis/{analysis_id}/yara/scan")
def yara_scan_sample(analysis_id: uuid.UUID, rules: UploadFile | None = File(None), db: Session = Depends(get_db)):
    item, result = _result_for(db, analysis_id)
    text = None
    if rules is not None:
        raw = rules.file.read(yara_scan.MAX_RULES + 1)
        text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    try:
        with _open_sample(item.stored_path) as data:
            out = yara_scan.scan(data, text)
        gaps = []
        if result.get("detected_type") == "zip":
            gaps.append("The files inside the ZIP were NOT scanned: only the archive itself was. Analyse a file by itself to scan it.")
        if item.size_bytes > yara_scan.MAX_DATA:
            gaps.append("Only the first 256 MB of the file were scanned.")
        return {**out, "not_scanned": " ".join(gaps) or None}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=GONE)
    except yara_scan.YaraError as err:
        raise HTTPException(status_code=422, detail=str(err))


@router.post("/analysis/{analysis_id}/compare-original")
def compare_original(analysis_id: uuid.UUID, file: UploadFile = File(...), db: Session = Depends(get_db)):
    """What was changed against a trusted original. The original is read in memory and not kept."""
    from app.services.validation import detect_file_type

    item, _ = _result_for(db, analysis_id)
    limit = 200 * 1024 * 1024
    trusted = file.file.read(limit + 1)
    if len(trusted) > limit or item.size_bytes > limit:
        raise HTTPException(status_code=413, detail="Files up to 200 MB are compared.")
    try:
        kind = detect_file_type(trusted[:8])
    except ValidationError:
        kind = "other"
    try:
        with _open_sample(item.stored_path) as data:
            deadline.start(60)
            return _redact_tree(reference.compare(bytes(data), trusted, item.detected_type, kind))
    except AnalysisTimeout:
        raise HTTPException(status_code=504, detail="The comparison took too long and was stopped")
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=GONE)
