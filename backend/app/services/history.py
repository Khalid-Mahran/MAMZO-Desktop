"""Local history and similarity. Compares a finished analysis with the ones this app saw before.

Honest scope: "seen before" means seen in THIS app's database only. A match is a reason to look
closer (same file, shared component, same import structure, shared network indicator). It is not
proof that two files belong to the same attack, and no probability is computed.
"""
import json
import re
import time
import uuid
from pathlib import Path

from sqlalchemy.orm import Session

from app.models.fingerprint import Fingerprint
from app.models.investigation import Investigation
from app.services import app_settings
from app.services.static_analysis.strings_iocs import says_nothing

MIN_JACCARD = 0.6
MIN_IMPORTS = 5  # tiny import sets are too common to say anything


def _import_set(result: dict) -> list[str]:
    out = set()
    for entry in result.get("imports") or []:
        dll = (entry.get("dll") or "").lower()
        for fn in entry.get("functions") or []:
            out.add(f"{dll}.{fn.lower()}")
    return sorted(out)


def build(result: dict, imphash: str | None) -> dict:
    if result.get("made_with"):  # every Go, .NET or NSIS program of one version has the same import table
        imphash, result = None, {**result, "imports": [i for i in result.get("imports") or [] if i.get("managed")]}
    nodes = result.get("graph", {}).get("nodes", [])
    return {
        "sha256": result["triage"]["hashes"]["sha256"],
        "imphash": imphash,
        "imports": _import_set(result),
        "node_hashes": sorted({n["id"] for n in nodes if n["kind"] in ("pe", "elf", "zip", "file", "other") and len(n["id"]) == 64}),
        "network": sorted({n["label"] for n in nodes if n["kind"] in ("url", "ip")}),
    }


def save(db: Session, analysis_id: uuid.UUID, fp: dict) -> None:
    if not app_settings.history_enabled():
        return  # switch is off: nothing is remembered
    row = db.get(Fingerprint, analysis_id)
    payload = json.dumps({k: fp[k] for k in ("imports", "node_hashes", "network")})
    if row is None:
        db.add(Fingerprint(analysis_id=analysis_id, sha256=fp["sha256"], imphash=fp["imphash"], data_json=payload))
    else:
        row.sha256, row.imphash, row.data_json = fp["sha256"], fp["imphash"], payload
    db.commit()


class InUse(Exception):
    """Windows does not delete a file that is open."""


def remove_files(stored_path: str) -> None:
    for end in ("", ".static.json", ".code.json", ".evidence.json", ".evidence.json.lock"):
        for i in range(10):
            try:
                Path(stored_path + end).unlink(missing_ok=True)
                break
            except PermissionError as err:
                if i == 9:
                    raise InUse() from err
                time.sleep(0.05)


def delete(db: Session, item: Investigation) -> None:
    """Remove one analysis with everything that belongs to it: the sample, the stored results, both database rows."""
    from app.services import zip_password

    remove_files(item.stored_path)
    zip_password.forget(item.id)
    db.query(Fingerprint).filter(Fingerprint.analysis_id == item.id).delete()
    db.delete(item)
    db.commit()


_RUNTIME = re.compile(r"^(?:msvcr|msvcp|vcruntime|ucrtbase|api-ms-win-|libgcc|libstdc|libwinpthread|python3)")
# What the start-up code of the compiler imports into every program.
_STARTUP = set("""queryperformancecounter getcurrentprocessid getcurrentthreadid getsystemtimeasfiletime gettickcount initializeslisthead rtlcapturecontext rtllookupfunctionentry rtlvirtualunwind
isdebuggerpresent unhandledexceptionfilter setunhandledexceptionfilter getcurrentprocess terminateprocess isprocessorfeaturepresent getmodulehandlea getmodulehandlew getstartupinfoa getstartupinfow
entercriticalsection leavecriticalsection initializecriticalsection initializecriticalsectionandspincount deletecriticalsection getlasterror setlasterror tlsalloc tlsgetvalue tlssetvalue tlsfree sleep virtualprotect virtualquery
getprocaddress loadlibrarya loadlibraryw loadlibraryexw freelibrary getcommandlinea getcommandlinew exitprocess getstdhandle heapalloc heapfree heaprealloc getprocessheap heapsize rtlunwind rtlunwindex raiseexception encodepointer decodepointer
multibytetowidechar widechartomultibyte getacp getoemcp getcpinfo isvalidcodepage getenvironmentstringsw freeenvironmentstringsw getstringtypew lcmapstringw getfiletype writefile getmodulefilenamew getmodulefilenamea
__libc_start_main __cxa_finalize __gmon_start__ _itm_deregistertmclonetable _itm_registertmclonetable __stack_chk_fail __errno_location""".split())


def _own(names) -> set:
    """The imports that the author chose, without those that the compiler adds to every program."""
    return {n for n in names if not _RUNTIME.match(n) and n.rsplit(".", 1)[-1] not in _STARTUP}


def _jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def compare(a: dict, b: dict) -> dict:
    """Reasons two fingerprints are related. Empty `reasons` means nothing in common that we track."""
    reasons = []
    if a["sha256"] == b["sha256"]:
        reasons.append({"kind": "identical_file", "detail": "Same SHA-256"})
    shared_nodes = sorted(set(a["node_hashes"]) & set(b["node_hashes"]) - {a["sha256"]})
    if shared_nodes:
        reasons.append({"kind": "shared_component", "detail": f"{len(shared_nodes)} file(s) with the same SHA-256 appear in both", "items": shared_nodes[:20]})
    if a["imphash"] and a["imphash"] == b["imphash"] and min(len(_own(a["imports"])), len(_own(b["imports"]))) >= MIN_IMPORTS:  # with few functions of its own, the hash is that of the compiler or the packer
        reasons.append({"kind": "same_imphash", "detail": f"Same import hash {a['imphash']}"})
    ia, ib = _own(a["imports"]), _own(b["imports"])
    if len(ia) >= MIN_IMPORTS and len(ib) >= MIN_IMPORTS:
        j = _jaccard(ia, ib)
        if j >= MIN_JACCARD:
            reasons.append({"kind": "similar_imports", "detail": f"Import overlap {j:.2f} (Jaccard, threshold {MIN_JACCARD})", "value": round(j, 3)})
    net = sorted(u for u in set(a["network"]) & set(b["network"]) if not says_nothing(u) and not u.startswith("127.") and u not in ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"))
    if net:
        reasons.append({"kind": "shared_network_indicator", "detail": f"{len(net)} URL/IP indicator(s) in both", "items": net[:20]})
    return {"reasons": reasons}


def _load(row: Fingerprint) -> dict:
    d = json.loads(row.data_json)
    return {"sha256": row.sha256, "imphash": row.imphash, **d}


def find_similar(db: Session, analysis_id: uuid.UUID, limit: int = 20) -> dict:
    if not app_settings.history_enabled():
        return {"available": False, "disabled": True, "matches": [], "note": "The comparison with earlier files is switched off."}
    me = db.get(Fingerprint, analysis_id)
    if me is None:
        return {"available": False, "matches": [], "note": "This analysis is not in the comparison memory. Open the file again to compare it."}
    mine = _load(me)
    names = {i.id: i for i in db.query(Investigation).all()}
    matches = []
    for row in db.query(Fingerprint).filter(Fingerprint.analysis_id != analysis_id).all():
        res = compare(mine, _load(row))
        if res["reasons"]:
            inv = names.get(row.analysis_id)
            matches.append({
                "analysis_id": str(row.analysis_id),
                "filename": inv.filename if inv else None,
                "analyzed_at": inv.created_at.isoformat() if inv else None,
                "reasons": res["reasons"],
            })
    matches.sort(key=lambda m: -len(m["reasons"]))
    return {
        "available": True,
        "history_size": db.query(Fingerprint).count() - 1,
        "matches": matches[:limit],
        "note": "Compared only with analyses saved on this computer. A match is a lead, not proof of the same attack.",
    }
