"""Ecosystem graph (paper phases 2 and 6): nested artifacts as a typed provenance DAG.

Safety rules:
  * Everything stays in memory. Nothing is written to disk, nothing is executed.
  * SHA-256 visited set: identical content is analyzed once, so loops cannot repeat.
  * Depth ceiling (max_depth) and node cap (max_nodes) bound the work: O(|V|+|E|).
  * Per-member and total byte budgets stop zip bombs. Encrypted members are skipped.
Risk propagation (gamma) is NOT implemented here: no per-node risk score exists yet.
"""
import lzma
import zipfile
import zlib
from collections import Counter, deque

from app.services.static_analysis import deadline, rules, triage
from app.services.static_analysis.zipio import open_zip
from app.services.static_analysis.pipeline import analyze_artifact
from app.services.static_analysis.sanitize import scrub
from app.services.static_analysis.strings_iocs import extract_strings, find_iocs

MAX_MEMBER_BYTES = 50 * 1024 * 1024
MAX_TOTAL_BYTES = 200 * 1024 * 1024
RESERVE = 30  # seconds kept to finish the result when an archive is too much work
MAX_BEACONS_PER_ARTIFACT = 20
# What zipfile raises for a damaged member: wrong CRC, broken deflate stream, unsupported compression, bad password flag.
MEMBER_ERRORS = (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error, EOFError, OSError, ValueError, OverflowError, lzma.LZMAError)


def _kind(data: bytes) -> str:
    fmt = triage.sniff_type(data)["format"]
    return {"PE": "pe", "ZIP": "zip", "ELF": "elf"}.get(fmt, "file")


def _summary(res: dict) -> dict:
    cats = Counter(i["category"] for i in res["import_indicators"])
    return {
        "bits": (res.get("structure") or {}).get("bits"),
        "import_categories": dict(cats),
        "packing_indicators": len(res["packing"]["indicators"]),
        "ioc_counts": {k: len(v) for k, v in res["iocs"].items()},
    }


def _would_cycle(adj: dict, source: str, target: str) -> bool:
    """True if adding source->target closes a loop (path target -> ... -> source exists)."""
    deadline.check()
    stack, seen = [target], set()
    while stack:
        cur = stack.pop()
        if cur == source:
            return True
        if cur in seen:
            continue
        seen.add(cur)
        stack.extend(adj.get(cur, []))
    return False


def build(root: dict, root_data: bytes, max_depth: int = 10, max_nodes: int = 500, password: bytes | None = None) -> dict:
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    edge_keys: set = set()
    adj: dict[str, list[str]] = {}
    evidence: list[dict] = []
    imports_by_node: dict[str, list[str]] = {}
    truncated: list[dict] = []
    unread = unread_locked = 0
    budget = {"bytes": 0}

    def add_edge(src: str, dst: str, typ: str) -> None:
        key = (src, dst, typ)
        if key not in edge_keys:
            edge_keys.add(key)
            edges.append({"source": src, "target": dst, "type": typ})
            adj.setdefault(src, []).append(dst)

    def note(reason: str, detail: str, files: int = 1) -> None:
        nonlocal unread, unread_locked
        unread += files  # counted without a limit; only the list is cut
        unread_locked += files if reason in ("encrypted_member", "wrong_password") else 0
        if len(truncated) < 50:
            truncated.append({"reason": reason, "detail": detail[:200]})

    def add_artifact_evidence(node_id: str, name: str, res: dict, is_pe: bool = True) -> None:
        evidence.append(
            {
                "node_id": node_id,
                "name": name,
                "sha256": res["triage"]["hashes"]["sha256"],
                "import_indicators": res["import_indicators"],
                "import_names": sorted({f for e in res.get("imports", []) for f in e["functions"]}),
                "packing_indicators": res["packing"]["indicators"],
                "signature_integrity": (((res.get("structure") or {}).get("signature") or {}).get("verification") or {}).get("integrity"),
                "iocs": res["iocs"],
                "iocs_not_in_file": (res.get("iocs_not_in_file") or []) + (res.get("open_end") or []),
                "is_pe": is_pe,
                "is_elf": bool(res.get("elf")),
            }
        )
        imports_by_node[node_id] = [i["dll"].lower() for i in res["imports"]]
        beacons = (res["iocs"]["urls"] + res["iocs"]["ipv4"])[:MAX_BEACONS_PER_ARTIFACT]
        for b in beacons:
            kind = "url" if "://" in b else "ip"
            bid = f"{kind}:{b[:200]}"
            if bid not in nodes:
                if len(nodes) >= max_nodes:
                    note("node_cap", f"max_nodes={max_nodes} reached; indicator {b[:60]} not added", 0)
                    continue
                nodes[bid] = {"id": bid, "label": b[:200], "kind": kind, "depth": None, "size_bytes": None, "summary": None}
            add_edge(node_id, bid, "NETWORK_BEACON_TO")

    root_sha = root["triage"]["hashes"]["sha256"]
    root_kind = _kind(root_data)
    nodes[root_sha] = {
        "id": root_sha,
        "label": root["filename"],
        "kind": root_kind,
        "depth": 0,
        "size_bytes": len(root_data),
        "summary": _summary(root) if root_kind in ("pe", "elf") else None,
    }
    if root_kind in ("pe", "elf"):
        add_artifact_evidence(root_sha, root["filename"], root, is_pe=root_kind == "pe")

    queue: deque = deque()
    if root_kind == "zip":
        queue.append((root_data, root_sha, 0))

    while queue:
        data, parent_id, depth = queue.popleft()
        if depth >= max_depth:
            note("depth_limit", f"container {nodes[parent_id]['label']} at depth {depth} not opened (max_depth={max_depth})")
            continue
        try:
            z = open_zip(data)
            infos = z.infolist()
        except (zipfile.BadZipFile, NotImplementedError, ValueError):
            note("unreadable_zip", nodes[parent_id]["label"])
            continue
        with z:
            place = 0
            try:
                with deadline.earlier(min(RESERVE, deadline.left() / 4)):
                    for place, info in enumerate(infos):
                        deadline.check()
                        if info.is_dir():
                            continue
                        label = f"{nodes[parent_id]['label']}!{scrub(info.filename)}"[:255]
                        encrypted = bool(info.flag_bits & 0x1)
                        if encrypted and info.compress_type == 99:
                            note("aes_encryption_not_supported", label)
                            continue
                        if encrypted and not password:
                            note("encrypted_member", label)
                            continue
                        if info.file_size > MAX_MEMBER_BYTES:
                            note("member_too_large", label)
                            continue
                        if budget["bytes"] + info.file_size > MAX_TOTAL_BYTES:
                            note("total_size_budget", f"stopped at {label}; {len(infos) - place} not read", len(infos) - place)
                            break
                        try:
                            with z.open(info, pwd=password if encrypted else None) as fh:
                                blob = fh.read(MAX_MEMBER_BYTES + 1)
                        except MEMBER_ERRORS as exc:  # one damaged member must not cancel the analysis of the others
                            wrong = encrypted and (isinstance(exc, RuntimeError) or "CRC" in str(exc))
                            note("wrong_password" if wrong else "unreadable_member", label)
                            continue
                        if len(blob) > MAX_MEMBER_BYTES:
                            note("member_too_large", label)
                            continue
                        budget["bytes"] += len(blob)
                        sha = triage.compute_hashes(blob)["sha256"]
                        if sha in nodes:  # visited set: same content seen again, link only
                            add_edge(sha, parent_id, "EXTRACTED_BY")
                            continue
                        if len(nodes) >= max_nodes:
                            note("node_cap", f"max_nodes={max_nodes} reached at {label}")
                            break
                        kind = _kind(blob)
                        node = {"id": sha, "label": label, "kind": kind, "depth": depth + 1, "size_bytes": len(blob), "summary": None}
                        nodes[sha] = node
                        add_edge(sha, parent_id, "EXTRACTED_BY")
                        if kind in ("pe", "elf"):
                            res = analyze_artifact(sha, label, kind, blob)
                            node["summary"] = _summary(res)
                            add_artifact_evidence(sha, label, res, is_pe=kind == "pe")
                        elif kind == "zip":
                            queue.append((blob, sha, depth + 1))
                        else:
                            strings = extract_strings(blob, 5, 100_000, whole=True)
                            iocs = find_iocs(strings)
                            if any(iocs.values()):
                                add_artifact_evidence(
                                    sha, label,
                                    {"triage": {"hashes": {"sha256": sha}}, "import_indicators": [], "packing": {"indicators": []},
                                     "iocs": iocs, "imports": []},
                                    is_pe=False,
                                )
            except deadline.AnalysisTimeout:  # the time is over: what was read until now is kept, and the rest is named
                if deadline.none():
                    raise
                note("time_limit", f"stopped in {nodes[parent_id]['label']}; {len(infos) - place} not read", len(infos) - place)
                for _, waiting, _ in queue:
                    note("time_limit", f"{nodes[waiting]['label']} was not opened")
                break

    # LOADED_BY: an artifact imports a DLL whose name matches another extracted artifact.
    by_base = {}
    for nid, n in nodes.items():
        if n["kind"] == "pe":
            by_base.setdefault(n["label"].rsplit("!", 1)[-1].rsplit("/", 1)[-1].lower(), nid)
    for importer, dlls in imports_by_node.items():
        for dll in set(dlls):
            target = by_base.get(dll)
            if target and target != importer and not _would_cycle(adj, target, importer):
                add_edge(target, importer, "LOADED_BY")

    # Per-file rule result, using the same named rules as the report. A level is only given to PE files that were
    # analyzed: "high" = a strong rule fired, "medium" = only weak rules fired, "low" = no rule fired (not proof of safety).
    for ev in evidence:
        node = nodes.get(ev["node_id"])
        if node is None or node["kind"] not in ("pe", "elf"):
            continue
        hits = rules.evaluate([ev])["heuristics"]
        strong = sum(1 for x in hits if x["strength"] == "strong")
        weak = sum(1 for x in hits if x["strength"] != "strong")
        node["rules"] = {"strong": strong, "weak": weak, "ids": [x["rule_id"] for x in hits]}
        node["level"] = "high" if strong else "medium" if weak else "low"

    return {
        "graph": {
            "nodes": list(nodes.values()),
            "edges": edges,
            "limits": {"max_depth": max_depth, "max_nodes": max_nodes, "max_member_bytes": MAX_MEMBER_BYTES,
                       "max_total_bytes": MAX_TOTAL_BYTES},
            "truncated": truncated,
            "unread": unread,
            "unread_locked": unread_locked,
            "risk_propagation": "not implemented: no per-node risk score yet",
        },
        "evidence": evidence,
    }


def find_member(source, target_sha256: str, max_depth: int = 10, password: bytes | None = None):
    """Return the bytes of the nested file with this SHA-256, or None. In memory only; same size and depth limits as build().

    `source` is a binary file object (or bytes) holding the top-level ZIP.
    """
    queue: deque = deque([(source, 0)])
    total = 0
    while queue:
        src, depth = queue.popleft()
        if depth >= max_depth:
            continue
        try:
            z = open_zip(src)
            infos = z.infolist()
        except (zipfile.BadZipFile, NotImplementedError, ValueError):
            continue
        with z:
            for info in infos:
                encrypted = bool(info.flag_bits & 0x1)
                if info.is_dir() or info.file_size > MAX_MEMBER_BYTES or (encrypted and (not password or info.compress_type == 99)):
                    continue
                if total + info.file_size > MAX_TOTAL_BYTES:
                    return None
                try:
                    with z.open(info, pwd=password if encrypted else None) as fh:
                        blob = fh.read(MAX_MEMBER_BYTES + 1)
                except MEMBER_ERRORS:
                    continue
                if len(blob) > MAX_MEMBER_BYTES:
                    continue
                total += len(blob)
                if triage.compute_hashes(blob)["sha256"] == target_sha256:
                    return blob
                if _kind(blob) == "zip":
                    queue.append((blob, depth + 1))
    return None
