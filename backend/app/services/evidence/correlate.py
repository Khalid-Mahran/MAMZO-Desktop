"""Values that appear in more than one place: the sample itself, the capture, the trace, the dump. Exact matches only, each side with its reference."""
import ntpath
from urllib.parse import urlsplit

from app.services.evidence import pcap


_WEAK = ("NO ANSWER", "REFUSED", "only attempts", "DNS lookup")


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _split(ep: str):
    host, _, port = ep.rpartition(":")
    return host.strip("[]").lower(), port


def correlate(static: dict | None, items: list[dict]) -> list[dict]:
    """`static` is the analysis result (or None). Returns [{kind, value, seen: [{where, ref}], meaning}]."""
    net: dict = {}  # host or ip -> {where: ref}
    exact: dict = {}

    def put(box, value, where, ref, better=False):
        """The first place stays, but a connection that was answered is worth more than a try or a name lookup."""
        if value:
            have = box.setdefault(value, {})
            if where not in have or better and any(x in have[where] for x in _WEAK):
                have[where] = ref

    iocs = (static or {}).get("iocs") or {}
    for u in iocs.get("urls", []):
        put(net, _host(u), "sample", "string in the file")
        put(exact, u, "sample", "string in the file")
    for name in iocs.get("hosts", []):
        put(net, name, "sample", "string in the file")
    for ip in iocs.get("ipv4", []):
        put(net, ip, "sample", "string in the file")
    pids, out, names = {}, [], {}
    for e in items:
        f, w, tag = e["findings"], e["kind"], e["name"]
        if w == "pcap":
            for r in f["http"]:
                host = _split(r["host"])[0] if ":" in r["host"] else r["host"].lower()
                put(net, host, w, f"{tag}: HTTP request in frame {r['request_frame']}")
                put(net, _split(r["server"])[0], w, f"{tag}: HTTP request in frame {r['request_frame']}")
                if r["host"]:
                    put(exact, r["url"], w, f"{tag}: frame {r['request_frame']}")
            for r in f["tls"]:
                put(net, r["server_name"].lower(), w, f"{tag}: TLS server name in connection {r['stream']}")
                put(net, _split(r["server"])[0], w, f"{tag}: TLS connection {r['stream']}")
            for r in f["dns"]:
                put(net, r["name"].lower(), w, f"{tag}: DNS lookup in frame {r['first_frame']}")
                for a in r["answers"]:
                    names.setdefault(a, set()).add(r["name"].lower())
            for r in f["conversations"]:
                if pcap.to_everybody(r["server"]):
                    continue
                put(net, r["server"], w, f"{tag}: {r['connections']} {r.get('proto', 'TCP')} connection(s) to port {r['port']}" + ("" if r.get("answered", True) else ", REFUSED" if r.get("refused") else ", NO ANSWER"), better=r.get("answered", True))
        elif w == "trace":
            for r in f["remote_endpoints"]:
                put(net, _split(r["remote"])[0], w, f"{tag}: record {r['first_record']}" + (", only attempts" if r.get("only_attempts") else ""), better=not r.get("only_attempts"))
            for p in f["pids"]:
                pids.setdefault(int(p) if p.isdecimal() and len(p) < 11 else p, {})[w] = f"{tag}: {f['pids'][p]} events"
        elif w == "dump":
            for r in f["urls"]:
                put(net, _host(r["value"]), w, f"{tag}: address {r['address']}")
                put(exact, r["value"], w, f"{tag}: address {r['address']}")
            for r in f["ips"]:
                put(net, r["value"].split(":")[0], w, f"{tag}: address {r['address']}")
            if f["pid"]:
                pids.setdefault(f["pid"], {})[w] = f"{tag}: process {ntpath.basename(f['main_module'] or '') or 'unnamed'}"
        elif w in ("sandbox", "strace", "speakeasy"):
            for r in f["indicators"]:
                v, ref = r["value"], f"{tag}: " + ("used by the program" if r["seen"] == "used" else "text in its memory") + (f" ({r['ref']})" if r.get("ref") else "")
                put(net, _host(v) if "://" in v else v.lower() if r["type"] in ("host", "ip") else "", w, ref)
                if r["type"] == "url":
                    put(exact, v, w, ref)
        elif w == "memtext":
            for r in f["records"]:
                v = (r.get("process_id") or {}).get("value", "")
                if v.isdecimal():
                    pids.setdefault(int(v), {})[w] = f"{tag}: line {r['process_id']['line']}"
    for a, name in ((a, x) for a, all_names in names.items() for x in sorted(all_names)):  # the capture shows which address the name got, and whether that address answered
        got = net.get(a, {}).get("pcap", "")
        if got and "NO ANSWER" not in got and "REFUSED" not in got and "DNS lookup" in net.get(name, {}).get("pcap", ""):
            net[name]["pcap"] = f"{net[name]['pcap'].replace('DNS lookup', 'name lookup')}, which gave {a}; then {got}"
    for box, kind, meaning in ((exact, "same_url", "The same full address appears in both places."),
                               (net, "same_host", "The same host or address appears in both places.")):
        for v, where in box.items():
            if len(where) > 1:
                refused = "REFUSED" in where.get("pcap", "")
                tried = refused or "NO ANSWER" in where.get("pcap", "") or "only attempts" in where.get("trace", "")
                observed = [a for a in ("pcap", "trace") if a in where and not any(x in where[a] for x in _WEAK)]
                asked = "DNS lookup" in where.get("pcap", "")
                out.append({"kind": kind, "value": v, "seen": [{"where": a, "ref": b} for a, b in where.items()],
                            "meaning": meaning + (" It was contacted during the recording." if observed and {"sample", "dump", "sandbox", "strace", "speakeasy"} & set(where) else " Its name was looked up during the recording; no connection to it by name was seen." if asked and not observed else " A connection was tried during the recording, " + ("but it was refused." if refused else "but there was no answer.") if tried and not observed else "")})
    for p, where in pids.items():
        if len(where) > 1:
            out.append({"kind": "same_pid", "value": str(p), "seen": [{"where": a, "ref": b} for a, b in where.items()],
                        "meaning": "The same process number. Windows reuses numbers, so check that the recordings are from one run."})
    struct = (static or {}).get("structure") or {}
    ts, raw = struct.get("timestamp_utc"), struct.get("timestamp_raw")
    name = ((static or {}).get("filename") or "").lower()
    for e in items:
        if e["kind"] != "dump" or not name:
            continue
        for m in e["findings"]["modules"]:
            if ntpath.basename(m["path"]).lower() == name:
                same = raw is not None and raw == m["timestamp"]
                out.append({"kind": "same_program", "value": ntpath.basename(m["path"]),
                            "seen": [{"where": "sample", "ref": f"build time {ts or 'unknown'}"}, {"where": "dump", "ref": f"{e['name']}: module at {m['base']}"}],
                            "meaning": "Same name and same build time as the loaded module." if same else "Same name, but the build time is different or unknown: it may be another version."})
    order = {"same_program": 0, "same_url": 1, "same_host": 2, "same_pid": 3}
    out.sort(key=lambda x: (order[x["kind"]], -len(x["seen"]), x["value"]))
    return out[:200]

