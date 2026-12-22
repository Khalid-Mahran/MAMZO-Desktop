"""Recorded evidence: packet capture, Procmon CSV, process dump, findings text, and the links between them. All fixtures are built here."""
import io
import json
import random
import socket
import struct

import pytest

from tests.test_inspector import tiny_pe  # also sets the environment variables
from app import cli
from app.services import evidence
from app.services.evidence import correlate

T0 = 1_760_000_000


# ---- builders ----
def _eth(ip: bytes, vlan=False) -> bytes:
    t = b"\x86\xdd" if ip[0] >> 4 == 6 else b"\x08\x00"
    return b"\0" * 12 + (b"\x81\x00\x00\x05" if vlan else b"") + t + ip


def _ip4(src, dst, proto, body, frag=0) -> bytes:
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, frag, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst)) + body


def _ip6(src, dst, proto, body) -> bytes:
    return struct.pack(">IHBB", 6 << 28, len(body), proto, 64) + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + body


def _tcp(sp, dp, seq, flags, data=b"") -> bytes:
    return struct.pack(">HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, 0, 0x50, flags, 1000, 0, 0) + data


def pcap(packets, link=1, endian="<") -> bytes:
    out = struct.pack(endian + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    for i, p in enumerate(packets):
        t, d = p if isinstance(p, tuple) else (i * 0.25, p)
        out += struct.pack(endian + "IIII", T0 + int(t), int(t % 1 * 1e6), len(d), len(d)) + d
    return out


C, S = "10.0.0.5", "203.0.113.45"


def talk(req, resp, sp=50000, isn=1000, wrap=_eth):
    """Handshake, one request, one response."""
    a = lambda seq, fl, d=b"": wrap(_ip4(C, S, 6, _tcp(sp, 80, seq, fl, d)))
    b = lambda seq, fl, d=b"": wrap(_ip4(S, C, 6, _tcp(80, sp, seq, fl, d)))
    return [a(isn, 2), b(7000, 18), a(isn + 1, 16), a(isn + 1, 24, req), b(7001, 24, resp)]


REQ = b"POST /panel/gate.php HTTP/1.1\r\nHost: evil.example\r\nUser-Agent: Mozilla/4.08 (Test)\r\nContent-Length: 5\r\n\r\nhello"
RESP = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nno"


def dump(regions, pid=2948, modules=(), kind=9) -> bytes:
    """A minimal MDMP: misc info, module list, memory list."""
    base = 32 + 3 * 12
    misc = struct.pack("<IIIIII", 24, 3, pid, T0, 0, 0)
    names, mods = b"", struct.pack("<I", len(modules))
    mod_rva = base + len(misc)
    name_rva = mod_rva + 4 + 108 * len(modules)
    for mbase, size, stamp, name in modules:
        w = name.encode("utf-16-le")
        mods += struct.pack("<QIIII", mbase, size, 0, stamp, name_rva + len(names)) + b"\0" * 84
        names += struct.pack("<I", len(w)) + w + b"\0\0"
    mem_rva = name_rva + len(names)
    if kind == 9:
        data_rva = mem_rva + 16 + 16 * len(regions)
        mem = struct.pack("<QQ", len(regions), data_rva) + b"".join(struct.pack("<QQ", va, len(d)) for va, d in regions)
    else:
        data_rva = mem_rva + 4 + 16 * len(regions)
        mem, at = struct.pack("<I", len(regions)), data_rva
        for va, d in regions:
            mem += struct.pack("<QII", va, len(d), at)
            at += len(d)
    head = struct.pack("<4sIIIIIQ", b"MDMP", 0xA793, 3, 32, 0, T0 + 60, 2)
    dirs = struct.pack("<III", 15, len(misc), base) + struct.pack("<III", 4, len(mods), mod_rva) + struct.pack("<III", kind, len(mem), mem_rva)
    return head + dirs + misc + mods + names + mem + b"".join(d for _, d in regions)


def pe_header() -> bytes:
    h = bytearray(b"MZ" + b"\0" * 1022)
    struct.pack_into("<I", h, 60, 128)
    h[128:132] = b"PE\0\0"
    struct.pack_into("<HHI", h, 132, 0x14C, 3, 123456)
    h[152:154] = b"\x0b\x01"
    struct.pack_into("<I", h, 152 + 56, 0x9000)
    return bytes(h)


CSV = ('"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\r\n'
       '"11:59:58.1234567 PM","other.exe","4","ReadFile","C:\\x","SUCCESS",""\r\n'
       '"11:59:59.0000001 PM","Bad.exe","2,948","WriteFile","C:\\Users\\a\\m.txt","SUCCESS","Offset: 0, Length: 40"\r\n'
       '"12:00:01.5000000 AM","Bad.exe","2,948","RegSetValue","HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x","SUCCESS","Type: REG_SZ"\r\n'
       '"12:00:02.0000000 AM","Bad.exe","2,948","TCP Connect","PC:50000 -> 203.0.113.45:http","SUCCESS","Length: 0"\r\n').encode()

TXT = b"""[+] Searching memory by Yara rules.
[+] Detect malware by Yara rules.
[+]   Process Name      : rdsipmi.exeexe
[+]   Process ID        : 2976
[+]   Malware name      : Emotet
[+]   Base Address(VAD) : 0x330000
[+]   Size              : 0x11000
"""


def read(data, name="e", **o):
    return evidence.analyze(name, data, o)["findings"]


# ---- packet capture ----
def test_http_pair_with_frames_and_times():
    for raw in (pcap(talk(REQ, RESP)), pcap(talk(REQ, RESP), endian=">")):
        f = read(raw)
        r = f["http"][0]
        assert (r["method"], r["host"], r["url"], r["status"]) == ("POST", "evil.example", "http://evil.example/panel/gate.php", 404)
        assert (r["request_frame"], r["response_frame"], r["request_body_bytes"], r["response_body_bytes"], r["seconds"]) == (4, 5, 5, 2, 0.25)
        assert (r["client"], r["server"]) == ("10.0.0.5:50000", "203.0.113.45:80")


def test_out_of_order_retransmitted_and_wrapped_sequence_numbers():
    isn = 0xFFFFFFFF - 20  # the sequence number wraps inside the request
    p = talk(REQ, RESP, isn=isn)
    a = lambda off, d: _eth(_ip4(C, S, 6, _tcp(50000, 80, isn + 1 + off, 24, d)))
    parts = [a(40, REQ[40:]), a(0, REQ[:25]), a(0, REQ[:25]), a(20, REQ[20:40])]
    f = read(pcap(p[:3] + parts + p[4:]))
    assert f["http_total"] == 1 and f["http"][0]["request_body_bytes"] == 5 and f["http"][0]["status"] == 404


def test_missing_response_and_lost_packet_are_said():
    assert read(pcap(talk(REQ, RESP)[:4]))["http"][0]["status"] is None
    p = talk(REQ, RESP)
    lost = _eth(_ip4(C, S, 6, _tcp(50000, 80, 1001 + len(REQ) + 500, 24, REQ)))
    f = read(pcap(p + [lost]))
    assert f["http_total"] == 1 and any("missing packets" in n for n in f["notes"])


def test_keep_alive_head_interim_chunked_and_body_that_looks_like_http():
    reqs = b"HEAD /h HTTP/1.1\r\nHost: a\r\n\r\n" + b"POST /c HTTP/1.1\r\nHost: a\r\nContent-Length: 18\r\n\r\nGET / HTTP/1.1\r\n\r\n" + b"GET /last HTTP/1.1\r\nHost: a\r\n\r\n"
    resps = (b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n" + b"HTTP/1.1 100 Continue\r\n\r\n"
             + b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nHTTP/\r\n0\r\nT: 1\r\n\r\n" + b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n")
    f = read(pcap(talk(reqs, resps)))
    assert [(r["url"], r["status"], r["response_body_bytes"]) for r in f["http"]] == [("http://a/h", 200, 0), ("http://a/c", 201, 5), ("http://a/last", 302, 0)]


def test_link_types_vlan_ipv6_raw_and_fragments():
    assert read(pcap(talk(REQ, RESP, wrap=lambda ip: _eth(ip, vlan=True))))["http_total"] == 1
    assert read(pcap(talk(REQ, RESP, wrap=lambda ip: ip), link=101))["http_total"] == 1
    assert read(pcap(talk(REQ, RESP, wrap=lambda ip: b"\0" * 14 + b"\x08\0" + ip), link=113))["http_total"] == 1
    six = _eth(_ip6("2001:db8::1", "2001:db8::2", 6, _tcp(5000, 80, 1, 24, REQ)))
    f = read(pcap([six, _eth(_ip4(C, S, 17, b"x" * 30, frag=0x2000))]))
    assert f["http"][0]["server"] == "[2001:db8::2]:80" and any("fragmented" in n for n in f["notes"])


def test_dns_tls_name_and_regular_repeats():
    q = b"\x12\x34\x81\x80\0\1\0\1\0\0\0\0\4evil\7example\0\0\1\0\1"
    ans = b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(S)
    dns = _eth(_ip4("8.8.8.8", C, 17, struct.pack(">HHHH", 53, 4000, 8 + len(q + ans), 0) + q + ans))
    name = b"c2.example.net"
    ext = struct.pack(">HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    hello = b"\x03\x03" + b"r" * 32 + b"\0" + b"\0\2\x13\1" + b"\1\0" + struct.pack(">H", len(ext)) + ext
    rec = b"\x16\x03\x01" + struct.pack(">H", len(hello) + 4) + b"\1" + len(hello).to_bytes(3, "big") + hello
    pk = [(0, dns)]
    for i in range(6):
        pk.append((i * 64.0, _eth(_ip4(C, S, 6, _tcp(51000 + i, 443, 1, 2)))))
        pk.append((i * 64.0 + .1, _eth(_ip4(C, S, 6, _tcp(51000 + i, 443, 2, 24, rec)))))
    f = read(pcap(pk))
    assert f["dns"][0]["name"] == "evil.example" and f["dns"][0]["answers"] == [S]
    assert f["tls"][0]["server_name"] == "c2.example.net"
    rep = f["conversations"][0]["repeats"]
    assert rep["median_seconds"] == 64.0 and rep["regular"]


def test_secret_in_a_captured_url_is_hashed():
    tok = "bot123456789:" + "A" * 35
    f = read(pcap(talk(f"GET /{tok}/sendMessage HTTP/1.1\r\nHost: api.telegram.org\r\n\r\n".encode(), RESP)))
    assert "A" * 35 not in json.dumps(f) and "redacted" in f["http"][0]["url"]


# ---- trace ----
def test_trace_selects_the_process_and_keeps_record_numbers():
    f = read(CSV, process="bad.exe", date="2026-12-09", utc_offset=2.0)
    assert f["matched_events"] == 3 and f["pids"] == {"2948": 3} and f["records"] == 4
    w = f["events"]["file_writes"][0]
    assert w["record"] == 2 and w["time"] == "2026-12-09T21:59:59.0000001Z" and "Length: 40" in w["detail"]
    assert f["events"]["registry_writes"][0]["time"] == "2026-12-09T22:00:01.5000000Z"  # past midnight, next local day
    assert f["autostart_writes"][0]["record"] == 3 and f["remote_endpoints"][0]["remote"] == "203.0.113.45:http"


def test_trace_utf16_no_process_wrong_pid_and_bad_date():
    f = read(b"\xff\xfe" + CSV.decode().encode("utf-16-le"))
    assert f["matched_events"] == 0 and any("No process was chosen" in n for n in f["notes"]) and {"name": "Bad.exe", "pid": "2948", "events": 3} in f["processes"]
    assert any("No event matches" in n for n in read(CSV, process="bad.exe", pid=1)["notes"])
    with pytest.raises(evidence.EvidenceError):
        read(CSV, process="bad.exe", date="yesterday")


# ---- dump ----
@pytest.mark.parametrize("kind", (9, 5))
def test_dump_addresses_marker_urls_and_unlisted_image(kind):
    mark = "RUN-328ea1c8"
    r1 = b"\0" * 0x1DA8 + mark.encode() + b"\0" * 100
    r2 = b"\0" * 64 + "http://evil.example/panel/gate.php".encode("utf-16-le") + b"\0" * 9 + b"203.0.113.45:80" + b"\0" * 9
    d = dump([(0x4224000, r1), (0x500000, r2), (0x700000, pe_header()), (0x400000, pe_header())], modules=[(0x400000, 0x9000, 123456, "C:\\t\\bad.exe")], kind=kind)
    f = read(d, marker=mark, pid=2948)
    assert f["pid"] == 2948 and f["marker"]["hits"] == [{"address": "0x4225da8", "encoding": "ASCII/UTF-8"}]
    assert f["urls"] == [{"value": "http://evil.example/panel/gate.php", "address": "0x500040", "encoding": "UTF-16LE", "count": 1, "in_file": None}]
    assert f["ips"][0]["value"] == "203.0.113.45:80"
    assert [x["address"] for x in f["unlisted_images"]] == ["0x700000"]
    assert not any("MISMATCH" in n for n in f["notes"])


def test_dump_wrong_pid_absent_marker_and_text_across_two_regions():
    d = dump([(0x1000, b"xxhttp://evil.exa"), (0x900000, b"mple/a HELLO"), (0x20000, b"HEL"), (0x20003, b"LO-1")])
    f = read(d, pid=5, marker="HELLO-1")
    assert any("PID MISMATCH" in n for n in f["notes"])
    assert f["urls"][0]["value"] == "http://evil.exa"  # what follows in the file lives somewhere else in memory
    assert f["marker"]["found"] and f["marker"]["hits"][0]["address"] == "0x20000"
    assert not read(d, marker="NOT THERE")["marker"]["found"]


def test_dump_search_across_the_chunk_border():
    from app.services.evidence import minidump
    body = bytearray(minidump.CHUNK + 5000)
    probe = dump([(0x10000, bytes(body))])
    start = len(probe) - len(body)
    for delta in (-20, -1, 0):
        b = bytearray(body)
        at = minidump.CHUNK + delta
        b[at:at + 26] = b"http://evil.example/gate.p"
        f = read(dump([(0x10000, bytes(b))]))
        assert [(u["address"], u["count"]) for u in f["urls"]] == [(hex(0x10000 + at), 1)], (delta, start)


# ---- findings text ----
def test_findings_text_keeps_value_and_line():
    r = read(TXT)["records"]
    assert len(r) == 1 and r[0]["process_name"] == {"value": "rdsipmi.exeexe", "line": 3} and r[0]["base_address"]["line"] == 6 and r[0]["size_bytes"] == 69632
    two = read(TXT + TXT + b"[+] Process: other.exe Pid: 2976\n")
    assert len(two["records"]) == 2 and any("CONTRADICTION" in n for n in two["notes"])


# ---- links ----
def test_links_only_exact_matches_with_references():
    static = {"filename": "bad.exe", "iocs": {"urls": ["http://evil.example/panel/gate.php", "http://clean.example/"], "ipv4": []},
              "structure": {"timestamp_raw": 123456, "timestamp_utc": "1970-01-02T10:17:36+00:00"}}
    d = dump([(0x500000, b"\0http://evil.example/panel/gate.php\0")], modules=[(0x400000, 0x9000, 123456, "C:\\t\\bad.exe")])
    items = [evidence.analyze("c.pcap", pcap(talk(REQ, RESP)), {}), evidence.analyze("t.csv", CSV, {"process": "bad.exe"}), evidence.analyze("d.dmp", d, {})]
    links = {(x["kind"], x["value"]): {s["where"] for s in x["seen"]} for x in correlate.correlate(static, items)}
    assert links == {("same_url", "http://evil.example/panel/gate.php"): {"sample", "pcap", "dump"}, ("same_host", "evil.example"): {"sample", "pcap", "dump"},
                     ("same_host", "203.0.113.45"): {"pcap", "trace"}, ("same_pid", "2948"): {"trace", "dump"}, ("same_program", "bad.exe"): {"sample", "dump"}}


# ---- hostile input ----
def test_wrong_files_get_a_clear_answer():
    for raw, word in ((b"PML_abc", "CSV"), (b"PAGEDU64" + b"\0" * 99, "ProcDump"), (b"hello", "pcap"), (b"MDMP", "cut short"), (pcap([]), "no readable packets")):
        with pytest.raises(evidence.EvidenceError, match=word):
            read(raw)


def test_damaged_files_never_crash():
    rnd = random.Random(7)
    good = [pcap(talk(REQ, RESP)), CSV, dump([(0x1000, pe_header() + b"http://evil.example/x")], modules=[(0x400000, 9, 1, "a.exe")]), dump([(0x1000, pe_header())], kind=5), TXT]
    for g in good:
        for _ in range(250):
            b = bytearray(g)
            for _ in range(rnd.randint(1, 6)):
                b[rnd.randrange(4, len(b))] = rnd.choice((0, 255, rnd.randrange(256)))
            if rnd.random() < .4:
                b = b[:rnd.randrange(5, len(b))]
            try:
                read(bytes(b), process="bad.exe", marker="x")
            except evidence.EvidenceError:
                pass


# ---- API, report, CLI ----
@pytest.fixture
def client(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.core.config import settings
    from app.core.database import Base, get_db
    from app.main import app
    from app.models import fingerprint, investigation  # noqa: F401

    engine = create_engine(f"sqlite:///{tmp_path}/t.db", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    maker = sessionmaker(bind=engine)
    monkeypatch.setattr(settings, "quarantine_dir", str(tmp_path / "q"))

    def db_for_test():
        db = maker()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_for_test
    try:
        yield TestClient(app, base_url="http://127.0.0.1")
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_api_report_and_cli(client, tmp_path, capsys):
    aid = client.post("/api/files/upload", files={"file": ("bad.exe", tiny_pe())}).json()["analysis_id"]
    before = client.get(f"/api/reports/{aid}").json()["sections"]
    assert "9a_recorded_evidence" not in before
    url = f"/api/analysis/{aid}/evidence"
    raw = pcap(talk(REQ, RESP))
    assert client.post(url, files={"file": ("c.pcap", raw)}).status_code == 201
    client.post(url, files={"file": ("c.pcap", raw)})  # the same file twice is one entry
    big = CSV + b'"1:00:00 AM","x.exe","1","ReadFile","C:\\y","SUCCESS",""\r\n' * 20000  # goes through the memory-mapped path
    r = client.post(url, files={"file": ("t.csv", big)}, data={"process": "Bad.exe", "pid": "2948"})
    assert r.status_code == 201 and [i["kind"] for i in r.json()["items"]] == ["pcap", "trace"] and r.json()["links"][0]["value"] == S
    assert client.post(url, files={"file": ("x.bin", b"hello")}).status_code == 422
    rep = client.get(f"/api/reports/{aid}").json()["sections"]
    assert list(rep)[-1] == "11_verdict_light" and rep["11_verdict_light"] == before["11_verdict_light"]
    md = client.get(f"/api/reports/{aid}?format=markdown").text
    assert "9a. Recorded Evidence" in md and "hxxp://evil.example/panel/gate.php" in md and "http://evil" not in md
    from docx import Document
    doc = Document(io.BytesIO(client.get(f"/api/reports/{aid}?format=docx").content))
    assert any("Recorded evidence" in p.text for p in doc.paragraphs)
    eid = r.json()["items"][0]["id"]
    assert [i["kind"] for i in client.delete(f"{url}/{eid}").json()["items"]] == ["trace"]
    assert client.delete(f"{url}/{eid}").status_code == 404
    p, s = tmp_path / "c.pcap", tmp_path / "bad.exe"
    p.write_bytes(raw), s.write_bytes(tiny_pe())
    assert cli.main(["evidence", str(p), "--sample", str(s)]) == 0 and "404 in frame 5" in capsys.readouterr().out
    assert cli.main(["evidence", str(s)]) == 64


# ---- second review ----
def test_proxy_request_url_is_not_doubled_and_secret_with_query_is_hashed():
    f = read(pcap(talk(b"GET http://evil.example/a HTTP/1.1\r\nHost: evil.example\r\n\r\n", RESP)))
    assert f["http"][0]["url"] == "http://evil.example/a"
    f = read(pcap(talk(b"POST /api/webhooks/123456789/SECRETSECRETSECRET?wait=true HTTP/1.1\r\nHost: discord.com\r\nContent-Length: 0\r\n\r\n", RESP)))
    assert "SECRETSECRET" not in json.dumps(f)


def test_name_lookup_alone_is_not_called_contact():
    q = b"\x12\x34\1\0\0\1\0\0\0\0\0\0\4evil\7example\0\0\1\0\1"
    raw = pcap([_eth(_ip4(C, "8.8.8.8", 17, struct.pack(">HHHH", 4000, 53, 8 + len(q), 0) + q))])
    link = correlate.correlate({"iocs": {"urls": ["http://evil.example/x"], "ipv4": []}}, [evidence.analyze("c", raw, {})])[0]
    assert link["value"] == "evil.example" and "contacted" not in link["meaning"] and "looked up" in link["meaning"]


def test_arabic_am_pm_marks():
    f = read(CSV.decode().replace(" PM", " م").replace(" AM", " ص").encode(), process="bad.exe", date="2026-12-09", utc_offset=2.0)
    assert f["events"]["file_writes"][0]["time"] == "2026-12-09T21:59:59.0000001Z" and f["events"]["registry_writes"][0]["time"].startswith("2026-12-09T22:00:01")


def test_first_possible_date_does_not_crash():
    with pytest.raises(evidence.EvidenceError):
        read(CSV.splitlines()[0] + b'\n"1:00:00 AM","bad.exe","1","WriteFile","C:\\y","SUCCESS",""\n', process="bad.exe", date="0001-01-01", utc_offset=14.0)


def test_images_inside_modules_do_not_hide_the_others():
    regs = [(0x400000 + 0x1000 * i, pe_header().ljust(0x1000, b"\0")) for i in range(1, 60)] + [(0x900000, pe_header())]
    f = read(dump(regs, modules=[(0x400000, 0x100000, 1, "a.exe")]))
    assert [x["address"] for x in f["unlisted_images"]] == ["0x900000"]


@pytest.mark.parametrize("raw,opts", [
    (b"Size: a" + b" " * 60000 + b"b\nx", {}),
    (b"Malware name: a\nPID: 1\nProcess: " + b"a " * 200000 + b"\n", {}),
    (CSV + b'"1:00:00 AM","Bad.exe","2948","TCP Connect","' + b"->:a " * 24000 + b'!","SUCCESS",""\r\n', {"process": "bad.exe"}),
])
def test_text_built_to_stall_is_read_quickly(raw, opts):
    import time
    t = time.monotonic()
    try:
        read(raw, **opts)
    except evidence.EvidenceError:
        pass
    assert time.monotonic() - t < 3


def test_flood_of_tiny_requests_is_capped():
    one = b"GET / HTTP/1.1\n\n"
    p = talk(one * 4000, RESP)
    seg = lambda i: _eth(_ip4(C, S, 6, _tcp(50000, 80, 1001 + i * len(one) * 4000, 24, one * 4000)))
    f = read(pcap(p + [seg(i) for i in range(1, 8)]))
    assert f["http_total"] == 20000 and any("Reading stopped" in n for n in f["notes"])


def test_report_does_not_claim_the_sample_never_ran(client):
    aid = client.post("/api/files/upload", files={"file": ("bad.exe", tiny_pe())}).json()["analysis_id"]
    client.post(f"/api/analysis/{aid}/evidence", files={"file": ("c.pcap", pcap(talk(REQ, RESP)))})
    from docx import Document
    text = "\n".join(p.text for p in Document(io.BytesIO(client.get(f"/api/reports/{aid}?format=docx").content)).paragraphs)
    assert "never executed" not in text and "recordings of the running program" in text
    assert "recordings" in client.get(f"/api/reports/{aid}").json()["scope"]


def test_odd_digits_in_a_pid_do_not_break_the_links():
    items = [evidence.analyze("t.csv", CSV.replace(b"2,948", "2³48".encode()), {"process": "bad.exe"}), evidence.analyze("m.txt", TXT.replace(b"2976", "2³48".encode()), {})]
    assert isinstance(correlate.correlate(None, items), list)


def test_header_with_a_control_character_is_refused_cleanly():
    with pytest.raises(evidence.EvidenceError, match="column name"):
        read(CSV.replace(b'"Result","Detail"', b'"Result"\x1c"Detail"', 1))
