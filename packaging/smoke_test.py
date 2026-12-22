"""Starts a built MAMZO app without a window, uploads a tiny generated PE and checks the results.

    python packaging/smoke_test.py <path to the app executable>

Used by the GitHub Actions workflow so a broken build never gets published.
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path


def tiny_pe() -> bytes:
    """Smallest useful PE32: one executable section with `xor eax,eax; ret`."""
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x0102)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 14, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x2000,
                      0x400000, 0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0, 0x2000, 0x200, 0, 3, 0,
                      0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += b"\0" * (224 - len(opt))
    sect = struct.pack("<8sIIIIIIHHI", b".text", 0x10, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    head = bytes(dos) + b"PE\0\0" + coff + opt + sect
    head += b"\0" * (0x200 - len(head))
    return head + b"\x31\xc0\xc3" + b"\0" * (0x200 - 3)


TOKEN = "smoke-test-token"


def call(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers={**(headers or {}), "X-MAMZO-Token": TOKEN})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.status, r.read()


def mcp_check(exe: str, home: str) -> None:
    """`exe --mcp` must speak MCP over stdio: list the tools, analyze a file in the allowed folder, refuse one outside it."""
    import asyncio

    from mcp.client import Client
    from mcp.client.stdio import StdioServerParameters

    allowed, outside = os.path.join(home, "mcp_allowed"), os.path.join(home, "mcp_outside")
    for d in (allowed, outside):
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "tiny.exe"), "wb") as f:
            f.write(tiny_pe())
    env = dict(os.environ, HOME=home, XDG_DATA_HOME=home, APPDATA=home, MAMZO_MCP_DIRS=allowed)

    async def run():
        async with Client(StdioServerParameters(command=exe, args=["--mcp"], env=env)) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            assert {"mamzo_info", "analyze_file", "get_section", "get_report"} <= names, names
            good = await c.call_tool("analyze_file", {"path": os.path.join(allowed, "tiny.exe")})
            assert not good.is_error and '"file_type"' in good.content[0].text, good.content
            bad = await c.call_tool("analyze_file", {"path": os.path.join(outside, "tiny.exe")})
            assert bad.is_error and "outside the folders" in bad.content[0].text, bad.content

    asyncio.run(asyncio.wait_for(run(), 120))


def main(exe: str) -> None:
    home = tempfile.mkdtemp()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    env = dict(os.environ, MAMZO_HEADLESS="1", MAMZO_PORT=str(port), HOME=home, XDG_DATA_HOME=home,
               APPDATA=home, PYTHONUNBUFFERED="1", MAMZO_TOKEN=TOKEN)
    log = open(os.path.join(home, "run.log"), "w")
    proc = subprocess.Popen([exe], stdout=log, stderr=subprocess.STDOUT, env=env)
    try:
        for _ in range(120):
            try:
                call(base + "/")
                break
            except Exception:
                if proc.poll() is not None:
                    break
                time.sleep(0.5)
        else:
            raise AssertionError("the app did not start")
        assert call(base + "/")[0] == 200, "UI not served"
        for hdr in ({}, {"X-MAMZO-Token": "wrong"}):  # a program that does not know the secret must be refused
            req = urllib.request.Request(base + "/api/history", headers=hdr)
            req.remove_header("X-mamzo-token")
            if hdr:
                req.add_header("X-MAMZO-Token", hdr["X-MAMZO-Token"])
            try:
                urllib.request.urlopen(req, timeout=10)
                raise AssertionError("API answered without the session token")
            except urllib.error.HTTPError as e:
                assert e.code == 401, e.code

        boundary = uuid.uuid4().hex
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"tiny.exe\"\r\n"
                "Content-Type: application/octet-stream\r\n\r\n").encode() + tiny_pe() + f"\r\n--{boundary}--\r\n".encode()
        status, raw = call(base + "/api/files/upload", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
        assert status == 201, f"upload failed: {status}"
        aid = json.loads(raw)["analysis_id"]

        for _ in range(60):
            try:
                status, raw = call(f"{base}/api/analysis/{aid}/results")
                break
            except urllib.error.HTTPError as err:
                if err.code != 409:
                    raise
                time.sleep(1)
        res = json.loads(raw)
        assert res["structure"]["machine"], "PE was not parsed"
        if os.environ.get("MAMZO_REQUIRE_ML"):  # the build was made with the EMBER2024 model: it must score inside the packaged app
            assert res["ml"].get("available"), res["ml"]
            assert res["risk"]["verdict"]["label"] and res["risk"]["model_score_100"] is not None, res["risk"]
            print("ML verdict OK:", res["risk"]["verdict"]["label"], res["risk"]["model_score_100"])
        for ep in ("mitre", "yara", "graph", "disasm"):
            assert call(f"{base}/api/analysis/{aid}/{ep}")[0] == 200, ep
        assert call(f"{base}/api/reports/{aid}")[0] == 200, "report"
        status, raw = call(f"{base}/api/reports/{aid}?format=docx")
        assert status == 200 and raw[:2] == b"PK", "Word report (python-docx must be bundled)"
        b2 = "scanform"
        status, raw = call(f"{base}/api/analysis/{aid}/yara/scan", f"--{b2}--\r\n".encode(), {"Content-Type": f"multipart/form-data; boundary={b2}"})
        assert status == 200 and json.loads(raw)["rules"] >= 10, "YARA in its own process"
        parts = [p for p in Path(exe).resolve().parent.parent.rglob("guest.py") if (p.parent / "Dockerfile").is_file()]
        assert parts, "the sandbox recipe is not in the package"
        print("YARA process and sandbox recipe OK")
        if sys.platform.startswith("win"):
            print("MCP check skipped: the windowed Windows build has no console for stdio")
        else:
            mcp_check(exe, home)
            print("MCP server OK (stdio)")
        print("SMOKE TEST PASSED")
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    main(sys.argv[1])
