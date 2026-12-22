"""Faults that a fresh review found in the fixes of the first two rounds."""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

for k, v in {"DATABASE_URL": "sqlite://", "REDIS_URL": "redis://127.0.0.1:1/0", "SECRET_KEY": "test"}.items():
    os.environ.setdefault(k, v)

from app.services.dynamic import findings, strace
from app.services.evidence import pcap
from app.services.static_analysis import deadline, strings_iocs as si

HOOK = "https://discord.com/api/webhooks/123456789012345678/" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcdefghijklmnopqrstuvwxyzABCD"


@pytest.mark.parametrize("back", [30, 45, 60, 100, 300, 511, 513, 700, 1500])
@pytest.mark.parametrize("fill", ["x", "x ", "ab,"])
def test_a_secret_on_the_edge_of_a_piece_is_still_hashed(back, fill):
    deadline.start(60)
    n = 65536 - back
    data = b"\0" + ((fill * n)[:n] + HOOK + "'" + "y" * 5000).encode() + b"\0"
    got = si.extract_strings(data, 5, 50000, whole=True)
    text = "\n".join(got["ascii"])
    assert "AbCdEfGh" not in text and "UvWxYz0123" not in text and "wxyzABCD" not in text
    assert "redacted:sha256-" in text


@pytest.mark.parametrize("back", [5, 25, 300, 512, 530, 1024])
def test_an_address_on_the_edge_of_a_piece_is_whole(back):
    deadline.start(60)
    data = b"\0" + b"x" * (65536 - back) + b"http://evil-domain.example/gate.php\0"
    assert si.find_iocs(si.extract_strings(data, 5, 50000, whole=True))["urls"] == ["http://evil-domain.example/gate.php"]


def test_many_long_lines_are_all_searched():
    deadline.start(60)
    data = b"\n".join(b"a" * 400 for _ in range(900)) + b"\n" + b"b" * 350 + b" http://late.evil-domain.example/x\n"
    assert si.find_iocs(si.extract_strings(data, 5, 50000, whole=True))["urls"] == ["http://late.evil-domain.example/x"]


def _iocs(s):
    return si.find_iocs({"ascii": [s], "utf16": []})


def test_the_rest_of_a_command_line_is_not_a_key_or_a_path():
    got = _iocs(r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Updater /d C:\Users\Public\a.exe /f")
    assert got["registry_keys"] == [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"] and got["file_paths"] == [r"C:\Users\Public\a.exe"]
    assert _iocs(r"HKCU\Software\Foo and HKLM\Software\Bar")["registry_keys"] == [r"HKCU\Software\Foo", r"HKLM\Software\Bar"]
    assert _iocs(r"start C:\Temp\a.exe -o out\x.txt")["file_paths"] == [r"C:\Temp\a.exe"]
    assert _iocs(r"copy C:\Temp\a.exe out\x.txt")["file_paths"] == [r"C:\Temp\a.exe"]
    assert _iocs(r"C:\Program Files\Some App\x.exe")["file_paths"] == [r"C:\Program Files\Some App\x.exe"]
    assert _iocs(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion")["registry_keys"] == [r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"]
    name = "n" * 90 + ".exe"
    assert _iocs("C:\\Temp\\" + name)["file_paths"] == ["C:\\Temp\\" + name]


def test_country_domains_and_a_percent_in_the_user_part_stay():
    assert _iocs("contacto@banco.com.py")["emails"] == ["contacto@banco.com.py"]
    assert _iocs("http://user%40x@evil-domain.example/a")["urls"] == ["http://user%40x@evil-domain.example/a"]
    assert _iocs("http://%s/a")["urls"] == []


def test_an_ipv4_address_written_as_ipv6_is_the_ipv4_address():
    text = '7 socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP) = 3\n7 connect(3, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::ffff:203.0.113.8", &sin6_addr), sin6_scope_id=0}, 28) = 0\n7 exit_group(0) = ?\n'
    got = findings.from_strace(text)
    assert [x["value"] for x in got["indicators"] if x["type"] == "ip"] == ["203.0.113.8"]


def test_vfork_child_has_the_files_of_its_parent():
    text = """10 openat(AT_FDCWD, "/tmp/cron.d/z", O_WRONLY|O_CREAT, 0666) = 3
10 vfork( <unfinished ...>
11 dup2(3, 1) = 1
11 execve("/usr/bin/printf", ["printf"], 0x7ff /* 1 vars */ <unfinished ...>
10 <... vfork resumed>) = 11
11 <... execve resumed>) = 0
11 write(1, "* * * * * root /tmp/evil\\n", 25) = 25
"""
    assert any("scheduled" in e["act"] for e in strace.parse(text)["events"])


def test_broadcast_and_multicast_are_no_indicators():
    assert all(pcap.to_everybody(x) for x in ("255.255.255.255", "224.0.0.251", "239.255.255.250", "192.168.1.255", "ff02::fb", "0.0.0.0"))
    assert not any(pcap.to_everybody(x) for x in ("8.8.8.255", "192.168.1.5", "2001:db8::1", "example.com"))


START = """
import sys; sys.path.insert(0, r"%s")
import launcher
launcher.prepare_environment(); s, p = launcher.start_server(); print("started", s.started)
"""


@pytest.mark.skipif(sys.platform != "linux", reason="uses XDG_DATA_HOME")
def test_a_busy_or_damaged_database_costs_no_sample(tmp_path):
    import sqlite3

    desk = Path(__file__).resolve().parents[2] / "desktop"
    env = {**{k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "MAMZO_SETTINGS")}, "XDG_DATA_HOME": str(tmp_path)}
    run = lambda: subprocess.run([sys.executable, "-c", START % desk], env=env, capture_output=True, text=True, timeout=90)  # noqa: E731
    assert "started True" in run().stdout
    data = tmp_path / "MAMZO"
    sample = data / "quarantine" / ("a" * 32)
    sample.write_text("x")
    os.utime(sample, (1, 1))
    db = sqlite3.connect(data / "mamzo.db", isolation_level=None)
    db.execute("BEGIN IMMEDIATE")
    run()
    db.execute("ROLLBACK")
    db.close()
    assert sample.exists() and not list(data.glob("*.damaged-*"))
    (data / "mamzo.db").write_bytes(b"\0" * 9000)
    got = run()
    assert "started True" in got.stdout and sample.exists() and len(list(data.glob("*.damaged-*"))) == 1
    procs = [subprocess.Popen([sys.executable, "-c", START % desk], env={**env, "XDG_DATA_HOME": str(tmp_path / "new")}, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) for _ in range(3)]
    assert all("started True" in p.communicate(timeout=90)[0] for p in procs)
    assert not list((tmp_path / "new" / "MAMZO").glob("*.damaged-*"))


def test_the_server_does_not_believe_forwarded_addresses():
    text = (Path(__file__).resolve().parents[2] / "desktop" / "launcher.py").read_text(encoding="utf-8")
    assert re.search(r"uvicorn\.Config\([^\n]*proxy_headers=False", text)
