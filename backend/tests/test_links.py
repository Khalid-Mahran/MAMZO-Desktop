"""Links: the address is read without a network; the second step is tested against a small server on this computer."""
import http.server
import os
import threading

import pytest

for _k, _v in {"DATABASE_URL": "sqlite://", "REDIS_URL": "redis://127.0.0.1:1/0", "SECRET_KEY": "test"}.items():
    os.environ.setdefault(_k, _v)

from app import cli
from app.services import links
from app.services.static_analysis import documents, inspector


def said(r):
    return " ".join(f["text"] for f in r["findings"])


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    monkeypatch.setattr(links.socket, "create_connection", lambda *a, **k: pytest.fail("the network was used"))
    monkeypatch.setattr(links, "_age", lambda base: None)
    monkeypatch.setattr(links, "_virustotal", lambda url: None)


@pytest.mark.parametrize("url,words", [
    ("https://paypal.com.secure-login.example/a", "belongs to secure-login.example"), ("http://paypa1.com", "made to look like paypal"), ("https://rnicrosoft.com", "made to look like microsoft"),
    ("https://www.nbe.com.eg@evil.example/x", "goes to evil.example"), ("http://3232235777/", "192.168.1.1"), ("http://0x08080808/", "8.8.8.8"), ("http://0300.0250.1.1/", "192.168.1.1"),
    ("https://\u0440\u0430\u0443\u0440\u0430l.com", "another alphabet"), ("https://microsoft-login.example/verify", "not to microsoft"), ("hxxps://bad[.]example/report.pdf.exe", "two endings"),
    ("javascript:alert(1)", "not a web address"), ("ms-msdt:/id", "not a web address"), ("jAvAsCrIpT:alert(1)", "not a web address")])
def test_known_tricks_in_an_address(url, words):
    r = links.judge(url)
    assert r["step"] == "block" and words in said(r) and not r["asked_site"]


@pytest.mark.parametrize("url", ["https://bit.ly/abc", "http://8.8.8.8/x", "https://gooogle.com", "https://shop.pages.dev/login", "http://site.example/login", "https://site.example/tool.exe"])
def test_what_needs_a_second_look(url):
    assert links.judge(url)["step"] == "check"


@pytest.mark.parametrize("url", ["https://www.paypal.com/signin", "https://login.microsoftonline.com/common/oauth2", "https://accounts.google.com/signin", "https://www.nbe.com.eg/login", "https://github.com/a/b?x=1", "example.com",
                                 "https://web.archive.org/web/2020/https://other.example/", "https://m\u00fcnchen.de/", "https://www.amazon.co.uk/gp/signin", "https://en.wikipedia.org/wiki/PayPal"])
def test_ordinary_addresses_stay_quiet(url):
    assert links.judge(url)["step"] == "quiet", said(links.judge(url))


@pytest.mark.parametrize("text", ["", "   ", "hello", "http://", "http://[::1", "http://a.example:99999/", "x" * 9000, "gopher://a.example"])
def test_what_is_not_an_address_is_refused(text):
    with pytest.raises(ValueError):
        links.judge(text)


def test_the_address_is_read_as_a_browser_reads_it():
    assert links.judge("https:\\\\good.example\\@evil.example/x")["host"] == "good.example"
    assert links.judge("https:/evil.example")["host"] == links.judge("HTTPS:evil.example")["host"] == "evil.example"


def test_the_site_is_never_a_computer_of_the_own_network(monkeypatch):
    for ip in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1", "fe80::1", "0.0.0.0", "224.0.0.1"):
        monkeypatch.setattr(links.socket, "getaddrinfo", lambda *a, _ip=ip, **k: [(0, 0, 0, "", (_ip, 80))])
        with pytest.raises(links.LinkError):
            links.judge("http://inside.example/", True)
    # one good and one bad answer: refused too
    monkeypatch.setattr(links.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("8.8.8.8", 80)), (0, 0, 0, "", ("127.0.0.1", 80))])
    with pytest.raises(links.LinkError):
        links.judge("http://inside.example/", True)


PAGES = {
    "/login": (200, "text/html", b"<html><title>PayPal - log in</title><form><input type=password></form></html>", {}),
    "/plain": (200, "text/html", b"<html><title>A shop</title><p>" + b"hello " * 60 + b"</p></html>", {}),
    "/go": (302, "text/html", b"", {"Location": "/login"}),
    "/meta": (200, "text/html", b"""<meta http-equiv="refresh" content="0; url=/login">""", {}),
    "/round": (302, "text/html", b"", {"Location": "/round"}),
    "/app": (302, "text/html", b"", {"Location": "search-ms:query=x"}),
    "/inside": (302, "text/html", b"", {"Location": "http://inside.example/"}),
    "/exe": (200, "application/pdf", b"MZ" + b"\0" * 58 + b"\x40\0\0\0" + b"PE\0\0" + b"\0" * 400, {}),
    "/fix": (200, "text/html", b"<html><p>" + b"Check that you are human. " * 20 + b"Press Windows + R</p><script>navigator.clipboard.writeText('x')</script></html>", {}),
}


@pytest.fixture
def site(monkeypatch):
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append((self.path, dict(self.headers)))
            code, kind, body, more = PAGES.get(self.path.split("?")[0], (404, "text/html", b"", {}))
            self.send_response(code)
            for k, v in {"Content-Type": kind, "Set-Cookie": "a=b", "Content-Length": str(len(body)), **more}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    real = __import__("socket").socket

    def connect(addr, timeout=None):
        c = real()
        c.settimeout(timeout)
        c.connect(s.server_address)
        return c

    def where(host, port):
        if host == "inside.example":
            raise links.LinkError("private network")
        return "203.0.113.9"

    monkeypatch.setattr(links.socket, "create_connection", connect)
    monkeypatch.setattr(links, "_where", where)
    yield seen
    s.shutdown()
    s.server_close()


def test_the_site_is_asked_only_on_request_and_nothing_personal_is_sent(site):
    assert links.judge("http://shop.example/plain?id=me")["step"] == "quiet" and not site
    r = links.judge("http://shop.example/plain?id=me", True, True)
    assert r["step"] == "quiet" and r["page"]["title"] == "A shop" and r["asked_site"]
    links.judge("http://shop.example/go", True)
    assert [p for p, _ in site] == ["/plain", "/go", "/login"]
    assert not any(k.lower() in ("cookie", "referer", "authorization") for _, h in site for k in h)


@pytest.mark.parametrize("path,step,words", [("/login", "block", "calls itself paypal"), ("/go", "block", "calls itself paypal"), ("/meta", "block", "calls itself paypal"), ("/round", "check", "more than 8 times"), ("/app", "block", "not a web page"),
                                             ("/inside", "check", "private network"), ("/exe", "block", "gives a program"), ("/fix", "block", "ClickFix")])
def test_what_stands_behind_a_link(site, path, step, words):
    r = links.judge("http://shop.example" + path, True)
    assert r["step"] == step and words in said(r), r["findings"]


def test_an_error_page_is_named(site):
    assert "error (404)" in said(links.judge("http://shop.example/none", True))


def test_a_young_name_with_a_sign_in_page(site, monkeypatch):
    import datetime

    monkeypatch.setattr(links, "_age", lambda base: datetime.date.today() - datetime.timedelta(days=3))
    r = links.judge("http://shop.example/plain", True)
    assert r["step"] == "check" and "registered only 3 day(s) ago" in said(r)


def test_the_links_in_a_mail_are_judged():
    mail = b"From: a@a.example\nTo: b@b.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: text/plain\n\nPlease see https://paypal.com.secure-login.example/a now\n"
    a = documents.examine("m.eml", mail, inspector.identify(mail))
    assert a["step"] == "block" and "secure-login.example" in said(a) and a["links"][0]["note"]


def test_command_window_and_word_report(capsys, tmp_path):
    import io

    from docx import Document
    from fastapi.testclient import TestClient

    from app.main import app

    assert cli.main(["link", "http://paypa1.com"]) == 2 and "Do not open it" in capsys.readouterr().out
    assert cli.main(["link", "https://example.com"]) == 0 and cli.main(["link", "nothing"]) == 64
    c = TestClient(app, base_url="http://127.0.0.1")
    r = c.post("/api/link", json={"url": "http://paypa1.com"})
    assert r.status_code == 200 and r.json()["step"] == "block" and not r.json()["asked_site"]
    assert c.post("/api/link", json={"url": "hello"}).status_code == 422
    w = c.get(f"/api/link/{r.json()['id']}/report")
    text = "\n".join(p.text for p in Document(io.BytesIO(w.content)).paragraphs)
    assert w.status_code == 200 and "Do not open it" in text and c.get("/api/link/none/report").status_code == 404
