"""Links: may somebody click this address?

`check` reads the address itself and contacts nobody. `look` is a second step that only a person starts: it asks the site for the page from
this computer, follows its redirects, reads what comes back as bytes and forgets it. No script runs, no cookie or key is sent, addresses of
the own network are refused at every step, and the connection goes to the very address that was checked.
"""
import datetime
import html
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
import unicodedata
import urllib.parse

from app.services.static_analysis import documents, inspector

MAX_HOPS, MAX_BODY, WAIT = 8, 5 << 20, 10
AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

# Names that false links often pretend to be. label -> the addresses that really belong to it.
KNOWN = {
    "paypal": "paypal.com paypal.me", "microsoft": "microsoft.com microsoftonline.com live.com office.com office365.com sharepoint.com azure.com windows.com outlook.com msn.com microsoft365.com aka.ms", "office365": "office365.com office.com microsoft.com",
    "outlook": "outlook.com office.com live.com microsoft.com", "google": "google.com goog withgoogle.com googleapis.com googleusercontent.com googleblog.com", "gmail": "gmail.com google.com", "apple": "apple.com icloud.com", "icloud": "icloud.com apple.com",
    "amazon": "amazon.com amazonaws.com amazon.eg amazon.co.uk amazon.de amazon.ae amazon.sa awsstatic.com", "facebook": "facebook.com fb.com fbcdn.net", "instagram": "instagram.com", "whatsapp": "whatsapp.com whatsapp.net wa.me", "telegram": "telegram.org telegram.me t.me",
    "linkedin": "linkedin.com lnkd.in", "netflix": "netflix.com", "dropbox": "dropbox.com dropboxusercontent.com", "docusign": "docusign.com docusign.net", "adobe": "adobe.com", "github": "github.com github.io githubusercontent.com github.blog", "binance": "binance.com", "coinbase": "coinbase.com",
    "dhl": "dhl.com dhl.de dhl.com.eg", "fedex": "fedex.com", "aramex": "aramex.com", "steam": "steampowered.com steamcommunity.com", "tiktok": "tiktok.com", "twitter": "twitter.com x.com", "yahoo": "yahoo.com", "wetransfer": "wetransfer.com",
    "vodafone": "vodafone.com vodafone.com.eg vodafone.co.uk vodafone.de", "etisalat": "etisalat.eg etisalat.ae eand.com eand.com.eg", "instapay": "instapay.eg ipn.eg", "fawry": "fawry.com", "banquemisr": "banquemisr.com", "nbe": "nbe.com.eg", "cibeg": "cibeg.com", "alexbank": "alexbank.com", "qnbalahli": "qnbalahli.com qnb.com.eg", "egyptpost": "egyptpost.org egyptpost.gov.eg",
}
_REAL = {d: k for k, v in KNOWN.items() for d in v.split()}
_SHORT = set("bit.ly tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly shorturl.at rb.gy tiny.cc s.id t.ly bl.ink v.gd lnkd.in qrco.de shorte.st adf.ly short.io clck.ru".split())
_FREE = re.compile(r"(?:^|\.)(?:pages\.dev|workers\.dev|r2\.dev|web\.app|firebaseapp\.com|ngrok(?:-free)?\.(?:app|io|dev)|trycloudflare\.com|loca\.lt|serveo\.net|weebly\.com|wixsite\.com|000webhostapp\.com|blogspot\.\w+(?:\.\w+)?|glitch\.me|netlify\.app|vercel\.app|herokuapp\.com|onrender\.com|repl\.co|duckdns\.org|no-ip\.\w+|ddns\.net|hopto\.org|sites\.google\.com|forms\.gle|myftp\.org|zapto\.org)$", re.I)
_SIGN = re.compile(r"(?:log-?in|sign-?in|verif|secure|account|update|confirm|password|passwd|wallet|billing|invoice|payment|unlock|suspend|webmail|recover|2fa|otp)", re.I)
_FILE = re.compile(r"\.(?:exe|scr|pif|msi|msix|bat|cmd|ps1|vbs|js|jse|hta|jar|lnk|apk|iso|img|vhd|dll|dmg|pkg|sh)$", re.I)
_TRICK = re.compile(r"^(?:javascript|data|vbscript|file|smb|ms-msdt|search-ms|ms-officecmd|ms-appinstaller|ms-word|ms-excel|ms-powerpoint|blob|about|shell):", re.I)
_LOOKS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "|": "l"})

ANSWER = {"block": ("Do not open it", "The address uses a known trick, or something dangerous stands behind it."), "check": ("Ask before you open it", "Something in this address needs a second look."),
          "quiet": ("No known trick found", "This is not proof that the site is safe: a new or hacked site can have an ordinary address.")}
DO = {"block": ["Do not open the link and do not type a password there.", "Reach the company by typing its address yourself or by phone.", "Block the address in the mail filter and the firewall.", "If somebody typed a password there: change it now, and end the open sessions of that account."],
      "check": ["Ask the sender by phone what the link is for.", "Go to the site by typing its address yourself, not through the link."],
      "quiet": ["If you did not expect the link, ask the sender.", "Before typing a password, read the name of the site in the address bar once more."]}


class LinkError(ValueError):
    pass


def readable(text: str) -> bool:
    try:
        return bool(tidy(text))
    except (LinkError, ValueError):
        return False


def tidy(text: str) -> str:
    """The address as a browser would take it; hxxp and [.] are turned back."""
    u = re.sub(r"[\s\u200b-\u200f\u2028-\u202e\u2060\ufeff]+", "", text or "").strip("<>\"'`")
    u = re.sub(r"^h[xX]{2}p", "http", u).replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[dot]", ".")
    if not u or len(u) > 8000:
        raise LinkError("Type or paste an address.")
    if _TRICK.match(u):
        return u
    head, mark, rest = u.partition("?")
    u = re.sub(r"^(https?):/*", r"\1://", head.replace("\\", "/"), flags=re.I) + mark + rest  # browsers read \\ as / and do not count the slashes
    if not re.match(r"^[a-z][a-z0-9+.-]*://", u, re.I):
        u = "https://" + u.lstrip("/\\")
    p = urllib.parse.urlsplit(u)
    if p.scheme.lower() not in ("http", "https", "ftp"):
        raise LinkError("Only web addresses can be checked (http, https, ftp).")
    try:
        host, _ = p.hostname, p.port
    except ValueError:
        raise LinkError("The address has a port that does not exist.") from None
    if not host or "." not in host and ":" not in host and not host.isdigit() and not host.lower().startswith("0x"):
        raise LinkError("This does not look like a web address.")
    return urllib.parse.urlunsplit(p)


def _number(host: str):
    """The address behind a host written as a number (3232235777, 0xC0A80101, 0300.0250.1.1), as browsers read it."""
    parts = host.split(".")
    if len(parts) > 4 or not all(re.fullmatch(r"0x[0-9a-f]+|\d+", x, re.I) for x in parts):
        return None
    try:
        n = [int(x, 16 if x.lower().startswith("0x") else 8 if len(x) > 1 and x[0] == "0" else 10) for x in parts]
        v = 0
        for x in n[:-1]:
            if x > 255:
                return None
            v = v << 8 | x
        rest = 8 * (5 - len(n))
        return ipaddress.ip_address(v << rest | n[-1]) if n[-1] < 1 << rest else None
    except ValueError:
        return None


def _plain(label: str) -> str:
    """How a name looks to a person: signs of other alphabets and digits that pass for letters are turned into them."""
    look = {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h", "ο": "o", "α": "a", "ν": "v", "ı": "i", "ɑ": "a", "ɡ": "g", "ł": "l"}
    s = "".join(look.get(c, c) for c in label.lower())
    s = "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))
    return s.translate(_LOOKS).replace("rn", "m").replace("vv", "w")


def _near(a: str, b: str) -> bool:
    """One letter changed, added, lost or swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]]
    if len(a) > len(b):
        a, b = b, a
    return any(b[:i] + b[i + 1:] == a for i in range(len(b)))


def _own(base: str, host: str) -> str | None:
    """The known name this address really belongs to."""
    return _REAL.get(base) or next((k for d, k in _REAL.items() if host == d or host.endswith("." + d)), None)


def check(url: str) -> list:
    """What the address itself shows: [{level, text}]. Contacts nobody."""
    out = []

    def add(level, text):
        out.append({"level": level, "text": text})

    if _TRICK.match(url):
        add("high", f"This is not a web address: it begins with {url.split(':', 1)[0]}: and can start something on the computer.")
        return out
    p = urllib.parse.urlsplit(url)
    raw = (p.hostname or "").rstrip(".")
    try:
        host = raw.encode("ascii").decode()
        shown = ".".join(x.encode().decode("idna") if x.startswith("xn--") else x for x in host.split("."))
    except (UnicodeError, ValueError):
        shown = raw
        try:
            host = raw.encode("idna").decode()
        except (UnicodeError, ValueError):
            host = raw
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = _number(host)
        if ip:
            add("high", f"The address hides a number: {host} is {ip}. Ordinary sites do not write it like this.")
    if p.username is not None:
        real = "." in urllib.parse.unquote(p.username)
        add("high" if real else "warn", f"Everything before the @ is decoration. The link does not go to {documents._short(urllib.parse.unquote(p.username), 60)}, it goes to {host}.")
    if ip:
        if not _number(host) or re.fullmatch(r"[\d.]+", host) and host == str(ip) or ":" in host:
            add("warn" if ip.is_global else "info", f"It leads to a bare number ({ip}) and not to a name" + ("." if ip.is_global else ", inside the own network."))
        base, label = str(ip), ""
    else:
        base = documents._base(host)
        label = documents._base(shown).split(".")[0]
        own = _own(base, host)
        if host != shown or not shown.isascii():
            kinds = {unicodedata.name(c, "?").split()[0] for c in shown if c.isalpha()}
            twin = next((k for k in KNOWN if _plain(label) == _plain(k)), None)
            if twin:
                add("high", f"The name is written with letters of another alphabet to look like {twin}: {shown} ({host}).")
            else:
                add("high" if len(kinds) > 1 and any("LATIN" == k for k in kinds) else "info", f"The name uses letters of another alphabet: {shown} ({host})." + (" Two alphabets in one name are a known trick." if len(kinds) > 1 and "LATIN" in kinds else ""))
        elif not own:
            words = [w for w in re.split(r"[-_]", label) if w]
            sub = host[:-len(base)].strip(".").lower()
            inside = next((d for d in _REAL if re.search(rf"(?:^|\.|-){re.escape(d)}(?:$|\.|-)", sub + ".") and len(d) > 6), None)
            twin = next((k for k in KNOWN if len(k) > 3 and label != k and _plain(label) == _plain(k)), None)
            near = next((k for k in KNOWN if len(k) > 5 and _near(label, k)), None)
            named = next((k for k in KNOWN if len(k) > 3 and (k in words and len(words) > 1 or k in re.split(r"[.-]", sub))), None)
            if inside:
                add("high", f"It begins like {inside}, but it belongs to {base}. Only the last part of the name counts.")
            elif twin:
                add("high", f"The name is made to look like {twin}: {label}.")
            elif near:
                add("warn", f"The name differs from {near} by one letter: {label}. It can be a typing trap or an unrelated company.")
            elif named and _SIGN.search(host + p.path):
                add("high", f"It uses the name {named} together with a word such as \"{_SIGN.search(host + p.path).group(0)}\", but it belongs to {base} and not to {named}.")
            elif named:
                add("info", f"It has the name {named} in it, but it belongs to {base}.")
            if _FREE.search(host):
                add("warn" if _SIGN.search(host.split(".")[0] + p.path) else "info", "The page is on a service where anybody can put a page in a minute" + (", and its address speaks of signing in or paying." if _SIGN.search(host.split(".")[0] + p.path) else "."))
        if base in _SHORT or host in _SHORT:
            add("warn", "It is a short link. It hides where it leads; press \"Look at the page\" to see the target.")
    low = urllib.parse.unquote(p.path).lower()
    if _FILE.search(low):
        add("warn", f"It leads to a file that can run ({low.rsplit('.', 1)[-1]}). Take programs only from the site of the maker.")
        if documents._DOUBLE.search(low):
            add("high", "The file has two endings, so that a program looks like a document.")
    for m in re.finditer(r"(?:^|[=&/?])(https?(?::|%3a)(?:/|%2f){2}[^&\s]+)", p.path + "?" + p.query, re.I):
        inner = urllib.parse.unquote(m.group(1))
        to = urllib.parse.urlsplit(inner).hostname if "[" not in inner else None
        if to and documents._base(to) != base and "." in to:
            add("info" if "archive.org" in base else "warn" if _own(base, host) or _SIGN.search(inner) else "info", f"Another address stands inside it, so it can send you on to {to}.")
            break
    if p.scheme.lower() != "https":
        add("warn" if _SIGN.search(host + p.path) else "info", "The connection is not encrypted (no https)" + (", although the address speaks of signing in or paying." if _SIGN.search(host + p.path) else "."))
    try:
        if p.port and p.port not in (80, 443, 8080, 8443):
            add("info", f"It uses an unusual door (port {p.port}).")
    except ValueError:
        pass
    if len(re.findall(r"%(?:[46][1-9a-f]|[57][0-9a])", p.netloc + p.path, re.I)) > 6:
        add("warn", "Ordinary letters in it are written as codes (%61 for a), which hides what it says.")
    return out


# ------------------------------------------------------------------ the second step: ask the site

def _allowed(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    a = getattr(a, "ipv4_mapped", None) or a
    return a.is_global and not a.is_multicast


def _where(host: str, port: int) -> str:
    try:
        found = [x[4][0].split("%")[0] for x in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        raise LinkError(f"The name {host} does not exist, or there is no connection.") from None
    if not found or not all(_allowed(x) for x in found):
        raise LinkError(f"{host} leads into a private network. MAMZO does not go there.")
    return sorted(found, key=lambda x: ":" in x)[0]


def _tls(verify: bool) -> ssl.SSLContext:
    from app.services import intel

    if verify:
        return intel._ssl_context()
    c = ssl.create_default_context()
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    return c


def _get(url: str, verify: bool = True) -> dict:
    p = urllib.parse.urlsplit(url)
    host = (p.hostname or "").encode("idna").decode() if not (p.hostname or "").isascii() else p.hostname or ""
    secure = p.scheme.lower() == "https"
    port = p.port or (443 if secure else 80)
    ip = _where(host, port)
    cert = None
    sock = plain = socket.create_connection((ip, port), timeout=WAIT)

    def cut():  # a site that answers one byte at a time must not hold the program
        try:
            plain.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    clock = threading.Timer(2 * WAIT, cut)
    clock.daemon = True
    clock.start()
    try:
        if secure:
            sock = _tls(verify).wrap_socket(sock, server_hostname=host)
            cert = sock.getpeercert() or None
        c = http.client.HTTPConnection(host, port, timeout=WAIT)
        c.sock = sock
        path = urllib.parse.quote(urllib.parse.urlunsplit(("", "", p.path or "/", p.query, "")), safe="/%:=&?~#+!$,;'@()*[]")
        c.request("GET", path, headers={"Host": host if port in (80, 443) else f"{host}:{port}", "User-Agent": AGENT, "Accept": "text/html,*/*;q=0.8", "Accept-Language": "en", "Accept-Encoding": "identity", "Connection": "close"})
        r = c.getresponse()
        end, body = time.monotonic() + 2 * WAIT, b""
        while len(body) < MAX_BODY and time.monotonic() < end:
            try:
                part = r.read1(65536)
            except (OSError, http.client.HTTPException):  # it broke off: what came is still read
                break
            if not part:
                break
            body += part
        return {"status": r.status, "ip": ip, "cert": cert, "body": body, "cut": len(body) >= MAX_BODY, "to": r.getheader("Location"), "type": (r.getheader("Content-Type") or "").split(";")[0].strip()[:80],
                "name": r.getheader("Content-Disposition") or ""}
    finally:
        clock.cancel()
        sock.close()


def _age(base: str):
    """When the name was registered, from the public register (RDAP). Only the name is sent."""
    import json
    import urllib.request

    try:
        with urllib.request.build_opener(urllib.request.HTTPSHandler(context=_tls(True))).open(urllib.request.Request(f"https://rdap.org/domain/{urllib.parse.quote(base)}", headers={"Accept": "application/rdap+json"}), timeout=WAIT) as r:
            events = json.loads(r.read(1 << 20)).get("events") or []
        day = next(e["eventDate"] for e in events if e.get("eventAction") == "registration")
        return datetime.date.fromisoformat(str(day)[:10])
    except Exception:  # noqa: BLE001  the register does not know every ending, and it is only extra
        return None


def _virustotal(url: str) -> dict | None:
    import hashlib

    from app.services import intel

    e = intel._entry("virustotal")
    if not e or not e["enabled"]:
        return None
    try:
        code, body = intel._fetch(f"{intel.VT_BASE}/api/v3/urls/{hashlib.sha256(url.encode()).hexdigest()}", {"x-apikey": e["key"]})
    except (OSError, intel.BadReply):
        return {"text": "VirusTotal could not be reached.", "level": "info"}
    if code == 404:
        return {"text": "VirusTotal does not know this exact address.", "level": "info"}
    s = intel._as(dict, intel._as(dict, intel._as(dict, body.get("data")).get("attributes")).get("last_analysis_stats"))
    bad, all_ = intel._count(s.get("malicious")), sum(intel._count(v) or 0 for v in s.values())
    if code != 200 or bad is None:
        return {"text": f"VirusTotal gave no usable answer ({code}).", "level": "info"}
    return {"text": f"VirusTotal: {bad} of {all_} services call this address harmful.", "level": "high" if bad >= 3 else "warn" if bad else "info"}


def look(url: str) -> dict:
    """Ask the site. Returns the way that was taken, what stands at its end, and findings."""
    way, found, page, today = [], [], {}, datetime.date.today()

    def add(level, text):
        f = {"level": level, "text": text}
        if f not in found:
            found.append(f)

    now, r = url, None
    for _ in range(MAX_HOPS):
        if _TRICK.match(now) or urllib.parse.urlsplit(now).scheme.lower() not in ("http", "https"):
            add("high", f"The site sends the browser on to something that is not a web page: {documents._short(now, 80)}")
            break
        try:
            try:
                r = _get(now)
            except ssl.SSLCertVerificationError as e:
                add("warn", f"The certificate of {urllib.parse.urlsplit(now).hostname} is not valid: {e.verify_message}. A browser would warn here.")
                r = _get(now, False)
        except LinkError as e:
            if not way:
                raise
            add("warn", str(e))
            break
        except (OSError, http.client.HTTPException, UnicodeError) as e:
            way.append({"url": now, "status": None, "ip": None})
            add("info", f"{urllib.parse.urlsplit(now).hostname} did not answer ({type(e).__name__}). The page can be gone, or it hides from checks.")
            r = None
            break
        way.append({"url": now, "status": r["status"], "ip": r["ip"]})
        nxt = r["to"] if r["status"] in (301, 302, 303, 307, 308) else None
        if not nxt and "html" in r["type"]:
            m = re.search(rb"""<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["'][^"'>]*?url=([^"'>\s]+)""", r["body"][:200000], re.I)
            nxt = html.unescape(m.group(1).decode("latin-1")) if m else None
        if not nxt or len(way) == MAX_HOPS:
            if nxt:
                add("warn", f"The link was sent on more than {MAX_HOPS} times.")
            break
        now = urllib.parse.urljoin(now, nxt)
    first, last = (urllib.parse.urlsplit(way[0]["url"]).hostname or "", urllib.parse.urlsplit(way[-1]["url"]).hostname or "") if way else ("", "")
    b1, b2 = documents._base(first), documents._base(last)
    if way and b1 != b2:
        add("info", f"The link ends at another site: {last}.")
        for f in check(way[-1]["url"]):
            if f["level"] != "info":
                add(f["level"], f"At the end: {f['text']}")
    if r:
        page = {"type": r["type"], "size": len(r["body"])}
        if r["status"] >= 400:
            add("info", f"The site answered with an error ({r['status']}), so the real page was not seen. Some sites refuse checks like this one.")
        if r["cert"]:
            who = dict(x[0] for x in r["cert"].get("issuer", ()) if x)
            start = datetime.date.fromtimestamp(ssl.cert_time_to_seconds(r["cert"]["notBefore"]))
            page["certificate"] = f"from {who.get('organizationName', 'unknown')}, since {start.isoformat()}"
        _page(add, page, r, last, b2)
    born = _age(b2) if b2 and not re.fullmatch(r"[\d.:]+", last) else None
    if born:
        days = (today - born).days
        page["registered"] = f"{born.isoformat()} ({days} days ago)"
        if days <= 60:
            add("high" if page.get("password") else "warn", f"The name {b2} was registered only {days} day(s) ago. False sites are often this young.")
    vt = _virustotal(way[-1]["url"] if way else url)
    if vt:
        add(vt["level"], vt["text"])
    return {"way": way, "page": page, "findings": found}


def _page(add, page, r, host, base) -> None:
    body = r["body"]
    ident = inspector.identify(body) if body else {"format": "EMPTY", "kind": "text", "description": "nothing"}
    name = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", r["name"])
    name = documents._name(urllib.parse.unquote(name.group(1))) if name else documents._name(urllib.parse.urlsplit("//" + host).hostname)
    if ident["kind"] == "program":
        page["is"] = ident["description"]
        return add("high", f"The link gives a program ({ident['description']}) and not a page.")
    if ident["format"] == "TEXT" or "html" in r["type"]:
        text = body[:documents.TEXT_BYTES].decode("utf-8", "replace")
        page["is"] = "web page" if "html" in r["type"] or "<html" in text[:2000].lower() else "text"
        t = re.search(r"<title[^>]*>([\s\S]{0,300}?)</title>", text, re.I)
        page["title"] = documents._short(html.unescape(t.group(1)), 120) if t else ""
        page["password"] = bool(re.search(r"""<input[^>]+type=["']?password""", text, re.I))
        shown = page["title"].lower()  # not the pictures: "Sign in with Google" stands on many honest pages
        brand = next((k for k in KNOWN if len(k) > 3 and re.search(rf"\b{k}\b", shown)), None)
        if page["password"]:
            to = re.search(r"""<form[^>]+action=["']?(https?://[^"'\s>]+)""", text, re.I)
            there = documents._base(urllib.parse.urlsplit(to.group(1)).hostname or "") if to and "[" not in to.group(1) else base
            if brand and not _own(base, host):
                add("high", f"The page asks for a password and calls itself {brand}, but it belongs to {base}.")
            elif there and there != base and not _own(there, there):
                add("high", f"The page asks for a password and sends it to another site: {there}.")
            elif r["cert"] is None:
                add("warn", "The page asks for a password over a connection that is not encrypted or not confirmed.")
            else:
                add("info", f"The page asks for a password. Type it only if you know that {base} is the right site.")
        if re.search(r"createobjecturl|mssaveblob", text, re.I) and re.search(r"[A-Za-z0-9+/]{4000,}", text):
            add("high", "The page builds a file by itself and gives it to the browser to save (HTML smuggling).")
        if re.search(r"(?:win(?:dows)?\s*(?:key)?\s*\+\s*r|powershell|mshta)", text, re.I) and re.search(r"clipboard\.writetext|execcommand\(\s*[\"']copy", text, re.I):
            add("high", "The page puts a command into the clipboard and asks you to run it. This is a known trick (ClickFix).")
        if len(re.sub(r"<script[\s\S]*?</script>|<[^>]+>", "", text, flags=re.I).strip()) < 200 and re.search(r"<script", text, re.I):
            add("info", "The page is built by scripts, which are not run here, so little of it can be seen.")
        return None
    page["is"] = ident["description"]
    a = documents.examine(name, body, ident)
    if a["step"] != "quiet":
        add("high" if a["step"] == "block" else "warn", f"The link gives a file ({ident['description']}). {a['findings'][0]['text'] if a['findings'] else a['unread'][0]['why']}")
    else:
        add("info", f"The link gives a file: {ident['description']}." + (" Only its first 5 MB were read." if r["cut"] else ""))
    return None


def judge(text: str, ask_site: bool = False, without_query: bool = False) -> dict:
    url = tidy(text)
    if without_query and not _TRICK.match(url):
        url = urllib.parse.urlunsplit(urllib.parse.urlsplit(url)[:3] + ("", ""))
    found, seen = check(url), None
    if ask_site and not _TRICK.match(url):
        seen = look(url)
        found += [f for f in seen["findings"] if f not in found]
        if len(seen["way"]) > 1:  # the target is known now
            found = [f for f in found if not f["text"].startswith("It is a short link")]
    levels = {f["level"] for f in found}
    step = "block" if "high" in levels else "check" if "warn" in levels else "quiet"
    order = {"high": 0, "warn": 1, "info": 2}
    p = urllib.parse.urlsplit(url) if not _TRICK.match(url) else None
    host = (p.hostname or "") if p else ""
    return {"url": url, "host": host, "belongs_to": (documents._base(host) if host and not re.fullmatch(r"[\d.:]+|0x.*", host) else host), "step": step, "label": ANSWER[step][0], "why": ANSWER[step][1], "do": DO[step],
            "findings": sorted(found, key=lambda f: order[f["level"]]), "asked_site": bool(seen), "way": seen["way"] if seen else [], "page": {k: v for k, v in (seen["page"] if seen else {}).items() if v not in ("", None)}}
