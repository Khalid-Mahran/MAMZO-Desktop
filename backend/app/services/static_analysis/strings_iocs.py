"""Step 5 of lecture 4 (Strings and Resources): ASCII/UTF-16 strings and simple IOC patterns."""
import re
from urllib.parse import urlsplit

from app.services.static_analysis import deadline
from app.services.static_analysis.sanitize import REDACTED_URL, redact_secrets, scrub, hide_key_lines

_MAXLEN = 300


_PIECE = 65536
_LONG_BUDGET = 48 << 20
_EDGE = 512


def extract_strings(data: bytes, min_len: int, cap: int, whole: bool = False, skip: tuple = (0, 0)) -> dict:
    """whole=True keeps long strings (one-line JSON, minified scripts) in pieces of 64 K for the indicator search; the lists for the screen are cut.
    skip: a range of the file that is not the program itself (its certificate names the servers of the certificate office)."""
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    ascii_all, utf16_all = [], []
    left = [_LONG_BUDGET]

    def keep(out, m, step, code):
        raw = m.group()
        if not whole or len(raw) <= _MAXLEN * step or left[0] <= 0:
            out.append(scrub(raw[:_MAXLEN * 4 * step].decode(code))[:_MAXLEN])
            return
        at, size, head = 0, len(raw) // step, 0
        while at < size and len(out) <= cap and left[0] > 0:
            piece = raw[at * step:(at + _PIECE) * step].decode(code)
            left[0] -= len(piece)
            end = at + len(piece)
            if end >= size:
                out.append(scrub(piece)[head:])
                break
            gap = max(piece.rfind(c, len(piece) - 4096) for c in " \"'<>")
            if gap > 0:  # cut where no address or secret can be
                out.append(scrub(piece[:gap])[head:])
                at, head = at + gap, 0
            else:  # no such place: the pieces overlap, and the edges, where a secret can be cut in two, are dropped
                got = scrub(piece)[head:-_EDGE]
                out.append(got[:-2048] + re.sub(r"https?:[^\s\"'<>]*$", "", got[-2048:]))
                at, head = end - 4 * _EDGE, _EDGE
            deadline.check()

    for m in ascii_re.finditer(data):  # stop at cap + 1: a huge file must not build a huge list
        if len(ascii_all) > cap:
            break
        if skip[0] <= m.start() < skip[1]:
            continue
        keep(ascii_all, m, 1, "ascii")
    for m in utf16_re.finditer(data):
        if len(utf16_all) > cap:
            break
        if skip[0] <= m.start() < skip[1]:
            continue
        keep(utf16_all, m, 2, "utf-16-le")
    truncated = len(ascii_all) > cap or len(utf16_all) > cap
    return {"ascii": hide_key_lines(ascii_all[:cap]), "utf16": hide_key_lines(utf16_all[:cap]), "truncated": truncated}


_URL = re.compile(r"https?://[^\s\"'<>\\]{4,200}", re.I)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,24}")
_KEY = r"[^\s\"'\\]{1,80}"  # a name may hold single spaces only when another part follows, or the rest of a sentence would be taken
_REG = re.compile(
    r"(?:HKEY_[A-Z_]{1,40}|HK(?:LM|CU|CR|U|CC)):?\\(?:" + _KEY + r"(?: (?![/\-]|HK(?:LM|CU|CR|U|CC|EY_))[^\s\"'\\:]{1,80}){0,4}\\){0,12}" + _KEY
    + r"|\bSoftware\\Microsoft\\Windows\\CurrentVersion\\Run\w*"
    r"|\bSYSTEM\\(?:CurrentControlSet|ControlSet00\d)\\Services\\" + _KEY,
    re.I,
)
_PART = r"[\w.\-$~()]{1,150}"
_NOT_FILE = "".join(rf"(?<!\.{x})" for x in ("exe", "dll", "bat", "cmd", "ps1", "vbs", "com", "scr", "sys", "txt", "tmp", "js"))  # a file name ends the path
_PATH = re.compile(r"\b[A-Za-z]:\\{1,2}(?:" + _PART + r"(?:" + _NOT_FILE + r" (?!-)" + _PART + r"){0,4}\\{1,2}){0,12}" + _PART)

# Places a program sends stolen data to (chat webhooks, bot APIs) are found through sanitize.REDACTED_URL: the secret part is already hashed.
# Where web browsers and chat apps keep saved logins, cookies and tokens.
_BROWSER_DATA = re.compile(
    r"Local Storage\\leveldb|\\User Data\\(?:Default|Profile \d+)|\\(?:Login|Web) Data\b|\\Mozilla\\Firefox\\Profiles"
    r"|\blogins\.json\b|\bkey4\.db\b|\\(?:discord|discordptb|discordcanary)\\Local Storage", re.I)
_MARKERS = {
    "browser password SQL": re.compile(r"select\s+origin_url\s*,\s*(?:action_url\s*,\s*)?username_value\s*,\s*password_value|from\s+moz_logins|encrypted_value\s+from\s+cookies", re.I),
    "Chromium encryption component reference": re.compile(r"\bos_crypt\b", re.I),
    "Discord token format": re.compile(r"dQw4w9WgXcQ:|mfa\\?\.\[?\\?w-\]\{84\}", re.I),
    "shadow copy deletion": re.compile(r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit.{0,40}recoveryenabled\s+no", re.I),
    "onion address": re.compile(r"\b[a-z2-7]{16}\.onion\b|\b[a-z2-7]{56}\.onion\b", re.I),
    "ransom note text": re.compile(r"your\s+files\s+(?:have\s+been|are)\s+encrypted", re.I),
}
CONTEXT_MARKERS = {"Chromium encryption component reference", "onion address"}
_GATEWAY_EXT = re.compile(r"\.(?:php\d?|aspx?|cgi|bin)(?:[?#]|$)", re.I)


_MASK_OCTETS = {0, 128, 192, 224, 240, 248, 252, 254, 255}


def _valid_ip(s: str) -> bool:
    """A real host address: four octets 0-255, and not a value that is never a host.

    Dropped on purpose: 0.0.0.0, the broadcast address, netmasks (255.255.255.0 ...) and "x.0.0.0" (a version
    number or network address such as 1.0.0.0). These are common constants inside programs, not servers.
    """
    if any(len(p) > 1 and p[0] == "0" for p in s.split(".")):  # 01.02.03.044 is a version or a date
        return False
    parts = [int(p) for p in s.split(".")]
    if not all(0 <= p <= 255 for p in parts):
        return False
    if parts[0] == 0 or parts[1:] == [0, 0, 0] or parts == [255, 255, 255, 255]:
        return False
    if all(p in _MASK_OCTETS for p in parts) and parts == sorted(parts, reverse=True):
        return False
    return True


_BORING_HOST = re.compile(r"(?:^|\.)(?:microsoft|windowsupdate|verisign|digicert|thawte|symcb|symcd|usertrust|sectigo|comodoca|"
                          r"globalsign|godaddy|entrust|geotrust|letsencrypt|w3|openssl|mozilla|apache|xmlsoap|purl|schemas\.openxmlformats)\.(?:com|org|net)(?:0.?|\d{0,2})$", re.I)
_OID_PREFIX = ("2.5.", "1.3.6.", "1.2.840.", "2.16.840.", "1.3.14.", "2.23.")


def _is_gateway(u: str) -> bool:
    """A drop-point style URL: a script or blob name right under a bare IP address, or as the only path segment (host/gate.php).
    Documentation links such as vendor.com/help/index.aspx have deeper paths and are not reported."""
    rest = _trim(u).split("://", 1)[-1]
    host, _, path = rest.partition("/")
    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path or not _GATEWAY_EXT.search(path + "?"):
        return False
    return "/" not in path or bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", host))


_DOC_HOST = re.compile(r"(?:^|\.)(?:numpy|scipy|python|pypi|launchpad|qt|curl|spdx|kitware|adobe|github|gnu|debian|ubuntu|sourceforge|zlib|unicode|sqlite|boost|llvm|ietf|gitlab|stackoverflow|readthedocs|wikipedia|rust-lang|golang|nodejs|chromium|google|example|nsis|nsis\.sf|go)\.(?:com|org|net|io|se|dev)$|(?:^|\.)aka\.ms$", re.I)


def says_nothing(u: str) -> bool:
    """Vendor, licence and documentation addresses that unrelated programs share."""
    try:
        host = (urlsplit(u).hostname or "").rstrip(".") if "://" in u else ""
    except ValueError:
        return False
    return bool(host) and bool(_BORING_HOST.search(host) or _DOC_HOST.search(host))


def _boring_url(u: str) -> bool:
    """Certificate and schema URLs of well-known vendors. The match is on the host name only, so login.microsoft.com.evil.ru
    or evil.ru/cert.php are kept."""
    try:
        host = (urlsplit(u).hostname or "").rstrip(".")
    except ValueError:  # a malformed bracket in the string
        return False
    return bool(_BORING_HOST.search(host))


def _boring_ip(ip: str) -> bool:
    """Object ids (2.5.29.15) and version numbers (6.9.1.5) look like addresses. Private ranges are kept."""
    if ip.startswith(_OID_PREFIX):
        return True
    p = [int(x) for x in ip.split(".")]
    # a version number: small octets everywhere. Well-known public resolvers are kept.
    return ip not in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9") and p[0] not in (10, 127, 172, 192) and all(x <= 20 for x in p)


def _uniq(items, cap=200):
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out[:cap]


def _trim(u: str) -> str:
    """Drop sentence punctuation after a URL; keep a closing bracket that belongs to it."""
    u = u.rstrip(".,;'\"")
    while u and u[-1] in ")]}" and u.count(u[-1]) > u.count({")": "(", "]": "[", "}": "{"}[u[-1]]):
        u = u[:-1].rstrip(".,;'\"")
    return u


_NOT_MAIL = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|js|dll|exe|sys|nim)$", re.I)


def _hashed(s: str) -> list:
    """REDACTED_URL is slow on long runs of word characters, so it only sees the surroundings of each hashed secret."""
    out, at = [], s.find("\u27e6redacted:")  # the bracket cannot come from the sample: scrub() takes it out
    while at >= 0 and len(out) < 50:
        out += [h for h in REDACTED_URL.findall(s[max(0, at - 250):at + 40]) if h not in out]
        at = s.find("\u27e6redacted:", at + 9)
    return out


_PLAIN_HOST = re.compile(r"^(?=.{6,100}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:(com|net|org|info|biz|ru|cn|top|xyz|site|online|club|onion)|[a-z]*(?:io|co|me|su|cc|pw|tk|ws|in|br|de|uk|fr|nl|pl|ir|kr|jp|ua|eu|us|eg|to))$")
_CODE_WORDS = re.compile(r"^(?:system|java|javax|sun|asp|vb|ado|this|self|window|document)\.|^(?:[a-z]{1,2})\.[a-z]+$")


def plain_host(s: str) -> bool:
    """A string that is nothing but a host name. Programs often give the name of their server without http://.
    Country endings are also file and package endings (a.pl, java.io), so they need a name of three parts."""
    m = _PLAIN_HOST.match(s)
    if not m or _CODE_WORDS.search(s) or not re.search(r"[a-z]", s.rsplit(".", 1)[0]):
        return False
    return (bool(m[1]) or (s.count(".") >= 2 and len(s.rsplit(".", 1)[1]) == 2)) and not _BORING_HOST.search(s) and not _DOC_HOST.search(s)


def find_iocs(strings: dict, totals: dict | None = None) -> dict:
    text = [redact_secrets(x) for x in list(strings["ascii"]) + list(strings["utf16"])]  # idempotent: also covers strings from other readers
    urls, ips, emails, regs, paths = [], [], [], [], []
    hooks, browser, marks, hosts = [], [], set(), []
    for i, s in enumerate(text):
        if i % 2000 == 0 or len(s) > 2000:
            deadline.check()
        if "redacted:" in s:  # the pattern is slow on long runs of word characters, so only run it where a hashed secret can be
            hooks += [h if h.lower().startswith("http") else "https://" + h for h in _hashed(s) if re.search(r"discord|slack|bot\d", h, re.I)]  # a bare hashed token is not an endpoint
        if len(s) <= 100 and "." in s and plain_host(s.strip()):
            hosts.append(s.strip())
        marks.update(n for n, rx in _MARKERS.items() if rx.search(s))
        urls += [u for m in _URL.findall(s) for u in re.split(r"[;|,](?=https?://)", m, flags=re.I)]
        ips += [m for m in _IPV4.findall(s) if _valid_ip(m)]
        emails += [e for e in _EMAIL.findall(s) if not _NOT_MAIL.search(e)]
        regs += _REG.findall(s)
        paths += _PATH.findall(s)
        browser += [m.group(0) for m in _BROWSER_DATA.finditer(s)]
    urls = [re.sub(r"^(https?://[^/]*\.(?:com|org|net))0[^/]?$", r"\1", _trim(u), flags=re.I) for u in urls]  # the byte after the address in a certificate is an ASCII 0
    urls = [u for u in urls if "%" not in u.split("://", 1)[1].split("/", 1)[0].rsplit("@", 1)[-1] and not _boring_url(u) and not ("\u27e6redacted:" in u and re.search(r"discord|slack|bot\d", u, re.I))]  # a webhook is listed only in exfil_endpoints, with its secret hashed
    ips = [i for i in ips if not _boring_ip(i)]
    if totals is not None:
        totals.update({k: n for k, n in (("web addresses", len(set(urls))), ("IP addresses", len(set(ips))), ("host names", len(set(hosts))), ("e-mail addresses", len(set(emails))), ("registry keys", len(set(regs))), ("file paths", len(set(paths)))) if n > 200})
    return {
        "urls": _uniq(urls),
        "ipv4": _uniq(ips),
        "hosts": _uniq(hosts),
        "emails": _uniq(emails),
        "registry_keys": _uniq(regs),
        "file_paths": _uniq(paths),
        "exfil_endpoints": _uniq(hooks),
        "gateway_urls": _uniq([u for u in urls if _is_gateway(u)]),
        "browser_data_paths": _uniq(browser),
        "family_markers": sorted(marks),
    }
