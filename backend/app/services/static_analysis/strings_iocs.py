"""Step 5 of lecture 4 (Strings and Resources): ASCII/UTF-16 strings and simple IOC patterns."""
import re

_MAXLEN = 300


def extract_strings(data: bytes, min_len: int, cap: int) -> dict:
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    ascii_all, utf16_all, truncated = [], [], False
    for m in ascii_re.finditer(data):  # stop at cap + 1: a huge file must not build a huge list
        if len(ascii_all) > cap:
            break
        ascii_all.append(m.group().decode("ascii")[:_MAXLEN])
    for m in utf16_re.finditer(data):
        if len(utf16_all) > cap:
            break
        utf16_all.append(m.group().decode("utf-16-le")[:_MAXLEN])
    truncated = len(ascii_all) > cap or len(utf16_all) > cap
    return {"ascii": ascii_all[:cap], "utf16": utf16_all[:cap], "truncated": truncated}


_URL = re.compile(r"https?://[^\s\"'<>\\]{4,200}", re.I)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,24}")
_REG = re.compile(
    r"(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U|CC))\\[^\s\"']{3,200}"
    r"|Software\\Microsoft\\Windows\\CurrentVersion\\Run\w*",
    re.I,
)
_PATH = re.compile(r"\b[A-Za-z]:\\[\w\\.\-$]{3,120}")

# Places a program sends stolen data to without owning a server: chat webhooks and bot APIs.
_DISCORD = re.compile(r"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[\w-]{20,100}", re.I)
_SLACK = re.compile(r"https?://hooks\.slack\.com/services/T\w{6,12}/B\w{6,12}/\w{20,30}", re.I)
_TELEGRAM = re.compile(r"api\.telegram\.org/bot(\d{8,10}):[A-Za-z0-9_-]{35}\b", re.I)
# Where web browsers and chat apps keep saved logins, cookies and tokens.
_BROWSER_DATA = re.compile(
    r"Local Storage\\leveldb|\\User Data\\(?:Default|Profile \d+)|\\(?:Login|Web) Data\b|\\Mozilla\\Firefox\\Profiles"
    r"|\blogins\.json\b|\bkey4\.db\b|\\(?:discord|discordptb|discordcanary)\\Local Storage", re.I)
_GATEWAY_EXT = re.compile(r"\.(?:php\d?|aspx?|cgi|bin)(?:[?#]|$)", re.I)


_MASK_OCTETS = {0, 128, 192, 224, 240, 248, 252, 254, 255}


def _valid_ip(s: str) -> bool:
    """A real host address: four octets 0-255, and not a value that is never a host.

    Dropped on purpose: 0.0.0.0, the broadcast address, netmasks (255.255.255.0 ...) and "x.0.0.0" (a version
    number or network address such as 1.0.0.0). These are common constants inside programs, not servers.
    """
    parts = [int(p) for p in s.split(".")]
    if not all(0 <= p <= 255 for p in parts):
        return False
    if parts[0] == 0 or parts[1:] == [0, 0, 0] or parts == [255, 255, 255, 255]:
        return False
    if all(p in _MASK_OCTETS for p in parts) and parts == sorted(parts, reverse=True):
        return False
    return True


_BORING_URL = re.compile(r"(?:ocsp|crl|pki|cacerts?|certs?)\.|(?:^|[./])(?:microsoft|windowsupdate|verisign|digicert|thawte|symcb|symcd|usertrust|sectigo|comodoca|"
                         r"globalsign|godaddy|entrust|geotrust|letsencrypt|w3|openssl|mozilla|apache|xmlsoap|purl|schemas\.openxmlformats)\.(?:com|org|net)", re.I)
_OID_PREFIX = ("2.5.", "1.3.6.", "1.2.840.", "2.16.840.", "1.3.14.", "2.23.")


def _mask(url: str) -> str:
    """A webhook URL carries its own secret. Keep the place and the id, hide the secret (last 4 characters stay to tell two apart)."""
    head, _, secret = url.rpartition("/")
    return f"{head}/****{secret[-4:]}"


def _is_gateway(u: str) -> bool:
    """A drop-point style URL: a script or blob name right under a bare IP address, or as the only path segment (host/gate.php).
    Documentation links such as vendor.com/help/index.aspx have deeper paths and are not reported."""
    rest = u.rstrip(".,;)]}'\"").split("://", 1)[-1]
    host, _, path = rest.partition("/")
    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path or not _GATEWAY_EXT.search(path + "?"):
        return False
    return "/" not in path or bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", host))


def _boring_url(u: str) -> bool:
    return bool(_BORING_URL.search(u))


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


def find_iocs(strings: dict) -> dict:
    text = list(strings["ascii"]) + list(strings["utf16"])
    urls, ips, emails, regs, paths = [], [], [], [], []
    hooks, browser = [], []
    for s in text:
        urls += _URL.findall(s)
        ips += [m for m in _IPV4.findall(s) if _valid_ip(m)]
        emails += _EMAIL.findall(s)
        regs += _REG.findall(s)
        paths += _PATH.findall(s)
        hooks += [_mask(h) for h in _DISCORD.findall(s) + _SLACK.findall(s)]
        hooks += [f"https://api.telegram.org/bot{m.group(1)}:****{m.group(0)[-4:]}" for m in _TELEGRAM.finditer(s)]
        browser += [m.group(0) for m in _BROWSER_DATA.finditer(s)]
    urls = [u for u in urls if not _boring_url(u) and not (_DISCORD.search(u) or _SLACK.search(u) or _TELEGRAM.search(u))]  # the secret is kept only masked, in exfil_endpoints
    ips = [i for i in ips if not _boring_ip(i)]
    return {
        "urls": _uniq(urls),
        "ipv4": _uniq(ips),
        "emails": _uniq(emails),
        "registry_keys": _uniq(regs),
        "file_paths": _uniq(paths),
        "exfil_endpoints": _uniq(hooks),
        "gateway_urls": _uniq([u for u in urls if _is_gateway(u)]),
        "browser_data_paths": _uniq(browser),
    }
