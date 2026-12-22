"""Make text from a hostile sample safe to show in markdown or hand to an AI client, and keep attacker secrets out of results."""
import hashlib
import re
import unicodedata
from urllib.parse import unquote

_URL = re.compile(r"\b(https?|ftps?)://", re.I)
_URL2 = re.compile(r"\b(wss?|file)://", re.I)
_DATA = re.compile(r"(?i)\b(?:data|vbscript|mailto|tel):(?=\S)")
_KEEP = "\n\r\t"
_JOINERS = "\u200c\u200d"  # needed by Persian, Arabic and Indic text and emoji sequences


def _strip_invisible(t: str, joiners: bool = False) -> str:
    """Control, format (zero-width, bidi, tag characters), line/paragraph separator and private-use characters."""
    return "".join(c for c in t if c in _KEEP or (joiners is False and c in _JOINERS) or unicodedata.category(c) not in ("Cc", "Cf", "Zl", "Zp", "Co", "Cs"))


# ---- attacker secrets: a webhook URL or bot token in a sample is a live credential of someone else.
# They are replaced by a short hash tag, so the full value never reaches a result, a log, a report or an AI client.
_DISCORD = re.compile(r"((?<![\w-])(?:https?://)?(?:[\w-]+\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d{5,25}[^\w\u27e6]{1,3})([\w.~/+=-]{8,})", re.I)
_SLACK = re.compile(r"((?<![\w-])(?:https?://)?hooks\.slack\.com/services/T\w{4,30}/B\w{4,30}[^\w\u27e6]{1,3})(\w{8,})", re.I)
_TELEGRAM = re.compile(r"(\bbot\d{6,12}:)([A-Za-z0-9_-]{20,})", re.I)
_TG_BARE = re.compile(r"(?<![\w:-])(\d{8,10}:)(AA[\w-]{33})(?![\w-])")
_TAIL = re.compile(r"((?:webhooks/\d{5,25}[^\w\u27e6]{1,3}|\bbot\d{6,12}:|services/T\w{4,30}/B\w{4,30}[^\w\u27e6]{1,3}))([\w.~-]{1,})(?:\u2026)?$", re.I)  # a secret cut at a string limit
_OPEN, _CLOSE = "\u27e6", "\u27e7"
REDACTED_URL = re.compile(r"(?:https?://)?[\w.:/\-]*" + _OPEN + r"redacted:sha256-[0-9a-f]{8}" + _CLOSE, re.I)


def _tag(m) -> str:
    return m.group(1) + _OPEN + "redacted:sha256-" + hashlib.sha256(m.group(2).encode("utf-8", "replace")).hexdigest()[:8] + _CLOSE


_QUICK = re.compile(r"webhooks|services[/\\]T|bot\d|\d:AA", re.I)


def redact_secrets(text: str) -> str:
    """Idempotent and linear in the length of the text. Call it BEFORE cutting a string to a length limit.
    Escaped slashes, percent-encoding, fullwidth letters and zero-width characters are undone on a working copy; when a secret is
    found, the cleaned and redacted copy is returned, otherwise the text is returned untouched."""
    if not text or not _QUICK.search(text):
        if text and (not text.isascii() or "%" in text or "\\/" in text):
            pass  # the encoded forms below may still hide a keyword: fall through
        else:
            return text
    work = text
    if not work.isascii():
        work = _strip_invisible(unicodedata.normalize("NFKC", work), joiners=True)
    if "\\/" in work:
        work = work.replace("\\/", "/")
    if "\\" in work and re.search(r"(?i)webhooks\\|services\\", work):
        work = work.replace("\\", "/")  # backslash-separated path
    for _ in range(3):
        if "%" not in work:
            break
        un = unquote(work)
        if un == work:
            break
        work = un
    if not _QUICK.search(work):
        return text
    out = work
    for rx in (_DISCORD, _SLACK, _TELEGRAM, _TG_BARE, _TAIL):
        out = rx.sub(_tag, out)
    return out if out != work else text


def scrub(text: str) -> str:
    """For text read from a sample: the redaction marker characters are removed first, so a sample cannot forge a redacted endpoint."""
    return redact_secrets(text.replace(_OPEN, "[").replace(_CLOSE, "]"))


def defang_text(v: str) -> str:
    t = unicodedata.normalize("NFKC", str(v))
    full = _strip_invisible(t, joiners=True)  # zero-width characters cannot hide a secret
    red = redact_secrets(full)
    t = red if red != full else _strip_invisible(t)
    t = t.replace("`", "\u2019").replace("](", "] (").replace("![", "! [").replace("<", "\u2039").replace(">", "\u203a")
    t = _URL.sub(lambda m: m.group(1).lower().replace("t", "x", 2) + "://", t)  # http -> hxxp, https -> hxxps, ftp -> fxp
    t = _URL2.sub(lambda m: m.group(1).lower() + "[://]", t)
    t = _DATA.sub(lambda m: m.group(0)[:-1] + "[:]", t)
    t = re.sub(r"(?i)javascript:", "javascript[:]", t)
    t = re.sub(r"(?i)\bwww\.", "www[.]", t)
    return t.replace("\r", " ").replace("\n", " ")


_TURN = re.compile("[\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


def visible(text: str) -> str:
    """Characters that turn the text around, or that nobody can see, are written as codes: a name must not look like another name."""
    return _TURN.sub(lambda m: f"\\u{ord(m[0]):04x}", text)
