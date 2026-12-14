"""Make text from a hostile sample safe to show in markdown or hand to an AI client, and keep attacker secrets out of results."""
import hashlib
import re
import unicodedata

_URL = re.compile(r"\b(https?|ftps?)://", re.I)
_URL2 = re.compile(r"\b(wss?|file)://", re.I)
_DATA = re.compile(r"(?i)\bdata:(?=\S)")
_KEEP = "\n\r\t"


def _strip_invisible(t: str) -> str:
    """Control, format (zero-width, bidi, tag characters), line/paragraph separator and private-use characters."""
    return "".join(c for c in t if c in _KEEP or unicodedata.category(c) not in ("Cc", "Cf", "Zl", "Zp", "Co", "Cs"))


def defang_text(v: str) -> str:
    t = _strip_invisible(str(v))
    t = t.replace("`", "’").replace("](", "] (").replace("![", "! [").replace("<", "‹").replace(">", "›")
    t = _URL.sub(lambda m: m.group(1).lower().replace("t", "x", 2) + "://", t)  # http -> hxxp, https -> hxxps, ftp -> fxp
    t = _URL2.sub(lambda m: m.group(1).lower() + "[://]", t)
    t = _DATA.sub("data[:]", t)
    t = re.sub(r"(?i)javascript:", "javascript[:]", t)
    return t.replace("\r", " ").replace("\n", " ")


# ---- attacker secrets: a webhook URL or bot token in a sample is a live credential of someone else.
# They are replaced by a short hash tag at the moment strings are read, so the full value never reaches a result, a log, a report or an AI client.
_DISCORD = re.compile(r"(https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d{15,22}/)([\w-]{20,150})", re.I)
_SLACK = re.compile(r"(https?://hooks\.slack\.com/services/T\w{6,20}/B\w{6,20}/)(\w{20,60})", re.I)
_TELEGRAM = re.compile(r"(api\.telegram\.org/bot\d{6,12}:)([A-Za-z0-9_-]{30,60})(?![A-Za-z0-9_-])", re.I)
REDACTED_URL = re.compile(r"(?:https?://)?[\w.:/\-]*\[redacted:sha256-[0-9a-f]{8}\]", re.I)


def _tag(m) -> str:
    return m.group(1) + "[redacted:sha256-" + hashlib.sha256(m.group(2).encode("utf-8", "replace")).hexdigest()[:8] + "]"


def redact_secrets(text: str) -> str:
    for rx in (_DISCORD, _SLACK, _TELEGRAM):
        text = rx.sub(_tag, text)
    return text
