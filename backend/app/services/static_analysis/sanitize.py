"""Make text from a hostile sample safe to show in markdown or hand to an AI client."""
import re

_URL = re.compile(r"\b(https?|ftps?)://", re.I)
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁦-⁩﻿]")


def defang_text(v: str) -> str:
    t = _CTRL.sub("", str(v))
    t = t.replace("`", "’").replace("](", "] (").replace("![", "! [").replace("<", "‹").replace(">", "›")
    t = _URL.sub(lambda m: m.group(1).lower().replace("t", "x", 2) + "://", t)  # http -> hxxp, https -> hxxps, ftp -> fxp
    t = re.sub(r"(?i)javascript:", "javascript[:]", t)
    return t.replace("\r", " ").replace("\n", " ")
