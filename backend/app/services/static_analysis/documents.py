"""Documents, mails, scripts and archives: what in them can start something when a person opens them?

The question is the one an IT department gets every day: "somebody received this file, may they open it?". The answer has three steps
(block, check, quiet) and every step names the finding behind it. There is no score, and the verdict light is not used: the model behind
it knows Windows programs only. Bytes only: no macro, script or link is run, opened or fetched, and nothing is written to disk.
"""
import base64
import binascii
import email
import email.policy
import html
import io
import re
import struct
import zipfile
import zlib
from email.utils import getaddresses

import olefile

from app.services.static_analysis import deadline

DEPTH = 4             # a file in a mail in an archive ...
PARTS = 200           # files looked at in one run
PART_BYTES = 40 << 20
TOTAL_BYTES = 200 << 20
TEXT_BYTES = 4 << 20

ANSWER = {
    "block": ("Do not open it", "لا تفتحه", "Something in this file can start or fetch a program, or it is a known trick.", "يوجد في هذا الملف ما يمكنه تشغيل برنامج أو تنزيله، أو أنه خدعة معروفة."),
    "check": ("Ask before you open it", "اسأل قبل أن تفتحه", "Something in this file needs a person to look at it, or a part could not be read.", "يوجد في هذا الملف ما يحتاج إلى أن يراجعه شخص، أو جزء لم يمكن قراءته."),
    "quiet": ("Nothing found that starts by itself", "لم نجد شيئًا يعمل من تلقاء نفسه", "This is not proof that the file is safe: a new trick or a fault in the program that opens it is not seen here.", "هذا ليس دليلًا على أن الملف آمن: لا تظهر هنا خدعة جديدة أو ثغرة في البرنامج الذي يفتحه."),
}
STEPS = {
    "block": (["Keep the file for the IT or security team; do not forward it.", "Ask the sender by phone, not by answering the mail.", "Check the addresses in the file and block the bad ones in the mail filter and the firewall.", "If somebody opened it already: take that computer off the network and tell the security team."],
              ["احتفظ بالملف لفريق تقنية المعلومات أو الأمن ولا تُعد إرساله.", "اسأل المرسل بالهاتف، لا بالرد على الرسالة.", "راجع العناوين الموجودة في الملف واحجب الضار منها في مرشّح البريد والجدار الناري.", "إذا فتحه أحد بالفعل: افصل جهازه عن الشبكة وأبلغ فريق الأمن."]),
    "check": (["Ask the sender by phone whether they sent it and what it is for.", "Let IT read the findings before anyone opens it.", "If it must be opened: do it in an isolated VM, and keep macros off."],
              ["اسأل المرسل بالهاتف إن كان قد أرسله ولماذا.", "ليقرأ فريق تقنية المعلومات النتائج قبل أن يفتحه أحد.", "إذا كان لا بد من فتحه: افتحه في جهاز افتراضي معزول وأبقِ الماكرو مغلقًا."]),
    "quiet": (["If you did not expect the file, still ask the sender.", "Do not press \"Enable content\" and do not type a password because a document asks for it."],
              ["إذا لم تكن تتوقع الملف، فاسأل المرسل على أي حال.", "لا تضغط \"تمكين المحتوى\" ولا تكتب كلمة مرور لأن مستندًا طلبها."]),
}

_RUNS = re.compile(r"\.(?:exe|scr|com|pif|cpl|dll|msi|msix|appx|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|jar|reg|chm|settingcontent-ms|application|gadget|inf|sct|url|elf|sh|py)$", re.I)
_DOUBLE = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip|csv)\s*\.(?:exe|scr|com|pif|cpl|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|jar)$", re.I)
_SCRIPT = re.compile(r"\.(?:bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|sct|sh|py|pyw|reg|url|inf)$", re.I)

OFFICE_NAME = re.compile(r"\.(?:doc|xls|ppt)[xmb]$|\.(?:dot|xlt|pot|pps)[xm]$|\.(?:xla|ppa)m$|\.od[tspg]$|\.vsd[xm]$", re.I)
_AUTO = re.compile(r"\b(?:auto_?open|auto_?exec|auto_?close|auto_?new|document_?open|document_?close|document_?new|workbook_?open|workbook_?activate|workbook_?beforeclose|worksheet_activate|presentation_?open|\w+_(?:layout|painted|gotfocus|mousemove|beforenavigate2))\b", re.I)
_START = re.compile(r"\bshell\s*\(|\bshell\s+\w|wscript\.shell|shell\.application|shellexecute|createprocess|win32_process|\.exec\s*\(|\b(?:powershell|pwsh|mshta|rundll32|regsvr32|certutil|bitsadmin|wmic|cscript|wscript|msiexec|schtasks)\b|\bcmd(?:\.exe)?\s*/[ck]\b|start-process|invoke-expression|\biex\b|callbyname|\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.I)
_FETCH = re.compile(r"urldownloadtofile|xmlhttp|winhttp|internetopen|downloadfile|downloadstring|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\bcurl\b|\bwget\b|start-bitstransfer|net\.webclient", re.I)
_WRITE = re.compile(r"savetofile|adodb\.stream|createtextfile|for\s+binary|for\s+output|writeallbytes|out-file|set-content", re.I)
_HIDE = re.compile(r"frombase64string|strreverse|-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|-w(?:indowstyle)?\s+h(?:idden)?\b|\batob\s*\(|\bunescape\s*\(|fromcharcode|executeglobal|\beval\s*\(", re.I)
_CHR = re.compile(r"\bchrw?\$?\s*\(", re.I)
_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>()\[\]{}\\^`\x00-\x1f\u200b-\u202e]{4,300}", re.I)
_OWN = re.compile(r"^https?://(?:schemas\.(?:openxmlformats|microsoft|xmlsoap)\.(?:org|com)|www\.w3\.org|purl\.(?:org|oclc\.org)|ns\.adobe\.com|openoffice\.org|sheetjs\.openxmlformats\.org)(?:[/:]|$)", re.I)


class _Look:
    """One run: collects what was found, in every part, inside shared limits."""

    mailed = False    # the file came with a mail, so nobody expects a program in it
    password = None

    def __init__(self):
        self.findings, self.links, self.parts, self.unread = [], {}, [], []
        self.left, self.bytes = PARTS, TOTAL_BYTES

    def add(self, level, where, text):
        f = {"level": level, "where": where, "text": text}
        if f not in self.findings and len(self.findings) < 300:
            self.findings.append(f)

    def miss(self, where, why):
        if len(self.unread) < 60:
            self.unread.append({"where": where, "why": why})

    def link(self, where, url, how=""):
        url = url.rstrip(".,;:!?*")
        if len(self.links) < 500 and not _OWN.match(url) and url not in self.links:
            self.links[url] = {"url": url, "where": where, "how": how}

    def text_links(self, where, text, how=""):
        for m in _URL.finditer(text[:TEXT_BYTES]):
            self.link(where, html.unescape(m.group(0)), how)


def _short(s, n=80) -> str:
    s = " ".join(str(s).replace("\u27e6", "[").replace("\u27e7", "]").split())  # these signs mark a secret that MAMZO hid itself
    return s if len(s) <= n else s[:n - 1] + "…"


def _hits(rx, text, n=4) -> str:
    return ", ".join(list(dict.fromkeys(_short(m.group(0), 40) for m in rx.finditer(text)))[:n])


# ------------------------------------------------------------------ code: macros and scripts

def code(look, where, text, kind) -> None:
    """kind: "macro" (runs when the document allows it) or "script" (runs when it is opened)."""
    text = text[:TEXT_BYTES]
    auto, start, fetch, write, hide = (_hits(rx, text) for rx in (_AUTO, _START, _FETCH, _WRITE, _HIDE))
    hide = hide or (f"{len(_CHR.findall(text))} times Chr()" if len(_CHR.findall(text)) > 25 else "")
    look.text_links(where, text, f"in the {kind}")
    does = [t for t, v in ((f"starts programs ({start})", start), (f"fetches from the network ({fetch})", fetch), (f"writes files ({write})", write), (f"hides its text ({hide})", hide)) if v]
    if kind == "macro":
        if auto and (start or fetch and write or fetch and hide):
            look.add("high", where, f"A macro starts by itself ({auto}) and {', '.join(does)}.")
        elif start or fetch:
            look.add("warn", where, f"A macro {', '.join(does)}" + (f"; it starts by itself ({auto})." if auto else "; nothing shows that it starts by itself."))
        else:
            look.add("warn", where, "It holds macros" + (f" that start by themselves ({auto})" if auto else "") + ". No call that starts or fetches a program was found in them.")
    elif start and (fetch or hide) or fetch and (write or hide):
        look.add("high", where, f"The script {', '.join(does)}.")
    elif does:
        look.add("warn", where, f"The script {', '.join(does)}.")


def unpack_vba(data: bytes) -> bytes:
    """The compression of macro source (MS-OVBA 2.4.1). Stops at the first damaged chunk and returns what it has."""
    out, pos = bytearray(), 1
    if not data or data[0] != 1:
        return b""
    while pos + 2 <= len(data) and len(out) < TEXT_BYTES:
        head = struct.unpack_from("<H", data, pos)[0]
        if head >> 12 & 7 != 3:
            break
        end, base = min(len(data), pos + (head & 0xFFF) + 3), len(out)
        pos += 2
        if not head & 0x8000:
            out += data[pos:pos + 4096]
            pos += 4096
            continue
        while pos < end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[pos])
                    pos += 1
                    continue
                if pos + 2 > end:
                    return bytes(out)
                token, done = struct.unpack_from("<H", data, pos)[0], len(out) - base
                pos += 2
                bits = 4
                while 1 << bits < done:
                    bits += 1
                length, back = (token & 0xFFFF >> bits) + 3, (token >> 16 - bits) + 1
                if back > done:
                    return bytes(out)
                for _ in range(length):
                    out.append(out[-back])
    return bytes(out)


def _ole(look, where, data, depth, mail_ok=True) -> None:
    try:
        ole = olefile.OleFileIO(io.BytesIO(data), raise_defects=olefile.DEFECT_FATAL)
    except Exception:  # noqa: BLE001  a damaged container of a hostile file can fail in any way
        return look.miss(where, "the Office container is damaged and could not be read")
    names = [tuple(x) for x in ole.listdir()][:2000]
    low = {"/".join(n).lower() for n in names}

    def stream(n, limit=PART_BYTES):
        try:
            return ole.openstream(list(n)).read(limit)
        except Exception:  # noqa: BLE001
            return b""

    if mail_ok and any(n.startswith("__substg1.0_") or n == "__properties_version1.0" for n in low):
        return _msg(look, where, names, stream, depth)
    if "encryptedpackage" in low:
        return look.miss(where, "the document has a password, so its contents were NOT checked")
    found, project = False, any("vba" in n.split("/") or n.endswith("_vba_project") for n in low)
    for n in names:
        deadline.check()
        raw = stream(n)
        for m in re.finditer(rb"\x01[\s\S]{2}\x00Attribut", raw):
            src = unpack_vba(raw[m.start():]).decode("latin-1", "replace")
            body = "\n".join(x for x in src.splitlines() if not x.startswith("Attribute "))
            if body.strip():
                found = True
                code(look, f"{where}, macro {n[-1]}", body, "macro")
        last = n[-1].lower()
        if last in ("workbook", "book"):
            _xls(look, where, raw)
        elif last == "\x01ole10native":
            _native(look, where, raw, depth)
        elif last == "equation native":
            look.add("high", where, "It holds an object of the old Equation Editor, which was used for attacks for years (CVE-2017-11882). Microsoft removed that program.")
        elif last == "worddocument" and len(raw) > 12 and raw[11] & 1:
            return look.miss(where, "the document has a password, so its contents were NOT checked")
        elif last == "encryptedsummary":
            return look.miss(where, "the presentation has a password, so its contents were NOT checked")
        elif last == "powerpoint document":
            _ppt(look, where, raw, depth)
        elif last in ("worddocument", "1table", "0table") and re.search(rb"D\0?D\0?E\0?A\0?U\0?T\0?O", raw):
            look.add("high", where, "A field starts another program when the document is opened (DDEAUTO).")
    if project and not found:
        size = sum(len(stream(n)) for n in names if n[-1].lower() == "_vba_project")
        if size > 200:
            look.add("warn", where, "It has a macro project, but no macro text could be read. Empty projects look like this, and so do documents whose macro text was removed on purpose.")
    look.text_links(where, b" ".join(stream(n, 1 << 20) for n in names if n[-1].lower() in ("worddocument", "workbook", "powerpoint document")).replace(b"\0", b"").decode("latin-1"), "in the text")


def _ppt(look, where, raw, depth) -> None:
    """Objects and macros of an old presentation are containers of their own, packed inside the main stream."""
    for m in list(re.finditer(rb"[\x00\x10]\x00\x11\x10", raw))[:60]:
        size = struct.unpack_from("<I", raw, m.end())[0] if m.end() + 4 <= len(raw) else 0
        body = raw[m.end() + 4:m.end() + 4 + size]
        if m.group(0)[0] == 0x10:
            try:
                body = zlib.decompressobj().decompress(body[4:], PART_BYTES)
            except zlib.error:
                continue
        if body[:4] == b"\xd0\xcf\x11\xe0":
            _ole(look, where, body, depth + 1, False)


def _xls(look, where, raw) -> None:
    pos = 0
    while pos + 4 <= len(raw):
        rec, n = struct.unpack_from("<HH", raw, pos)
        if rec == 0x85 and n >= 8 and raw[pos + 9] == 1:
            hidden = raw[pos + 8] & 3
            look.add("high" if hidden else "warn", where, "It holds an Excel 4 macro sheet" + (" that is hidden" if hidden else "") + ". This old kind of macro can start programs.")
        elif rec == 0x2F:
            return look.miss(where, "the workbook has a password, so its contents were NOT checked")
        elif rec == 0x0A:
            return
        pos += 4 + n


def _native(look, where, raw, depth) -> None:
    """A file that was dragged into a document (OLE package): two names, then the bytes."""
    try:
        pos = 6
        names = []
        for _ in range(2):
            end = raw.index(b"\0", pos)
            names.append(raw[pos:end].decode("latin-1"))
            pos = end + 1
        pos += 4
        n = struct.unpack_from("<I", raw, pos)[0]
        pos += 4 + n
        size = struct.unpack_from("<I", raw, pos)[0]
        data = raw[pos + 4:pos + 4 + size]
    except (ValueError, struct.error):
        return look.miss(where, "a file inside the document could not be read")
    part(look, f"{where} › {_name(names[1] or names[0])}", _name(names[0] or names[1]), data, depth + 1, "a file placed inside the document")


def _name(s) -> str:
    return _short(re.split(r"[\\/]", str(s or ""))[-1] or "unnamed", 90)


# ------------------------------------------------------------------ Office documents made of XML, and archives

def _zip(look, where, name, data, depth) -> None:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = z.infolist()
    except Exception:  # noqa: BLE001
        return look.miss(where, "the archive is damaged and could not be read")
    names = {i.filename.lower() for i in infos}
    office = "[content_types].xml" in names or "mimetype" in names and "content.xml" in names

    def read(i, limit=PART_BYTES):
        if i.flag_bits & 1 and not look.password:
            return None
        if i.file_size > limit or look.bytes <= 0:
            return False
        try:
            with z.open(i, pwd=look.password if i.flag_bits & 1 else None) as f:
                got = f.read(limit + 1)
        except Exception:  # noqa: BLE001
            return False
        look.bytes -= len(got)
        return got if len(got) <= limit else False

    if not office:
        locked = 0
        for i in infos:
            if i.is_dir():
                continue
            if look.left <= 0:
                look.miss(where, f"only the first {PARTS} files were looked at")
                break
            got = read(i)
            if got is None:
                locked += 1
                if _RUNS.search(i.filename):
                    look.add("high" if look.mailed else "warn", f"{where} › {_name(i.filename)}", "An archive with a password holds a file that runs. Passwords are used to get such files past the mail filter.")
            elif got is False:
                look.miss(f"{where} › {_name(i.filename)}", "too large or damaged, not looked at")
            else:
                part(look, f"{where} › {_name(i.filename)}", _name(i.filename), got, depth + 1, "a file in the archive")
        if locked:
            look.miss(where, f"{locked} file(s) have a password and were NOT checked")
        return
    if len(infos) > 5000:
        look.miss(where, "the document has more than 5,000 parts; only the first were looked at")
    for i in infos[:5000]:
        deadline.check()
        n = i.filename.lower()
        base = n.split("/")[-1]
        if n.endswith(".rels"):
            _rels(look, where, (read(i, TEXT_BYTES) or b"").decode("utf-8", "replace"))
        elif base in ("vbaproject.bin", "vbaprojectsignature.bin"):
            if base == "vbaproject.bin":
                before = len(look.findings)
                _ole(look, where, read(i) or b"", depth, False)
                if len(look.findings) == before:
                    look.add("warn", where, "It holds a macro project.")
        elif "/macrosheets/" in n and n.endswith((".xml", ".bin")):
            text = (read(i, TEXT_BYTES) or b"").decode("utf-8", "replace")
            look.add("high" if re.search(r"<f[^>]*>[^<]*(?:EXEC|CALL|REGISTER|FORMULA|RUN)\s*\(", text, re.I) else "warn", where, "It holds an Excel 4 macro sheet. This old kind of macro can start programs.")
        elif "/externallinks/" in n and n.endswith(".bin"):
            text = (read(i, TEXT_BYTES) or b"").replace(b"\0", b" ").decode("latin-1").replace(" ", "")
            if re.search(r"(?<![a-z])(?:cmd|powershell|mshta|wscript|rundll32)(?![a-z])", text, re.I):
                look.add("high", where, "The workbook takes data from a program that runs commands (DDE).")
        elif "/embeddings/" in n or n.startswith(("object ", "object/")):
            got = read(i)
            if not got:
                look.miss(f"{where} › {base}", "too large or damaged, not looked at")
            elif got[:4] == b"\xd0\xcf\x11\xe0":
                _ole(look, f"{where} › {base}", got, depth + 1, False)
            else:
                part(look, f"{where} › {base}", base, got, depth + 1, "a file placed inside the document")
        elif "/activex/" in n and n.endswith(".bin"):
            look.add("warn", where, "It holds an ActiveX control, a small program part that the document can start.")
        elif n.endswith(".xml") and re.match(r"(?:word|xl|ppt|content\.xml|scripts|basic)", n):
            text = (read(i, TEXT_BYTES * 4) or b"").decode("utf-8", "replace")
            fields = html.unescape("".join(re.findall(r"<w:instrText[^>]*>([^<]*)", text)) + " " + " ".join(re.findall(r'w:instr="([^"]*)', text)))
            if re.search(r"\bDDE(?:AUTO)?\b", fields):
                look.add("high", where, f"A field starts another program when the document is opened (DDE): {_short(fields[fields.upper().index('DDE'):], 120)}")
            if "<ddelink" in text.lower():
                m = re.search(r'ddeService="([^"]*)"[^>]*ddeTopic="([^"]*)', text)
                svc = (m.group(1) if m else "").lower()
                look.add("high" if svc in ("cmd", "powershell", "mshta", "msexcel") else "warn", where, f"The workbook takes data from another program (DDE): {_short(' '.join(m.groups()) if m else '', 120)}")
            if "<script:module" in text and "basic" in n:
                code(look, f"{where}, macro {base}", html.unescape(re.sub(r"<[^>]+>", "", text)), "macro")
            look.text_links(where, re.sub(r"<[^>]+>", " ", html.unescape(text)) if len(text) < TEXT_BYTES else "", "in the text")
        elif n.startswith("customui/") and "onload=" in (read(i, TEXT_BYTES) or b"").decode("utf-8", "replace").lower():
            look.add("info", where, "Its own menu calls a macro when the document is opened.")


def _rels(look, where, xml) -> None:
    for tag in re.findall(r"<Relationship\b[^>]*>", xml, re.I):
        a = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', tag))
        if a.get("TargetMode", "").lower() != "external":
            continue
        kind, to = a.get("Type", "").rsplit("/", 1)[-1].lower(), html.unescape(a.get("Target", ""))
        web = to.lower().startswith(("http:", "https:", "ftp:", "mhtml:")) or to.startswith("\\\\") and "." in to[2:].split("\\")[0]
        if kind == "hyperlink":
            if web:
                look.link(where, to, "a link to click")
            continue
        if web:
            look.link(where, to, f"loaded by the document ({kind})")
        if kind == "attachedtemplate":
            look.add("high" if web else "info", where, f"The document loads its template from {'the internet' if web else 'another place'}: {_short(to, 120)}" + (". The template can hold macros." if web else ""))
        elif kind in ("oleobject", "frame", "subdocument", "package", "externallinkpath", "xlexternallinkpath"):
            look.add("high" if web and kind in ("oleobject", "frame") else "info", where, f"The document loads a part from outside ({kind}): {_short(to, 120)}")
        elif kind == "image" and web:
            look.add("info", where, f"A picture is loaded from the internet, which tells the sender that the document was opened: {_short(to, 120)}")


# ------------------------------------------------------------------ RTF, PDF, OneNote, HTML, shortcuts, mail

def _rtf(look, where, data, depth) -> None:
    text = data.decode("latin-1")
    for m in list(re.finditer(r"\\\*?\s*\\?objdata\b", text))[:40]:
        deadline.check()
        chunk = text[m.end():m.end() + 8_000_000]
        end = chunk.find("\\objdata", 1)
        digits = re.sub(r"\\'..|\\[a-z]+-?\d* ?|[^0-9a-fA-F]", "", chunk[:end if end > 0 else None].split("}", 1)[0] if "{" not in chunk[:200] else re.sub(r"\{[^{}]*\}", "", chunk))
        raw = binascii.unhexlify(digits[:len(digits) // 2 * 2])
        low = raw[:4096].lower()
        if b"equation" in low:
            look.add("high", where, "It holds an object of the old Equation Editor, which was used for attacks for years (CVE-2017-11882). Microsoft removed that program.")
        at = raw.find(b"\xd0\xcf\x11\xe0")
        if at >= 0:
            _ole(look, where, raw[at:], depth + 1, False)
        elif b"package" in low:
            p = raw.lower().index(b"package") + 8
            _native(look, where, b"\0\0\0\0" + raw[p + 12:], depth)
        elif raw:
            look.add("info", where, "It holds an object of another program.")
    if re.search(r"\\objupdate\b", text):
        look.add("warn", where, "An object in it is refreshed when the document is opened, without a click.")
    m = re.search(r"\\\*\\template\s+([^}]{5,300})", text)
    if m and re.match(r"https?:|\\\\\\\\", m.group(1).strip()):
        look.add("high", where, f"The document loads its template from the internet: {_short(m.group(1), 120)}")
    if re.search(r"\bDDEAUTO\b", text):
        look.add("high", where, "A field starts another program when the document is opened (DDEAUTO).")
    look.text_links(where, text, "in the text")


_STREAM = re.compile(rb"stream\r?\n")


def _pdf(look, where, data, depth) -> None:
    heads, scripts, budget = [], [], 60 << 20
    pos = 0
    for n, m in enumerate(_STREAM.finditer(data)):
        if n % 200 == 0:
            deadline.check()
        if m.start() < pos or n > 20000:
            continue
        head = data[max(pos, data.rfind(b"obj", pos, m.start())):m.start()]
        heads.append(data[pos:m.start()])
        end = data.find(b"endstream", m.end())
        end = len(data) if end < 0 else end
        pos = end
        names = _pdf_names(head)
        wants = b"/ObjStm" in names or b"/EmbeddedFile" in names or b"/JavaScript" in names or b"/JS" in names or not re.search(rb"/(?:Image|Font|XObject|Metadata|XRef|FontFile\d?)\b|/Length1\b", names)
        if not wants or budget <= 0:
            continue
        body = data[m.end():end]
        if b"/FlateDecode" in names or b"/Fl" in names:
            try:
                d = zlib.decompressobj()
                body = d.decompress(body, 8 << 20)
            except zlib.error:
                continue
        budget -= len(body)
        if b"/EmbeddedFile" in names:
            part(look, f"{where} › attached file", "attached file", body, depth + 1, "a file attached to the PDF")
        elif b"/ObjStm" in names:
            heads.append(body)
        elif re.search(rb"\b(?:app\.|this\.|eval|unescape|util\.printf|function\s*\()", body[:200000]) and b" re\n" not in body[:2000]:
            scripts.append(body.decode("latin-1"))
    heads.append(data[pos:])
    body = _pdf_names(b"\n".join(heads))
    has = lambda n: re.search(rb"/" + n + rb"(?![A-Za-z0-9])", body)  # noqa: E731
    if has(b"Encrypt"):
        look.miss(where, "the PDF is encrypted, so scripts and links in it may not be seen")
    if has(b"Launch"):
        what = re.search(rb"/Launch[\s\S]{0,300}?/F\s*(?:<<[\s\S]{0,60}?/F\s*)?\(([^)]{1,200})", body)
        name = what.group(1).decode("latin-1") if what else ""
        look.add("warn" if re.search(r"\.(?:pdf|html?|txt)$", name, re.I) else "high", where, "An action in it starts another program or file" + (f": {_short(what.group(1).decode('latin-1'), 100)}" if what else "") + ".")
    auto = has(b"OpenAction") or has(b"AA")
    if has(b"JavaScript") or has(b"JS"):
        text = "\n".join(scripts) + " ".join(x.decode("latin-1") for x in re.findall(rb"/JS\s*\(((?:[^()\\]|\\.|\([^()]*\)){0,20000})", body))
        bad = re.search(r"unescape|fromCharCode|eval\s*\(|util\.printf|exportDataObject|launchURL|submitForm|getAnnots", text)
        look.add("high" if auto and bad and re.search(r"exportDataObject|util\.printf|unescape|eval", bad.group(0)) else "warn", where, "It holds JavaScript" + (" that can start when the PDF is opened" if auto else "") + (f" and uses {bad.group(0).strip('( ')}" if bad else "") + ". Forms use it too.")
    if has(b"RichMedia") or has(b"Flash"):
        look.add("warn", where, "It holds Flash or other media that can run code.")
    if has(b"SubmitForm"):
        look.add("info", where, "A form in it sends what is typed to an address.")
    for m in re.findall(rb"/URI\s*\(((?:[^()\\]|\\.){4,600})\)", body)[:400]:
        look.link(where, re.sub(r"\\([()\\])", r"\1", m.decode("latin-1")), "a link to click")


def _pdf_names(b: bytes) -> bytes:
    """/J#61vaScript is /JavaScript."""
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), b) if b"#" in b else b


def _onenote(look, where, data, depth) -> None:
    guid = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
    at = data.find(guid)
    n = 0
    while at >= 0 and n < 60:
        try:
            size = struct.unpack_from("<Q", data, at + 16)[0]
        except struct.error:
            break
        body = data[at + 36:at + 36 + min(size, PART_BYTES)]
        if body[:4] not in (b"\x89PNG", b"\xff\xd8\xff\xe0", b"\xff\xd8\xff\xe1", b"GIF8"):
            text = body[:200000].decode("utf-8", "replace") if b"\0" not in body[:200] else ""
            if text and (_START.search(text) or _FETCH.search(text)):
                look.add("high", where, "A file inside the notebook runs commands when it is clicked.")
            part(look, f"{where} › attached file", "attached file", body, depth + 1, "a file attached to the notebook")
        n += 1
        at = data.find(guid, at + 36)
    text = data.replace(b"\0", b"").decode("latin-1")
    look.text_links(where, text, "in the text")


_TLD = re.compile(r"\.(?:com|org|net|edu|gov|mil|int|info|biz|io|app|dev|online|site|shop|store|xyz|top|club|bank|cloud|tech|live|icu|link|click|ac|ae|at|au|be|bg|br|by|ca|ch|cl|cn|co|cz|de|dk|ee|eg|es|eu|fi|fr|gr|hk|hu|id|ie|il|in|iq|ir|is|it|jo|jp|ke|kr|kw|lb|ly|ma|me|mx|my|ng|nl|no|nz|om|ph|pk|pl|pt|qa|ro|rs|ru|sa|sd|se|sg|si|sk|su|sy|th|tn|tr|tv|tw|ua|uk|us|vn|ye|za)$", re.I)


def _html(look, where, text, attached, mail=False) -> None:
    low = text.lower()
    blob = re.search(r"[A-Za-z0-9+/]{4000,}", text)
    if re.search(r"createobjecturl|mssaveoropenblob|mssaveblob", low) and (blob or "atob" in low) or re.search(r"""href=["']data:application/(?:zip|octet|x-)""", low):
        look.add("high", where, "The page builds a file by itself and gives it to the browser to save. This gets programs past mail filters (HTML smuggling).")
    elif attached and re.search(r"\b(?:atob|unescape|eval|document\.write)\s*\(", low) and (blob or re.search(r"[A-Za-z0-9+/%\\x]{1500,}", text)):
        look.add("high", where, "The attached page hides its real content and writes it when it is opened.")
    if re.search(r"""<input[^>]+type=["']?password""", low):
        to = re.search(r"""<form[^>]+action=["']?(https?://[^"'\s>]+)""", text, re.I)
        look.add("high" if attached else "warn", where, "The page asks for a password" + (f" and sends it to {_short(to.group(1), 100)}" if to else "") + (". A real company does not send its sign-in page as a file." if attached else "."))
    for href, shown in re.findall(r"""<a\b[^>]*href=["']?([^"'\s>]+)[^>]*>([\s\S]{0,400}?)</a>""", text, re.I)[:400]:
        href, shown = html.unescape(href), _short(html.unescape(re.sub(r"<[^>]+>", "", shown)), 200)
        if not href.lower().startswith(("http:", "https:")):
            continue
        look.link(where, href, "a link to click")
        seen = re.fullmatch(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/:?].*)?", shown, re.I)
        real = re.match(r"https?://(?:[^/@]*@)?([^/:?#]+)", href, re.I)
        if seen and not _TLD.search(seen.group(1)):
            seen = None  # the name of a file or a program part
        if seen and real and _base(seen.group(1)) != _base(real.group(1)):
            look.add("high" if mail else "warn", where, f"A link shows {seen.group(1)} but leads to {real.group(1)}.")
        if real and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", real.group(1)):
            look.add("warn", where, f"A link leads to a bare address: {real.group(1)}.")
        if real and "xn--" in real.group(1).lower():
            look.add("warn", where, f"A link leads to a name with letters of another alphabet: {real.group(1)}.")


def _base(host) -> str:
    p = host.lower().strip(".").split(".")
    return ".".join(p[-3:] if len(p) > 2 and len(p[-1]) == 2 and p[-2] in ("co", "com", "org", "net", "gov", "edu", "ac") else p[-2:])


def _lnk(look, where, data) -> None:
    text = data.replace(b"\0", b"").decode("latin-1")
    does = _hits(_START, text) or _hits(_FETCH, text)
    look.add("high" if does else "warn", where, "It is a Windows shortcut" + (f" that runs {does}." if does else ". A shortcut can start any command; its icon can be that of a document."))
    look.text_links(where, text, "in the shortcut")


def _mail(look, where, data, depth) -> dict:
    msg = email.message_from_bytes(data, policy=email.policy.default)

    def head(n):
        try:
            return _short(msg.get(n) or "", 300)
        except Exception:  # noqa: BLE001  damaged headers
            return ""

    texts, files = [], []
    for p in list(msg.walk())[:400]:
        if p.is_multipart() and p.get_content_type() != "message/rfc822":
            continue
        try:
            fn = p.get_filename()
        except Exception:  # noqa: BLE001
            fn = None
        if p.get_content_type() == "message/rfc822":
            inner = p.get_payload()
            files.append((fn or "attached mail.eml", inner[0].as_bytes() if isinstance(inner, list) and inner else b""))
            break
        try:
            raw = p.get_payload(decode=True) or b""
        except Exception:  # noqa: BLE001
            raw = b""
        if fn or p.get_content_disposition() == "attachment":
            files.append((fn or "unnamed", raw))
        elif p.get_content_type() in ("text/plain", "text/html"):
            try:
                t = raw.decode(p.get_content_charset() or "utf-8", "replace")
            except LookupError:
                t = raw.decode("utf-8", "replace")
            texts.append((p.get_content_type(), t))
    return _letter(look, where, head("From"), head("Reply-To"), head("Subject"), head("Date"), head("Authentication-Results"), texts, files, depth)


def _letter(look, where, sender, reply, subject, date, auth, texts, files, depth) -> dict:
    def addr(s):
        a = [x[1] for x in getaddresses([s]) if "@" in x[1]]
        return a[0].lower() if a else ""

    a, b = addr(sender), addr(reply)
    if a and b and _base(a.split("@")[-1]) != _base(b.split("@")[-1]):
        look.add("warn", where, f"The mail comes from {a}, but an answer goes to {b}.")
    shown = re.search(r"[\w.+-]+@([\w-]+\.)+[a-z]{2,}", sender.split("<")[0], re.I)
    if shown and a and _base(shown.group(0).split("@")[-1]) != _base(a.split("@")[-1]):
        look.add("high", where, f"The name of the sender shows {shown.group(0)}, but the mail comes from {a}.")
    failed = re.findall(r"\b(spf|dkim|dmarc)=(fail|softfail|permerror)\b", auth, re.I)
    if failed:
        look.add("high" if any(k.lower() == "dmarc" and v.lower() == "fail" for k, v in failed) else "warn", where, "The mail server could not confirm the sender: " + ", ".join(f"{k.upper()} {v.lower()}" for k, v in dict(failed).items()) + ".")
    look.mailed = True
    for kind, t in texts:
        if kind == "text/html":
            _html(look, where, t[:TEXT_BYTES], False, True)
        else:
            look.text_links(where, t, "in the text")
    for fn, raw in files[:100]:
        part(look, f"{where} › {_name(fn)}", _name(fn), raw, depth + 1, "an attachment")
    return {"From": sender, "Reply to": reply, "Subject": subject, "Date": date, "Attachments": ", ".join(_name(f) for f, _ in files[:30])}


def _msg(look, where, names, stream, depth) -> None:
    get = {}
    for n in names:
        get["/".join(n).lower()] = n

    def text(tag, base=""):
        for t, enc in (("001f", "utf-16-le"), ("001e", "latin-1")):
            n = get.get(f"{base}__substg1.0_{tag}{t}")
            if n:
                return stream(n, TEXT_BYTES).decode(enc, "replace").rstrip("\0")
        return ""

    files = []
    for d in sorted({k.split("/")[0] for k in get if k.startswith("__attach_version1.0_")})[:100]:
        n = get.get(f"{d}/__substg1.0_37010102")
        files.append((text("3707", d + "/") or text("3704", d + "/") or "unnamed", stream(n) if n else b""))
        if not n:
            look.miss(f"{where} › {_name(files[-1][0])}", "an attached item could not be read")
    n = get.get("__substg1.0_10130102")
    texts = [("text/plain", text("1000"))] + ([("text/html", stream(n, TEXT_BYTES).decode("utf-8", "replace"))] if n else [])
    heads = text("007d")
    find = lambda k: _short((re.search(rf"^{k}:((?:.|\n[ \t])*)", heads, re.I | re.M) or [0, ""])[1], 300)  # noqa: E731
    look.mail = _letter(look, where, find("From") or f"{text('0c1a')} <{text('5d01') or text('0c1f')}>", find("Reply-To"), text("0037"), find("Date"), find("Authentication-Results"), texts, files, depth)


# ------------------------------------------------------------------ one file, whatever it is

def part(look, where, name, data, depth, role) -> None:
    from app.services.static_analysis import inspector

    if look.left <= 0:
        return
    look.left -= 1
    deadline.check()
    ident = inspector.identify(data) if data else {"format": "EMPTY", "description": "empty file"}
    fmt = ident["format"]
    look.parts.append({"name": where, "type": ident["description"], "size": len(data)})
    if fmt in ("PE", "ELF", "MACHO") or fmt == "MSI":
        look.add("high" if look.mailed or "archive" not in role else "warn", where, f"It is a program ({ident['description']}), sent as {role}." + (" Its name makes it look like a document." if _DOUBLE.search(name) or not _RUNS.search(name) and "." in name else ""))
        return
    if _DOUBLE.search(name):
        look.add("high", where, "The name has two endings, so that a file that runs looks like a document.")
    if "\u202e" in name or "\\u202e" in name:
        look.add("high", where, "The name holds a hidden sign that turns the letters round, so that the ending looks harmless.")
    if depth > DEPTH:
        return look.miss(where, f"more than {DEPTH} levels deep, not looked at")
    dispatch(look, where, name, data, fmt, depth, role)


def dispatch(look, where, name, data, fmt, depth, role="") -> None:
    if fmt == "HUGE":
        return look.miss(where, "documents in an archive above 200 MB are not looked at; take them out and check them one by one")
    low = name.lower()
    text = data[:TEXT_BYTES].decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace") if fmt in ("TEXT", "SCRIPT", "UNKNOWN") else ""
    if data[:8] == b"L\0\0\0\x01\x14\x02\0":
        _lnk(look, where, data)
    elif fmt == "OLE":
        _ole(look, where, data, depth)
    elif fmt == "ZIP":
        _zip(look, where, name, data, depth)
    elif fmt == "RTF":
        _rtf(look, where, data, depth)
    elif fmt == "PDF":
        _pdf(look, where, data, depth)
    elif data[:4] == b"\xe4\x52\x5c\x7b":
        _onenote(look, where, data, depth)
    elif data[0x8001:0x8006] == b"CD001":
        look.add("warn", where, "It is a disc image. Windows opens it like a folder, and files from it do not carry the warning for files from the internet.")
        look.miss(where, "the files in a disc image are not looked at")
    elif fmt in ("RAR", "7Z", "GZIP", "BZIP2", "XZ"):
        look.miss(where, f"MAMZO does not open {fmt} archives, so the contents were NOT checked")
    elif _SCRIPT.search(low) or fmt == "SCRIPT":
        if depth:
            look.add("warn", where, f"It is a script or a file that runs, sent as {role}.")
        code(look, where, text, "script")
    elif re.match(r"\s*(?:[\w-]+:[^\n]*\r?\n(?:[ \t][^\n]*\r?\n)*){3}", text) and re.search(r"^(?:from|received|mime-version|subject):", text[:20000], re.I | re.M) and (low.endswith((".eml", ".mht", ".mhtml")) or re.search(r"^(?:received|message-id):", text[:20000], re.I | re.M)):
        look.mail = _mail(look, where, data, depth)
    elif low.endswith((".htm", ".html", ".xhtml", ".svg", ".mht", ".shtml")) or re.match(r"\s*(?:<!doctype html|<html|<svg)", text, re.I):
        _html(look, where, text, True)
        if low.endswith(".svg") and "<script" in text.lower():
            look.add("high" if depth else "warn", where, "The picture holds a script that runs when it is opened in a browser.")
    elif low.endswith(".iqy") or text.startswith("ID;") and re.search(r"^(?:O;[^\n]*\bE\b|NN;[^\n]*auto_?open)|\bEXEC\(|\bCALL\(", text, re.I | re.M):
        look.add("high", where, "Excel opens this file and can fetch or run something because of it.")
        look.text_links(where, text, "in the file")
    elif text:
        look.text_links(where, text, "in the text")


def examine(name: str, data: bytes, ident: dict, password: bytes | None = None) -> dict:
    """The answer for one file, with what was found and what could not be read."""
    look = _Look()
    look.mail, look.password = None, password
    try:
        dispatch(look, name, name, data, ident["format"], 0)
    except deadline.AnalysisTimeout:
        look.miss(name, "the time limit was reached, the rest was not looked at")
    levels = {f["level"] for f in look.findings}
    step = "block" if "high" in levels else "check" if "warn" in levels or look.unread else "quiet"
    order = {"high": 0, "warn": 1, "info": 2}
    look.findings.sort(key=lambda f: order[f["level"]])
    en, ar, why_en, why_ar = ANSWER[step]
    return {"step": step, "label_en": en, "label_ar": ar, "why_en": why_en, "why_ar": why_ar, "do_en": STEPS[step][0], "do_ar": STEPS[step][1],
            "findings": look.findings, "links": list(look.links.values()), "parts": look.parts, "unread": look.unread, "mail": look.mail}


def is_shortcut(data: bytes) -> bool:
    return data[:8] == b"L\0\0\0\x01\x14\x02\0"


def raise_to_block(a: dict, where: str, text: str) -> dict:
    en, ar, why_en, why_ar = ANSWER["block"]
    return {**a, "step": "block", "label_en": en, "label_ar": ar, "why_en": why_en, "why_ar": why_ar, "do_en": STEPS["block"][0], "do_ar": STEPS["block"][1],
            "findings": [{"level": "high", "where": where, "text": text}] + a["findings"]}


_KINDS = (("word/", "Word document"), ("xl/", "Excel workbook"), ("ppt/", "PowerPoint presentation"), ("visio/", "Visio drawing"))


def kind_of(data: bytes) -> str | None:
    """Office documents made of XML are ZIP files; people want to read "Word document"."""
    try:
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()[:3000]
    except Exception:  # noqa: BLE001
        return None
    if "[Content_Types].xml" in names:
        return next((k for p, k in _KINDS if any(n.startswith(p) for n in names)), None)
    return "OpenDocument file" if "mimetype" in names and "content.xml" in names else None
