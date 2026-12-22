"""Process Monitor CSV export: what the chosen process did, in time order, with the CSV record number of every event."""
import csv
import io
import ntpath
import re
from collections import Counter
from datetime import date, datetime, timedelta

from app.services.static_analysis import deadline
from app.services.static_analysis.sanitize import scrub

NEED = {"process name", "pid", "operation", "path", "result"}
MAX_ROWS = 400
_TIME = re.compile(r"(\d{1,2}):(\d{2}):(\d{2})(?:[.,٫](\d{1,7}))?")
_DOTTIME = re.compile(r"^\D*(\d{1,2})\.(\d{2})\.(\d{2})(?:[,.](\d{1,7}))?\D*$")  # Finnish and Danish: 15.04.05
_PM = re.compile(r"^(?:p\.?\s?m?\.?|م|오후|下午|午後|ch|μμ|μ\.μ\.|du\.|mj\.?|md\.?)$", re.I)  # the word beside a 12-hour time, in the languages of Windows
_AM = re.compile(r"^(?:a\.?\s?m?\.?|ص|오전|上午|午前|sa|πμ|π\.μ\.|de\.|pd\.?)$", re.I)
MAX_NAMES = 20_000
GROUPS = {
    "file_writes": ("WriteFile",), "file_deletes_renames": ("SetDispositionInformationFile", "SetDispositionInformationEx", "SetRenameInformationFile", "SetRenameInformationEx"),
    "registry_writes": ("RegSetValue", "RegCreateKey", "RegDeleteValue", "RegDeleteKey"), "processes": ("Process Create", "Process Start", "Process Exit"),
    "network": ("TCP Connect", "TCP Reconnect", "TCP Send", "TCP Receive", "TCP Disconnect", "UDP Send", "UDP Receive"), "modules": ("Load Image",),
}
_GROUP = {op: g for g, ops in GROUPS.items() for op in ops}
_RUN = re.compile(r"\\currentversion\\run(once)?(\\|$)|\\winlogon\\(shell|userinit)|\\services\\[^\\]+\\imagepath|\\start menu\\programs\\startup\\", re.I)


def _decode(head: bytes) -> str:
    return "utf-16" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"


def _delim(line: str) -> str:
    return max(",;\t", key=line.count)


def looks_like(head: bytes) -> bool:
    try:
        line = head.decode(_decode(head), "replace").splitlines()[0]
        cols = {c.strip().lower() for c in next(csv.reader([line], delimiter=_delim(line)))}
    except (IndexError, StopIteration, csv.Error):
        return False
    return NEED <= cols


def _seconds(text: str):
    """Time of day in ticks of 100 ns, or None."""
    text = (text or "")[:60]
    m = _TIME.search(text) or _DOTTIME.match(text)
    if not m:
        return None
    words = [w for w in re.split(r"[\s\d:/,\u200e\u200f\u202f-]+", text.replace(m[0], " ") if m.re is _TIME else re.sub(r"[\d.,]{6,}", " ", text)) if w.strip(".")]
    h, mi, s = int(m[1]), int(m[2]), int(m[3])
    if any(_PM.match(w) for w in words):
        h = h % 12 + 12
    elif any(_AM.match(w) for w in words):
        h = h % 12
    elif words:
        return -1  # a word we do not know can mean "afternoon": no time is better than one that is 12 hours wrong
    if h > 23 or mi > 59 or s > 59:
        return None
    return ((h * 60 + mi) * 60 + s) * 10**7 + int((m[4] or "").ljust(7, "0"))


def _days_after(first: str, now: str, base) -> int | None:
    """Days between two dates as Procmon wrote them. Which number is the month is known only when the first date is the one the user gave."""
    a, b = ([int(x) for x in re.findall(r"\d+", s)[:3]] for s in (first, now))
    for y, m, d in ((0, 1, 2), (2, 0, 1), (2, 1, 0)):
        try:
            one, two = (date(x[y] + (2000 if x[y] < 100 else 0), x[m], x[d]) for x in (a, b))
        except (ValueError, IndexError):
            continue
        if one == base or m == 1 and y == 0 or max(a[m], a[d], b[m], b[d]) > 12:
            return (two - one).days
    return None


class _Bytes(io.RawIOBase):
    """Read an mmap or bytes as a stream without copying it."""

    def __init__(self, buf):
        self.buf, self.pos = buf, 0

    def readable(self):
        return True

    def readinto(self, b):
        part = self.buf[self.pos:self.pos + len(b)]
        b[:len(part)] = part
        self.pos += len(part)
        return len(part)


def _remote(path: str):
    """The far end of "PC:50000 -> host:port", or None."""
    _, arrow, far = path[:1000].rpartition("->")
    host, colon, port = far.strip().rpartition(":")
    return f"{host}:{port}" if arrow and colon and host and port else None


def _clip(s, n=400) -> str:
    s = scrub((s or "")[:4000])
    return s if len(s) <= n else s[:n - 1] + "…"


def parse(buf, opts: dict) -> dict:
    from app.services.evidence import EvidenceError

    want = (opts.get("process") or "").strip().lower()
    pid = opts.get("pid")
    day, off = opts.get("date"), opts.get("utc_offset")
    try:
        base = date.fromisoformat(day) if day else None
    except ValueError:
        raise EvidenceError("The capture date must look like 2026-12-09.")
    text = io.TextIOWrapper(io.BufferedReader(_Bytes(buf), 1 << 20), encoding=_decode(bytes(buf[:4])), errors="replace", newline="")
    line = text.readline()
    delim = _delim(line)
    try:
        cols = [c.strip().lower() for c in next(csv.reader([line], delimiter=delim))]
    except csv.Error:
        raise EvidenceError("The first line of the CSV is damaged.")
    if not NEED <= set(cols):
        raise EvidenceError("The first line of the CSV is damaged: a column name is missing.")
    ix = {c: i for i, c in enumerate(cols)}
    tcol = next((c for c in ("time of day", "date & time", "relative time") if c in ix), None)
    procs, ops, groups, matched, total, bad = Counter(), Counter(), {g: [] for g in GROUPS}, 0, 0, 0
    counts, remotes, pids, persist = Counter(), {}, Counter(), []
    lo = hi = prev = day_text = first_day = None
    dates: dict = {}
    odd_words = 0
    days = 0
    try:
        for total, row in enumerate(csv.reader(text, delimiter=delim), 1):
            if total % 5000 == 0:
                deadline.check()
            if len(row) < len(cols):
                bad += 1
                continue
            name, rpid = row[ix["process name"]], row[ix["pid"]].replace(",", "").strip()[:20]
            if len(procs) < MAX_NAMES or (name, rpid) in procs:
                procs[(name, rpid)] += 1
            ticks = _seconds(row[ix[tcol]]) if tcol and tcol != "relative time" else None
            if ticks == -1:
                ticks, odd_words = None, odd_words + 1
            if ticks is not None:
                if tcol == "date & time":
                    day_text = re.sub(r"[^\d./-]+", " ", _TIME.split(row[ix[tcol]][:60])[0]).strip()
                    if day_text not in dates and len(dates) < 5000:
                        dates[day_text] = _days_after(first_day, day_text, base) if dates else 0
                        first_day = first_day or day_text
                        if dates[day_text] is None:
                            dates[day_text] = len(dates) - 1
                    days = dates.get(day_text, days)
                elif prev is not None and (prev - ticks > 12 * 3600 * 10**7 or prev >= 18 * 3600 * 10**7 and prev - ticks > 3 * 3600 * 10**7):
                    days += 1  # events are in time order, so a jump back means that the recording ran past midnight
                elif prev is not None and days and ticks - prev > 23 * 3600 * 10**7:
                    days -= 1  # two events around midnight in the wrong order
                prev = ticks
            if not (want or pid) or (want and name.lower() != want) or (pid and rpid != str(pid)):
                continue
            matched += 1
            pids[rpid] += 1
            op, path, result = _clip(row[ix["operation"]], 60), row[ix["path"]], row[ix["result"]]
            detail = row[ix["detail"]] if "detail" in ix else ""
            if len(ops) < 1000 or op in ops:
                ops[op] += 1
            when = None
            if ticks is not None:
                if base:
                    d = datetime(base.year, base.month, base.day) + timedelta(days=days, microseconds=ticks // 10) - timedelta(hours=float(off or 0))
                    when = d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ticks % 10**7:07d}" + ("Z" if off is not None else "")
                else:
                    s = ticks // 10**7
                    when = f"{s // 3600:02d}:{s // 60 % 60:02d}:{s % 60:02d}.{ticks % 10**7:07d}" + (f" (+{days} day{'s' if days > 1 else ''})" if days and not day_text else "")
                    when = f"{_clip(day_text, 30)} {when}" if day_text else when
                lo, hi = lo or when, when
            g = _GROUP.get(op)
            if not g:
                continue
            counts[g] += 1
            ev = {"record": total, "time": when, "pid": rpid, "operation": op, "path": _clip(path), "result": _clip(result, 60), "detail": _clip(detail, 200)}
            if g == "network":
                far = _remote(path)
                if far and (len(remotes) < MAX_NAMES or far in remotes):
                    r = remotes.setdefault(far, {"remote": _clip(far, 260), "events": 0, "first_record": total, "first_time": when})
                    r["events"] += 1
                    r["only_attempts"] = r.get("only_attempts", True) and op == "TCP Reconnect"
            if op in ("RegSetValue", "WriteFile") and result.upper() == "SUCCESS" and _RUN.search(path[:2000]) and len(persist) < 50 or op.startswith("SetRenameInformation") and result.upper() == "SUCCESS" and _RUN.search(detail[:2000]) and len(persist) < 50:
                persist.append(ev)
            if len(groups[g]) < MAX_ROWS:
                groups[g].append(ev)
    except OverflowError:
        raise EvidenceError("That capture date is out of range.")
    except csv.Error as err:
        raise EvidenceError(f"The CSV is damaged after record {total}: {err}")
    if not total:
        raise EvidenceError("The CSV has a header but no events.")
    notes = []
    if odd_words:
        notes.append(f"{odd_words} time(s) carry a word this reader does not know (it may mean before or after noon), so they are left out. Export the trace with a 24-hour clock.")
    if bad:
        notes.append(f"{bad} record(s) had missing columns and were skipped.")
    if not (want or pid):
        notes.append("No process was chosen, so no events are listed. Pick a process name or PID from the list and add the file again.")
    elif not matched:
        notes.append("No event matches that process name or PID. Check the list of recorded processes.")
    if any(counts[g] > MAX_ROWS for g in counts):
        notes.append(f"Each list shows the first {MAX_ROWS} events; the counts are complete.")
    if not base:
        notes.append("Times are shown as recorded (the clock of the recording machine). " + ("Procmon does not store the time zone." if day_text else "Procmon does not store the date or time zone in this column."))
    elif off is None:
        notes.append("No time-zone offset was given, so times are the recording machine's local time.")
    folders = Counter(ntpath.dirname(e["path"]) for e in groups["file_writes"] if e["result"].upper() == "SUCCESS")
    return {
        "records": total, "process": want or None, "pid": pid, "matched_events": matched, "pids": dict(pids.most_common(20)),
        "first_event": lo, "last_event": hi, "operations": dict(ops.most_common(30)), "counts": dict(counts), "events": groups,
        "remote_endpoints": sorted(remotes.values(), key=lambda r: -r["events"])[:100], "autostart_writes": persist, "written_folders": folders.most_common(20),
        "processes": [{"name": _clip(n, 120), "pid": p, "events": c} for (n, p), c in procs.most_common(60)], "notes": notes,
        "caution": "These events were observed on the machine that ran the program, by Procmon. MAMZO only reads the export.",
    }
