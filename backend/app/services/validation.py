"""Upload validation: filename sanitizing, file-type detection, size limit.

Everything uploaded is untrusted. This module never executes or parses file
contents beyond reading the first few bytes (the "magic bytes").
"""
import re
import unicodedata
from pathlib import PurePosixPath, PureWindowsPath

# Characters allowed in a stored/display filename
_SAFE_CHARS = re.compile(r"[^\w.-]")  # letters of any language; no spaces, control or direction characters
MAX_FILENAME_LENGTH = 100

PE_MAGIC = b"MZ"
ELF_MAGIC = b"\x7fELF"
ZIP_MAGICS = (b"PK\x03\x04",)  # non-empty ZIP; empty/spanned ZIPs are rejected


class ValidationError(Exception):
    """Raised when an upload fails validation. Carries the HTTP status to use."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def sanitize_filename(raw_name: str | None) -> str:
    """Return a safe display filename, or raise ValidationError(400)."""
    if not raw_name or not raw_name.strip():
        raise ValidationError(400, "Invalid filename")

    # Remove any directory component, Windows or POSIX style
    name = PureWindowsPath(raw_name).name
    name = PurePosixPath(name).name

    name = unicodedata.normalize("NFKC", name)
    # Replace every character outside the allowed set
    name = _SAFE_CHARS.sub("_", name)
    name = name.lstrip(".")  # no hidden files, no ".." leftovers

    if not name:
        raise ValidationError(400, "Invalid filename")

    if len(name) > MAX_FILENAME_LENGTH:
        stem, dot, ext = name.rpartition(".")
        if dot and len(ext) <= 10:
            name = stem[: MAX_FILENAME_LENGTH - len(ext) - 1] + "." + ext
        else:
            name = name[:MAX_FILENAME_LENGTH]
    return name


def detect_file_type(header: bytes) -> str:
    """Return "pe", "elf" or "zip" from the first bytes, or raise ValidationError(415)."""
    if header.startswith(PE_MAGIC):
        return "pe"
    if header.startswith(ELF_MAGIC):
        return "elf"
    if any(header.startswith(magic) for magic in ZIP_MAGICS):
        return "zip"
    raise ValidationError(415, "Unsupported file type")


def check_size(size_bytes: int, max_mb: int) -> None:
    """Raise ValidationError for empty (400) or oversized (413) files."""
    if size_bytes == 0:
        raise ValidationError(400, "File is empty")
    if size_bytes > max_mb * 1024 * 1024:
        raise ValidationError(413, f"File exceeds {max_mb} MB limit")
