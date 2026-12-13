"""Open a ZIP held in memory (bytes) or memory-mapped (large samples) without copying it.

zipfile on Python 3.12 needs a real file-like object: a bare mmap has no `seekable`, so reading a member of a
memory-mapped ZIP raised AttributeError. This small read-only adapter fixes that.
"""
import io
import mmap
import zipfile


class MMapFile(io.RawIOBase):
    def __init__(self, mm: mmap.mmap):
        self._mm = mm
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: len(self._mm)}[whence]
        self._pos = max(0, base + offset)
        return self._pos

    def readinto(self, buf) -> int:
        n = max(0, min(len(buf), len(self._mm) - self._pos))
        buf[:n] = self._mm[self._pos:self._pos + n]
        self._pos += n
        return n


def open_zip(source) -> zipfile.ZipFile:
    """`source`: bytes, a memory map or a binary file object. Raises what zipfile.ZipFile raises."""
    if isinstance(source, (bytes, bytearray)):
        return zipfile.ZipFile(io.BytesIO(source))
    if isinstance(source, mmap.mmap):
        return zipfile.ZipFile(MMapFile(source))
    return zipfile.ZipFile(source)
