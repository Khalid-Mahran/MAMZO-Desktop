"""Shannon entropy in bits per byte (0.0 to 8.0). Used for packing indicators (lecture 4, step 7).

Large inputs are sampled (evenly spaced windows) so a multi-GB file does not stall the analysis.
"""
import math

from app.services.static_analysis import deadline

FULL_LIMIT = 64 * 1024 * 1024  # up to this size every byte is counted
WINDOW = 4 * 1024 * 1024
WINDOWS = 16


def _counts(buf: bytes) -> list:
    return [buf.count(bytes((i,))) for i in range(256)]


def _entropy(counts: list) -> float:
    n = sum(counts)
    if n == 0:
        return 0.0
    return abs(round(sum((c / n) * math.log2(c / n) for c in counts if c), 4))


def is_sampled(size: int) -> bool:
    return size > FULL_LIMIT


def shannon_range(data, start: int = 0, size: int | None = None) -> float:
    """Entropy of data[start:start+size] without copying more than a window at a time."""
    deadline.check()
    end = len(data) if size is None else min(len(data), start + size)
    start = max(0, start)
    length = end - start
    if length <= 0:
        return 0.0
    if length <= FULL_LIMIT:
        return _entropy(_counts(bytes(data[start:end])))
    total = [0] * 256
    step = (length - WINDOW) // (WINDOWS - 1)
    for k in range(WINDOWS):
        off = start + k * step
        c = _counts(bytes(data[off:off + WINDOW]))
        total = [a + b for a, b in zip(total, c)]
    return _entropy(total)


def shannon(data: bytes) -> float:
    return shannon_range(data)
