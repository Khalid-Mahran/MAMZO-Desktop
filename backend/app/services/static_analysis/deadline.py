"""Cooperative time limit for one analysis. Hot loops call check(); a thread past its deadline stops itself."""
import contextlib
import contextvars
import time

_until = contextvars.ContextVar("mamzo_deadline", default=None)


class AnalysisTimeout(Exception):
    pass


def start(seconds: float) -> None:
    _until.set(time.monotonic() + seconds)


@contextlib.contextmanager
def earlier(seconds: float):
    """Inside, the limit comes `seconds` sooner, so there is time left to finish with what was read."""
    t = _until.get()
    token = _until.set(None if t is None else t - seconds)
    try:
        yield
    finally:
        _until.reset(token)


def check() -> None:
    t = _until.get()
    if t is not None and time.monotonic() > t:
        raise AnalysisTimeout("analysis time limit reached")


def none() -> bool:
    """True when no time at all is left."""
    t = _until.get()
    return t is not None and time.monotonic() > t


def left() -> float:
    """Seconds until the limit; a large number when there is none."""
    t = _until.get()
    return 1e9 if t is None else max(0.0, t - time.monotonic())
