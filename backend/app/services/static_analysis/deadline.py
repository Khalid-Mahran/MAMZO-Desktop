"""Cooperative time limit for one analysis. Hot loops call check(); a thread past its deadline stops itself."""
import contextvars
import time

_until = contextvars.ContextVar("mamzo_deadline", default=None)


class AnalysisTimeout(Exception):
    pass


def start(seconds: float) -> None:
    _until.set(time.monotonic() + seconds)


def check() -> None:
    t = _until.get()
    if t is not None and time.monotonic() > t:
        raise AnalysisTimeout("analysis time limit reached")
