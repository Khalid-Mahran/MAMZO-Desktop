"""Optional password for an encrypted ZIP (most malware archives use one, often "infected").

Kept only in this process's memory, per analysis. It is never written to disk, to the database or to a log,
and it is gone when the app closes.
"""
import threading

_lock = threading.Lock()
_passwords: dict = {}
MAX_LEN = 128


def set_password(analysis_id, password) -> None:
    if not password:
        return
    with _lock:
        _passwords[str(analysis_id)] = password.encode("utf-8")[:MAX_LEN]


def forget(analysis_id) -> None:
    with _lock:
        _passwords.pop(str(analysis_id), None)


def get_password(analysis_id):
    with _lock:
        return _passwords.get(str(analysis_id))
