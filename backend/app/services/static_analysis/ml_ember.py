"""Optional machine-learning term: a pre-trained EMBER2024 LightGBM classifier, run on the file's bytes.

The model is NOT trained or changed by MAMZO. It is the benchmark model released with the EMBER2024 dataset
(Joyce et al., KDD 2025). It is optional: without the model file, or without the `thrember` and `lightgbm`
packages, the analysis simply reports that it is unavailable. The file is only read as bytes.

The probability is reported next to the rule hits and is never merged into one score: the paper's weights are not defined.
"""
import os
import threading
from pathlib import Path

MODEL_NAME = "EMBER2024_PE.model"
SOURCE = "EMBER2024 benchmark LightGBM classifier for PE files (pre-trained, not trained by MAMZO)"
NOTE = ("A statistical estimate from header and content features, not proof. It was measured on the EMBER2024 benchmark, "
        "not on your files, and it can be wrong in both directions.")
THRESHOLD = 0.5

_lock = threading.Lock()
_cache: dict = {}


def model_path() -> Path | None:
    p = os.environ.get("MAMZO_EMBER_MODEL")
    if p:
        return Path(p)
    s = os.environ.get("MAMZO_SETTINGS")
    return Path(s).with_name("models") / MODEL_NAME if s else None


def _load(path: Path):
    """Booster and thrember, loaded once. Raises ImportError / OSError / lightgbm errors, handled by score()."""
    key = str(path)
    with _lock:
        if key not in _cache:
            import lightgbm as lgb  # noqa: PLC0415
            import thrember  # noqa: PLC0415
            _cache[key] = (lgb.Booster(model_file=key), thrember)
        return _cache[key]


def _predict(path: Path, data: bytes) -> float:
    booster, thrember = _load(path)
    return float(thrember.predict_sample(booster, data))


def score(data: bytes) -> dict:
    """Never raises: any problem becomes available=False with a short reason."""
    path = model_path()
    if path is None or not path.is_file():
        return {"available": False, "reason": f"model file not found (put {MODEL_NAME} in the models folder or set MAMZO_EMBER_MODEL)"}
    try:
        p = _predict(path, data)
    except ImportError as e:
        return {"available": False, "reason": f"python package missing: {getattr(e, 'name', None) or 'thrember/lightgbm'}"}
    except Exception as e:  # noqa: BLE001 - a broken model or odd file must not stop the analysis
        return {"available": False, "reason": f"could not score this file ({type(e).__name__})"}
    return {"available": True, "malicious_probability": round(p, 4), "threshold": THRESHOLD,
            "leans": "malicious" if p >= THRESHOLD else "benign", "model": path.name, "source": SOURCE, "note": NOTE}
