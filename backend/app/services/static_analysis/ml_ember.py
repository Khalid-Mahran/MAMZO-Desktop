"""Optional machine-learning term: a pre-trained EMBER2024 LightGBM classifier, run on the file's bytes.

The model is NOT trained or changed by MAMZO. It is the benchmark model released with the EMBER2024 dataset
(Joyce et al., KDD 2025). It is optional: without the model file, or without the `thrember` and `lightgbm`
packages, the analysis simply reports that it is unavailable. The file is only read as bytes.

Scoring runs in a separate process with a time limit (and a memory limit where the system allows it), because it parses a
hostile file with native code. The result is reported next to the rule hits and is never merged into one score:
the paper's weights are not defined.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

MODEL_NAME = "EMBER2024_PE.model"
SOURCE = "EMBER2024 benchmark LightGBM classifier for PE files (pre-trained and public, not trained by MAMZO)"
NOTE = ("An uncalibrated statistical estimate from header and content features, not a verdict and not proof. The 0.5 line is a convention. "
        "Its error rates were measured by its authors on the EMBER2024 benchmark, not on your files, and it can be wrong in both directions "
        "(packed, .NET and overlay-heavy files are typical trouble). The model ages as malware changes. It is third-party code and data: only use a "
        "model file you downloaded yourself from the EMBER2024 authors.")
THRESHOLD = 0.5
MAX_BYTES = 50 * 1024 * 1024
TIMEOUT_SECONDS = 60
MEMORY_LIMIT = 3 * 1024 ** 3

_CHILD = r"""
import json, sys
import lightgbm as lgb
import thrember
data = sys.stdin.buffer.read()
booster = lgb.Booster(model_file=sys.argv[1])
print(json.dumps({"p": float(thrember.predict_sample(booster, data))}))
"""


def model_path() -> Path | None:
    p = os.environ.get("MAMZO_EMBER_MODEL")
    if p:
        return Path(p)
    s = os.environ.get("MAMZO_SETTINGS")
    return Path(s).with_name("models") / MODEL_NAME if s else None


def _limits():  # runs in the child before it starts (POSIX only)
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))
    except (ImportError, ValueError, OSError):
        pass


def _predict(path: Path, data: bytes) -> float:
    """Raises ImportError (package missing), TimeoutError or RuntimeError. Replaced in tests."""
    if getattr(sys, "frozen", False):
        raise ImportError("thrember/lightgbm (not part of the packaged app)")
    try:
        r = subprocess.run([sys.executable, "-I", "-c", _CHILD, str(path)], input=data, capture_output=True, timeout=TIMEOUT_SECONDS,
                           preexec_fn=_limits if os.name == "posix" else None, env={k: v for k, v in os.environ.items() if k.startswith(("DYLD_", "PATH", "LD_", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE"))})
    except subprocess.TimeoutExpired as e:
        raise TimeoutError from e
    if r.returncode != 0:
        err = r.stderr.decode("utf-8", "replace")
        if "ModuleNotFoundError" in err:
            name = err.rsplit("No module named", 1)[-1].strip().strip("'\"") or "thrember/lightgbm"
            raise ImportError(name, name=name)
        raise RuntimeError("scoring process failed")
    return float(json.loads(r.stdout.decode("utf-8", "replace").strip().splitlines()[-1])["p"])


def score(data: bytes) -> dict:
    """Never raises: any problem becomes available=False with a short reason."""
    path = model_path()
    if path is None or not path.is_file():
        return {"available": False, "reason": f"model file not found (put {MODEL_NAME} in the models folder or set MAMZO_EMBER_MODEL)"}
    if len(data) > MAX_BYTES:
        return {"available": False, "reason": "file larger than 50 MB is not scored"}
    try:
        p = _predict(path, data)
    except ImportError as e:
        return {"available": False, "reason": f"python package missing: {(e.name or str(e))[:40]}"}
    except TimeoutError:
        return {"available": False, "reason": f"scoring stopped after {TIMEOUT_SECONDS} seconds"}
    except Exception as e:  # noqa: BLE001 - a broken model or odd file must not stop the analysis
        return {"available": False, "reason": f"could not score this file ({type(e).__name__})"}
    return {"available": True, "malicious_probability": round(p, 4), "calibrated": False, "threshold": THRESHOLD,
            "leans": "flagged" if p >= THRESHOLD else "not flagged", "model": path.name, "source": SOURCE, "note": NOTE}
