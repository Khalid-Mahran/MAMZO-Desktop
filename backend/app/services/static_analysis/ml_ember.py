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
import tempfile
from pathlib import Path

MODEL_NAME = "EMBER2024_PE.model"
MODEL_SHA256 = "4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99"  # the file published by the EMBER2024 authors
SOURCE = "EMBER2024 benchmark LightGBM classifier for PE files (pre-trained and public, not trained by MAMZO)"
NOTE = ("An uncalibrated statistical estimate from header and content features, not a verdict and not proof. The 0.90 and 0.50 cutoffs are chosen lines, not calibrated probabilities. "
        "Its error rates were measured by its authors on the EMBER2024 benchmark, not on your files, and it can be wrong in both directions "
        "(packed, .NET and overlay-heavy files are typical trouble). The model ages as malware changes. It is third-party code and data: only use a "
        "model file you downloaded yourself from the EMBER2024 authors.")
THRESHOLD = 0.5
MAX_BYTES = 50 * 1024 * 1024
TIMEOUT_SECONDS = 60
MEMORY_LIMIT = 3 * 1024 ** 3

_CHILD = r"""
import json, sys
try:  # limits first, before any native code reads the hostile file (POSIX; each one on its own, macOS refuses some)
    import resource, os
    for _name, _soft in (("RLIMIT_AS", %d), ("RLIMIT_CPU", %d)):
        try:
            if _name == "RLIMIT_AS" and sys.platform == "darwin":
                continue
            _lim = getattr(resource, _name)
            resource.setrlimit(_lim, (_soft, _soft))
        except Exception:
            pass
except Exception:
    pass
import lightgbm as lgb
import thrember
data = sys.stdin.buffer.read()
booster = lgb.Booster(model_file=sys.argv[1])
print(json.dumps({"p": float(thrember.predict_sample(booster, data))}))
""" % (MEMORY_LIMIT, TIMEOUT_SECONDS * 8)

_ENV_KEEP = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "TMPDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LD_LIBRARY_PATH",
             "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "VIRTUAL_ENV", "CONDA_PREFIX"}


def model_path() -> Path | None:
    if getattr(sys, "frozen", False):  # packaged app: the model ships inside the bundle
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "models" / MODEL_NAME
    p = os.environ.get("MAMZO_EMBER_MODEL")
    if p:
        return Path(p)
    s = os.environ.get("MAMZO_SETTINGS")
    return Path(s).with_name("models") / MODEL_NAME if s else None


def child_main(model_file: str) -> None:
    """Scoring mode of the packaged app: read the file bytes from stdin, print {"p": score}. Runs in its own process with limits.

    Only the bundled model is accepted, and the standard streams are opened by file descriptor because the windowed
    Windows build has no sys.stdin or sys.stdout.
    """
    if Path(model_file).resolve() != model_path().resolve():
        raise SystemExit("refusing a model that is not the bundled one")
    try:
        import resource
        for name, soft in (("RLIMIT_AS", MEMORY_LIMIT), ("RLIMIT_CPU", TIMEOUT_SECONDS * 8)):
            if name == "RLIMIT_AS" and sys.platform == "darwin":  # macOS refuses an address-space limit
                continue
            try:
                resource.setrlimit(getattr(resource, name), (soft, soft))
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001 - no resource module on Windows
        pass
    import lightgbm as lgb
    import thrember
    with open(0, "rb", closefd=False) as fin:
        data = fin.read()
    booster = lgb.Booster(model_file=model_file)
    with open(1, "w", closefd=False) as fout:
        fout.write(json.dumps({"p": float(thrember.predict_sample(booster, data))}) + "\n")
        fout.flush()


class PackageMissing(ImportError):
    pass


def _predict(path: Path, data: bytes) -> float:
    """Raises PackageMissing, TimeoutError or RuntimeError. Replaced in tests."""
    env = {k: v for k, v in os.environ.items() if k in _ENV_KEEP}
    if getattr(sys, "frozen", False):  # the packaged app starts itself again in scoring mode (see child_main and desktop/launcher.py)
        cmd = [sys.executable, "--ember-child", str(path)]
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    else:
        cmd = [sys.executable, "-E", "-c", _CHILD, str(path)]
    try:
        with tempfile.TemporaryDirectory() as cwd:  # a fresh, empty working folder: nothing next to the sample or the app can be imported
            r = subprocess.run(cmd, input=data, capture_output=True, timeout=TIMEOUT_SECONDS,
                               cwd=cwd, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired as e:
        raise TimeoutError from e
    if r.returncode != 0:
        err = r.stderr[-4000:].decode("utf-8", "replace")
        if "ModuleNotFoundError" in err:
            raise PackageMissing(err.rsplit("No module named", 1)[-1].strip().strip("'\"")[:40] or "thrember or lightgbm")
        raise RuntimeError("scoring process failed")
    try:
        p = float(json.loads(r.stdout[-4000:].decode("utf-8", "replace").strip().splitlines()[-1])["p"])
    except (ValueError, KeyError, IndexError, TypeError) as e:
        raise RuntimeError("unreadable scoring output") from e
    if not 0.0 <= p <= 1.0:  # also rejects NaN
        raise RuntimeError("score out of range")
    return p


def score(data: bytes) -> dict:
    """Never raises: any problem becomes available=False with a short reason."""
    path = model_path()
    if path is not None:
        path = path.expanduser().resolve()  # an absolute, symlink-free path goes to the child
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
            "leans": "in the Likely malicious range (0.90 or more)" if p >= 0.90 else "in the Suspicious range (0.50 to 0.90)" if p >= THRESHOLD else "below 0.50 (no strong sign)", "model": path.name, "source": SOURCE, "note": NOTE}
