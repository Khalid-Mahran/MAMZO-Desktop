"""Read-only facts about the bundled ML model: where it is, whether it is the published file, whether it can run."""
import hashlib
import importlib.util
import sys

from fastapi import APIRouter

from app.services.static_analysis import ml_ember

router = APIRouter()


@router.get("/model/info")
def model_info() -> dict:
    path = ml_ember.model_path()
    exists = bool(path and path.is_file())
    sha = None
    if exists:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        sha = h.hexdigest()
    libs = {n: importlib.util.find_spec(n) is not None for n in ("lightgbm", "thrember")}
    frozen = bool(getattr(sys, "frozen", False))
    ready = exists and sha == ml_ember.MODEL_SHA256 and (frozen or all(libs.values()))
    return {
        "name": ml_ember.MODEL_NAME,
        "source": ml_ember.SOURCE,
        "path": str(path) if path else None,
        "exists": exists,
        "size_bytes": path.stat().st_size if exists else None,
        "sha256": sha,
        "expected_sha256": ml_ember.MODEL_SHA256,
        "sha256_matches": sha == ml_ember.MODEL_SHA256 if sha else None,
        "libraries": libs,
        "packaged": frozen,
        "ready": ready,
        "malicious_at": 0.90,
        "suspicious_at": ml_ember.THRESHOLD,
        "note": ml_ember.NOTE,
    }
