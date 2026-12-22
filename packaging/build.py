"""Builds the MAMZO desktop app for the current operating system with PyInstaller.

    python packaging/build.py

Output goes to dist/: MAMZO-macOS-<arch>.zip, MAMZO-Windows.zip or MAMZO-Linux.tar.gz.
PyInstaller cannot cross-compile, so run this on each OS (the GitHub Actions workflow does).
"""
import os
import platform
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
ICONS = ROOT / "packaging" / "icons"
SEP = ";" if sys.platform.startswith("win") else ":"


def run(cmd, **kw):
    print("+", " ".join(map(str, cmd)), flush=True)
    subprocess.run(cmd, check=True, **kw)


def main() -> None:
    for d in (DIST, ROOT / "build"):
        shutil.rmtree(d, ignore_errors=True)

    if sys.platform == "darwin":
        icon, windowed = ICONS / "MAMZO.icns", True
    elif sys.platform.startswith("win"):
        icon, windowed = ICONS / "MAMZO.ico", True
    else:
        icon, windowed = ICONS / "MAMZO.png", False

    model = Path(os.environ.get("MAMZO_EMBER_MODEL", ROOT / "packaging" / "models" / "EMBER2024_PE.model"))
    ml_args = []
    if model.is_file() and model.name != "EMBER2024_PE.model":
        raise SystemExit("The model file must be named EMBER2024_PE.model: the packaged app looks for that name.")
    if model.is_file():  # the pre-trained EMBER2024 model (Apache-2.0, not trained by MAMZO) ships inside the app
        ml_args = ["--add-data", f"{model}{SEP}models"]
        for pkg in ("lightgbm", "thrember", "sklearn", "polars", "signify", "mscerts", "scipy", "tqdm", "huggingface_hub"):
            ml_args += ["--collect-all", pkg]
        ml_args += ["--exclude-module", "matplotlib"]
    else:
        print("No EMBER2024 model found: building without the verdict (set MAMZO_EMBER_MODEL).", flush=True)
    cmd = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--name", "MAMZO", "--icon", str(icon),
        "--paths", str(ROOT / "backend"),
        "--add-data", f"{ROOT / 'desktop' / 'ui'}{SEP}desktop/ui",
        "--add-data", f"{ROOT / 'backend' / 'app' / 'services' / 'dynamic' / 'Dockerfile'}{SEP}app/services/dynamic",
        "--add-data", f"{ROOT / 'backend' / 'app' / 'services' / 'dynamic' / 'guest.py'}{SEP}app/services/dynamic",
        "--hidden-import", "yara",
        "--collect-all", "capstone",
        "--collect-submodules", "uvicorn",
        "--collect-all", "mcp_types",
        "--hidden-import", "app.main",
        "--hidden-import", "app.cli",
        *ml_args,
        "--distpath", str(DIST), "--workpath", str(ROOT / "build"), "--specpath", str(ROOT / "build"),
    ]
    if windowed:
        cmd.append("--windowed")
    if sys.platform == "darwin":
        cmd += ["--osx-bundle-identifier", "local.mamzo.desktop"]
    cmd.append(str(ROOT / "desktop" / "launcher.py"))
    run(cmd)

    if sys.platform == "darwin":
        arch = platform.machine()  # arm64 or x86_64
        out = DIST / f"MAMZO-macOS-{arch}.zip"
        run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(DIST / "MAMZO.app"), str(out)])
    elif sys.platform.startswith("win"):
        out = DIST / "MAMZO-Windows"
        shutil.make_archive(str(out), "zip", DIST, "MAMZO")
        out = out.with_suffix(".zip")
    else:
        shutil.copy(ICONS / "MAMZO.png", DIST / "MAMZO" / "MAMZO.png")
        shutil.copy(ROOT / "packaging" / "linux" / "install.sh", DIST / "MAMZO" / "install.sh")
        (DIST / "MAMZO" / "install.sh").chmod(0o755)
        out = DIST / "MAMZO-Linux.tar.gz"
        with tarfile.open(out, "w:gz") as tar:
            tar.add(DIST / "MAMZO", arcname="MAMZO")
    print(f"Built: {out} ({out.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
