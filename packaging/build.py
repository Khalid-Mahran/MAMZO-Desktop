"""Builds the MAMZO desktop app for the current operating system with PyInstaller.

    python packaging/build.py

Output goes to dist/: MAMZO-macOS-<arch>.zip, MAMZO-Windows.zip or MAMZO-Linux.tar.gz.
PyInstaller cannot cross-compile, so run this on each OS (the GitHub Actions workflow does).
"""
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

    cmd = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--name", "MAMZO", "--icon", str(icon),
        "--paths", str(ROOT / "backend"),
        "--add-data", f"{ROOT / 'desktop' / 'ui'}{SEP}desktop/ui",
        "--collect-all", "capstone",
        "--collect-submodules", "uvicorn",
        "--collect-all", "mcp_types",
        "--hidden-import", "app.main",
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
        out = DIST / "MAMZO-Linux.tar.gz"
        with tarfile.open(out, "w:gz") as tar:
            tar.add(DIST / "MAMZO", arcname="MAMZO")
    print(f"Built: {out} ({out.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
