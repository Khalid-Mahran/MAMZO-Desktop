"""Builds the MAMZO desktop app for the current operating system with PyInstaller.

    python packaging/build.py

Output goes to dist/: MAMZO-macOS-<arch>.zip, MAMZO-Windows.zip or MAMZO-Linux.tar.gz.
PyInstaller cannot cross-compile, so run this on each OS (the GitHub Actions workflow does).
"""
import os
import platform
import re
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


def notices() -> Path:
    """The licence texts of every Python package in this environment, for the people who get the app."""
    from importlib import metadata

    out = ["MAMZO is under the MIT licence (see LICENSE). It is built with the software below; each part keeps its own licence.",
           f"Python {platform.python_version()}: Python Software Foundation License, https://docs.python.org/3/license.html",
           "IBM Plex fonts of the window: SIL Open Font License 1.1, see desktop/ui/fonts/LICENSE.txt",
           "EMBER2024 model (when it is in this build): https://github.com/FutureComputing4AI/EMBER2024, see the licence there.", ""]
    for d in sorted(metadata.distributions(), key=lambda d: (d.metadata["Name"] or "").lower()):
        m = d.metadata
        if not m["Name"]:
            continue
        kind = m.get("License-Expression") or (m.get("License") or "").strip().split("\n")[0][:120] or "; ".join(c.split(" :: ")[-1] for c in m.get_all("Classifier") or [] if c.startswith("License")) or "see its project page"
        out += ["=" * 78, f"{m['Name']} {m['Version']}: {kind}"]
        for f in d.files or []:
            if re.search(r"(?i)(?:^|/)(?:licen[cs]e|copying|notice)[^/]*$", str(f)) and not str(f).endswith((".py", ".pyc")):
                try:
                    out += ["", Path(d.locate_file(f)).read_text(encoding="utf-8", errors="replace").strip()]
                except OSError:
                    pass
        out.append("")
    path = ROOT / "build" / "THIRD-PARTY-NOTICES.txt"
    path.parent.mkdir(exist_ok=True)
    path.write_text("\n".join(out), encoding="utf-8")
    return path


def main() -> None:
    tag = os.environ.get("GITHUB_REF_NAME", "")
    if os.environ.get("GITHUB_REF_TYPE") == "tag" and re.fullmatch(r"v[0-9][0-9A-Za-z.-]*", tag):
        (ROOT / "backend" / "app" / "version.py").write_text(f'VERSION = "{tag[1:]}"\n', encoding="utf-8")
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
        "--add-data", f"{ROOT / 'LICENSE'}{SEP}.",
        "--add-data", f"{notices()}{SEP}.",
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
        shutil.copy(ROOT / "LICENSE", DIST / "MAMZO" / "LICENSE")
        shutil.copy(ICONS / "MAMZO.png", DIST / "MAMZO" / "MAMZO.png")
        shutil.copy(ROOT / "packaging" / "linux" / "install.sh", DIST / "MAMZO" / "install.sh")
        (DIST / "MAMZO" / "install.sh").chmod(0o755)
        out = DIST / "MAMZO-Linux.tar.gz"
        with tarfile.open(out, "w:gz") as tar:
            tar.add(DIST / "MAMZO", arcname="MAMZO")
    print(f"Built: {out} ({out.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
