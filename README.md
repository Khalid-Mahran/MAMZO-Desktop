<p align="center"><img src="branding/mamzo-icon-1024.png" width="120" alt="MAMZO logo"></p>

# MAMZO

Static malware triage for Windows executables and ZIP archives. Drop a file in, get its structure,
imports, strings, indicators, disassembly, ATT&CK hints, a YARA rule and a report. Everything runs
on your own computer. **Samples are only read as bytes and are never executed.**

## Download

Get the latest build from the **[Releases page](../../releases/latest)**.

| System | File | How to open |
|---|---|---|
| macOS (Apple silicon) | `MAMZO-macOS-arm64.zip` | Unzip, then right-click `MAMZO.app` → **Open** the first time |
| macOS (Intel) | `MAMZO-macOS-x86_64.zip` | Same as above |
| Windows 10/11 | `MAMZO-Windows.zip` | Unzip, run `MAMZO\MAMZO.exe` (SmartScreen: *More info* → *Run anyway*) |
| Linux (x86-64) | `MAMZO-Linux.tar.gz` | `tar xzf MAMZO-Linux.tar.gz && ./MAMZO/MAMZO` (opens in your browser) |

The apps are not code-signed, so macOS and Windows show a warning the first time.

## How to use

1. Open MAMZO. Drag a `.exe`, `.dll` or `.zip` onto the drop zone, or press **Choose file**.
2. The file is copied to a private quarantine folder and analyzed. It opens in its own tab (one tab per file).
3. Click through the tabs: **Overview**, **Structure**, **Imports**, **Strings & IOCs**, **Graph**, **Disassembly**, **Similar**, **ATT&CK**, **YARA**, **Report**.
4. Use **Save…** on the YARA and Report tabs to export a rule, a Markdown report or the full JSON.
5. **History** lists past analyses; **Remember analyses** switches that memory on or off.

User manual (v0.2.1) with real screenshots: download and install on macOS, Windows and Linux, how to analyze a file, how to read every tab, and how to get the VirusTotal and Hybrid Analysis keys:
[`docs/MAMZO_User_Manual.pdf`](docs/MAMZO_User_Manual.pdf) (also as [PowerPoint](docs/MAMZO_User_Manual.pptx)).

## What it does

- **Overview:** hashes, file type, size, entropy of the whole file, packing indicators (UPX and PyInstaller markers; the PyInstaller contents are listed, nothing is extracted).
- **Structure and Imports:** PE headers and sections, overlay, resources with entropy, whether a digital signature is present (not verified), imported DLLs and functions, a watch-list of suspicious APIs.
- **Strings and IOCs:** URLs, IP addresses and other indicators. Values that are never real hosts (0.0.0.0, netmasks, 1.0.0.0) are left out.
- **ZIP files:** opens nested archives and analyzes each member. For a password-protected ZIP (most malware archives, often `infected`) type the password in the box under the drop zone; it is used in memory only and never saved. Only the classic ZIP encryption is supported, not AES.
- **Graph:** interactive map of how the files, URLs and indicators in an archive relate to each other. Click a node for its details.
- **Disassembly:** x86/x64 listing from the entry point.
- **ATT&CK and YARA:** technique hints from the evidence and a draft YARA rule you can save.
- **Report:** a Word (.docx) report, a Markdown report and the full JSON result.
- **Several files at once:** choose or drop many files to get a results table (saved as CSV) and one tab per file.
- **History and Similar:** past analyses stay on your computer (you can switch this off), and new files are compared with them.
- Files up to 5 GB.

## Optional online lookups (off until you add a key)

By default MAMZO never touches the network (the header shows **Local only**). In **Services** you can add your own
free API key for **VirusTotal** and/or **Hybrid Analysis**. Then each analysis gets a **Check** button that looks up the
file's SHA-256 hash and shows what those services already know. Only the hash is sent, never the file, and the keys stay in
your own data folder. Results come from those services and are shown as theirs; MAMZO adds no score of its own.

## What it does not do

It gives evidence, not a verdict: there is no "malware / clean" score and no machine-learning model.
It does not run samples, so it cannot see runtime behavior (use an isolated VM for that). A packed or
encrypted payload shows up as high entropy and packing hints, not as a confirmed detection.

## Your data

Results and quarantined samples stay on your machine:

| System | Folder |
|---|---|
| macOS | `~/Library/Application Support/MAMZO` |
| Windows | `%APPDATA%\MAMZO` |
| Linux | `~/.local/share/MAMZO` |

## Build from source

Needs Python 3.10 or newer.

```bash
pip install -r requirements-desktop.txt
python desktop/launcher.py          # run directly
pip install pyinstaller
python packaging/build.py           # build the app for your OS into dist/
```

Pushing a tag such as `v0.2.1` makes GitHub Actions build the macOS, Windows and Linux apps,
smoke-test each one and attach them to a release.

## Security notes

The local API listens on 127.0.0.1 only, on a random port, and every request needs a per-session token, so other programs
and web pages on the same computer cannot use it. Damaged archives or members are reported as notes instead of stopping the analysis.
Tests: `cd backend && python -m pytest tests -q`.

## Safety

Analyze real malware only on a machine you are comfortable with, and never double-click a sample.
This project is for education and authorized analysis.

## License

MIT, see [LICENSE](LICENSE).
