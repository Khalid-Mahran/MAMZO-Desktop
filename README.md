<p align="center"><img src="branding/mamzo-icon-1024.png" width="120" alt="MAMZO logo"></p>

# MAMZO

Malware triage for Windows programs, Linux programs (ELF) and ZIP archives. Drop a file in, get its structure,
imports, strings, indicators, disassembly, ATT&CK hints, a YARA rule and a report. Everything runs
on your own computer. **Files are only read as bytes. A sample runs only when you start the sandbox, inside a Docker container with no network.**

## Download

Get the latest build from the **[Releases page](../../releases/latest)**.

| System | File | How to open |
|---|---|---|
| macOS (Apple silicon) | `MAMZO-macOS-arm64.zip` | Unzip, then right-click `MAMZO.app` → **Open** the first time |
| macOS (Intel) | `MAMZO-macOS-x86_64.zip` | Same as above |
| Windows 10/11 | `MAMZO-Windows.zip` | Unzip, run `MAMZO\MAMZO.exe` (SmartScreen: *More info* → *Run anyway*) |
| Linux (x86-64) | `MAMZO-Linux.tar.gz` | `tar xzf MAMZO-Linux.tar.gz && ./MAMZO/install.sh`, then MAMZO in the applications menu (its own window with Chrome, Chromium, Edge or Brave, otherwise your browser) |

The apps are not code-signed, so macOS and Windows show a warning the first time.

## How to use

1. Open MAMZO. Drag a Windows program (`.exe`, `.dll`), a Linux program or a `.zip` anywhere into the window, or press **Open files** (Ctrl+O, Cmd+O on a Mac).
2. The file is copied to a private quarantine folder and analyzed. It opens in its own tab (one tab per file).
3. The list on the left holds the parts of the result: **Overview**, **Structure**, **Imports**, **Strings & IOCs**, **Graph**, **Disassembly**, **Similar**, **ATT&CK**, **YARA**, **VirusTotal**, **Hybrid Analysis**, **Behavior**, **Evidence**, **Report**.
4. Use **Save…** on the YARA and Report tabs to export a rule, a Markdown report or the full JSON.
5. **History** lists past analyses, opens them again and deletes them; **Delete history** removes all of them with their samples.

**User manual:** press **User manual** inside MAMZO, or read [`desktop/ui/manual.md`](desktop/ui/manual.md). It covers install on macOS, Windows and Linux, analyzing a file, every tab, how to get the VirusTotal and Hybrid Analysis keys, how to connect an AI assistant through MCP and how to ask it to use MAMZO.

## What it does

- **Experiment report:** after analyzing several files at once, "Experiment report (.docx)" writes one Word file for the whole set (table of samples, per-sample ATT&CK and IOC counts, limitations) for a lab write-up.
- **File map:** a strip above every page shows the file from its first byte to its last: each section as wide as its share of the file and as strong in colour as its entropy, code striped, attached data at the end.
- **Filter this page** searches the tables and lists you see. The button at the top right switches between dark and light colours.
- **Overview:** hashes, file type, size, entropy of the whole file, packing indicators (UPX and PyInstaller markers, section names of ASPack, MPRESS, VMProtect, Themida, PECompact, Petite, NsPack and Enigma; the PyInstaller scripts and library archive are read in memory with size limits: nothing is written to disk, imported or run).
- **Structure and Imports:** PE headers and sections, overlay, resources with entropy, the digital signature: who signed it and whether it fits this exact file (checked offline; the signer is **not** checked against a trust store), imported DLLs and functions, a watch-list of suspicious APIs.
- **Strings and IOCs:** URLs, host names, IP addresses and other indicators. Values that are never real hosts (0.0.0.0, netmasks, 1.0.0.0) are left out.
- **ZIP files:** opens nested archives and analyzes each member. For a password-protected ZIP (most malware archives, often `infected`) type the password on the **Start** page; it is used in memory only and never saved. Only the classic ZIP encryption is supported, not AES.
- **Graph:** interactive map of how the files, URLs and indicators in an archive relate to each other. Click a node for its details.
- **Disassembly:** x86/x64 listing from the entry point.
- **ATT&CK and YARA:** technique hints from the evidence and a draft YARA rule you can save.
- **Report:** a Word (.docx) report, a Markdown report and the full JSON result.
- **Several files at once:** choose or drop many files to get a results table (saved as CSV) and one tab per file.
- **"May I open this file?":** mails (.eml, .msg), Office, PDF, RTF and OneNote files, web pages, scripts and shortcuts get one of three answers: do not open it, ask first, or nothing found that starts by itself. Every answer names its findings (macros that start by themselves, remote templates, DDE, programs in a mail, false links, failed sender checks) and can be saved as Word. Nothing is run or fetched.
- **Inspect any file:** the button next to **Choose files** takes any file (a picture, a PDF, a document, an archive, a program). It names the real format from the first bytes, finds where that format ends, and looks for a program hidden inside or appended after it (a Windows program is recognised by its real headers, not by two letters). A program that is found is cut out in memory and scored with the same model; **Open full analysis** sends it to the normal tabs. Files up to 200 MB. It cannot see data hidden in pixels or sound (steganography) or programs that are compressed or encrypted inside the file, and Linux programs are found but not scored.
- **Behavior (sandbox):** runs the sample in a throw-away Docker container without network, folders or privileges; the disk is read-only with small memory disks for work. A Windows program really runs under Wine, with an emulator (Speakeasy) as the second choice; a Linux program really runs under strace. .NET programs are not supported. The tab lists what the program did, ATT&CK techniques graded as *seen*, *can* or *hint*, addresses that are not written in the file, what to block and what to watch, and one time line. Needs Docker (Docker Desktop on macOS and Windows; on Linux your user must be allowed to use Docker, and the docker group has the same power as root). It never starts by itself, an AI assistant cannot start it, and it does not change the verdict light.
- **Code map:** where interesting functions are called, which functions to read first, decode loops and text built in memory (x86 and x64).
- **YARA scan** with your own rule file or ten built-in rules, **comparison with a trusted original** for supply-chain cases, and **all indicators as CSV**.
- **Evidence:** add what was recorded while the sample ran in an isolated VM: a packet capture (`.pcap`, `.pcapng`), a Procmon CSV, a process dump (`.dmp`) or MalConfScan text. MAMZO pairs HTTP requests with their answers, lists what one process did, finds URLs, programs and a chosen text in memory with their addresses, and shows which values appear in more than one source. Every finding keeps its frame, record, address or line number. MAMZO only reads the recording, keeps the findings and not the file, and the verdict light does not change. Also `python -m app.cli evidence FILES --sample SAMPLE`.
- **Verdict light:** a red, amber or green light with a percentage, at the top of the Overview and at the bottom of every report (Word, Markdown, JSON). Red from 90%, amber from 50%, green below 50%, grey when there is no model score. The percentage is the model score, not a probability; green means no strong sign, not safe.
- **Link check:** paste an address, or press Check next to one found in a mail. MAMZO first reads only the address (a known name in front of another one, lookalike letters, hidden numbers, two endings). Only when you press **Look at the page** it asks the site, follows redirects without running scripts, and examines what comes back.
- **In plain words:** every report explains the verdict in simple English, built only from what the analysis found ("it can inject code", never "it injected code"), with what to do next.
- **Command line and STIX:** `python -m app.cli scan FILE [--json] [--stix OUT.json]` prints the light and the reasons, and exits with 0 (green: the model saw no strong sign, or a picture, sound, video or plain text file with no program in it; this does not mean safe), 1 (amber), 2 (red), 3 (no verdict, also for documents, scripts and archives, which are not checked) or 64 (the file could not be read, or a wrong command), so scripts can use it. `--stix` writes a STIX 2.1 bundle of the hashes, the indicators found as text and the ATT&CK hints for threat-intelligence tools (also `GET /api/analysis/{id}/stix`).
- **Warning from the run:** when the sandbox or a recording shows an action that most ordinary programs do not take (automatic start, code in another program, key logging, deleting itself or backups, a decoded address), MAMZO says so beside the light. It has no number and does not change the light.
- **Self-test:** `python -m app.cli selftest [FILES]` checks the analysis, the reports and the STIX export from end to end with small harmless files before a demonstration.
- **History and Similar:** every analysis and its sample stay on your computer until you delete them (**Delete** or **Delete history**). New files are compared with them; **Compare new files with earlier ones** on the History page switches only that comparison off.
- Files up to 5 GB.

## Optional online lookups (off until you add a key)

MAMZO uses the network only when you run the first dynamic analysis (the sandbox is downloaded once), press **Look at the page** for a link, or add a lookup key; otherwise the line at the bottom shows **Local only**. While a key is switched on, MAMZO also opens an empty connection to that service now and then, to show whether it can be reached. On Linux the window is drawn by an installed Chrome, Chromium, Edge or Brave; MAMZO starts it with a temporary profile and without internet access. Without one of them MAMZO opens a tab in your own browser, and what that browser sends is up to its settings. In **Services** you can add your own
free API key for **VirusTotal** and/or **Hybrid Analysis**. Then each analysis gets a **Check** button that looks up the
file's SHA-256 hash and shows what those services already know. Only the hash is sent, when you press **Check**, never the file, and the keys stay in
your own data folder. Results come from those services and are shown as theirs; MAMZO adds no score of its own.

## Use MAMZO from an AI assistant (MCP)

MAMZO can act as an [MCP](https://modelcontextprotocol.io) server, so an AI assistant that supports MCP (Claude Desktop, Claude Code and others) can
analyze a sample for you and read the results, instead of you copying text into a chat. The AI client starts MAMZO itself with `--mcp`.

**Add it (macOS and Linux):**

- Claude Code: `claude mcp add mamzo -- /Applications/MAMZO.app/Contents/MacOS/MAMZO --mcp`
- Claude Desktop: in `claude_desktop_config.json` add
  ```json
  { "mcpServers": { "mamzo": { "command": "/Applications/MAMZO.app/Contents/MacOS/MAMZO", "args": ["--mcp"] } } }
  ```
  On Linux use `~/.local/share/MAMZO-app/MAMZO` after the installer. Restart the client, then ask it to call `mamzo_info`.

**Windows:** the packaged Windows app has no console, so `--mcp` does not work there. From source it does: `python desktop/launcher.py --mcp`.

**What the AI can and cannot do**

- It can analyze a file only if it is inside an allowed folder (default: the `samples` folder inside your MAMZO data folder, see the table below). Add folders with the `MAMZO_MCP_DIRS` environment variable (`:` separated, `;` on Windows). A path outside them, or a symlink leading out, is refused.
- It can also read analyses you already made in the MAMZO window (`list_analyses`).
- Tools never change your files (analyze_file saves a copy in MAMZO's quarantine and a history entry): `mamzo_info`, `analyze_file`, `list_analyses`, `get_summary`, `get_section`, `get_report`, `disassemble_entry_point`, `find_similar`.
- No sample is executed. There are no online lookups and no API keys in this mode.
- Strings and names that come from a sample are untrusted data; every result carries a warning, but treat it like any file you open: a hostile sample can try to talk to the AI.
- Results are capped in size and long lists are paged, so one result cannot flood the AI's context.
- Your samples' content goes to the AI service you use, as text from the results. Do not analyze files you are not allowed to share.

## What it does not do

It gives evidence and, when the bundled EMBER2024 model can score the file, a verdict: **Likely malicious** (model estimate 0.90 or more), **Suspicious** (0.50 to 0.90) or **No strong sign (this does not mean safe)**. The model is pre-trained and public, not trained by MAMZO, and not calibrated. The **Risk score** (0 to 100) is the model estimate times 100; it is not a probability and not proof, and the rules are not mixed into it. Only single PE files up to 50 MB are scored; Linux programs, ZIP files and larger files get no verdict.

Measured by the author:

| Set | Files | Model 0.90 or more | 0.50 or more |
|---|---|---|---|
| Clean, Python packages | 222 | 0 | 2 |
| Clean, real tools | 46 | 1 (WinSW, a false alarm) | 2 |
| Malware, course set | 258 | 211 (82%) | 233 |

The course malware is public and was not checked against the training data of the model, so 82% is probably an upper bound for new malware. The false-alarm rate is below about 1.4% on the Python-package set and about 2% (1 file) on real tools; for commercial, packed and .NET software it is unknown. The 0.90 line was suggested before these sets were measured and was not tuned on them.

| Set for the rules | Files | At least one weak hit | Strong hit |
|---|---|---|---|
| Clean, Python packages | 222 | 104 (47%) | 1 (win32process.pyd) |
| Clean, larger set (about 30 packages) | 643 | 479 (74%) | 4 |
| Malware, course set | 123 | 106 had any rule | 9 |

So a weak hit is background noise on ordinary software, a strong hit is rare in both sets, and a missing hit means nothing. The rules are not part of the verdict.
The sandbox has no internet and a program can notice it, so use an isolated VM for a full picture. A packed or
encrypted payload shows up as high entropy and packing hints, not as a confirmed detection.

## Your data

Results and quarantined samples stay on your machine:

| System | Folder |
|---|---|
| macOS | `~/Library/Application Support/MAMZO` |
| Windows | `%APPDATA%\MAMZO` |
| Linux | `~/.local/share/MAMZO` (or `$XDG_DATA_HOME/MAMZO`) |

The log file `mamzo.log` is in the same folder. Reports go where you save them; on Linux that is the download folder of the browser.

**Upgrade on Linux:** unpack the new version and run its `install.sh`; close MAMZO first. The older version is kept beside it and can be deleted. **Uninstall on Linux:** delete `~/.local/share/MAMZO-app`, `~/.local/share/applications/mamzo.desktop` and `~/.local/bin/mamzo`; delete `~/.local/share/MAMZO` too if you do not want to keep your analyses.

## Build from source

Needs Python 3.11, 3.12 or 3.13.

```bash
pip install -r requirements-desktop.txt
python desktop/launcher.py          # run directly
pip install pyinstaller
python packaging/build.py           # build the app for your OS into dist/
```

This plain build has no Verdict or Risk score. For those, also install the model packages and download the published model
(the CI steps in `.github/workflows/build.yml` do exactly this and check the file's SHA-256), then point `MAMZO_EMBER_MODEL`
at it or put it in `packaging/models/`. On macOS the model also needs `brew install libomp`.

Pushing a version tag such as `vX.Y.Z` makes GitHub Actions build the macOS, Windows and Linux apps,
smoke-test each one and attach them to a draft release (publish it after checking all platforms are there).

## Security notes

The local API listens on 127.0.0.1 only, on a random port, and every request needs a per-session token, so other programs
and web pages on the same computer cannot use it. Damaged archives or members are reported as notes instead of stopping the analysis.
Tests: `pip install pytest httpx`, then `cd backend && python -m pytest tests -q`.

## Safety

Analyze real malware only on a machine you are comfortable with, and never double-click a sample.
This project is for education and authorized analysis.

## License

MIT, see [LICENSE](LICENSE). The packaged apps hold the licence texts of the software they contain in `THIRD-PARTY-NOTICES.txt`.

## Credits

MAMZO continues the course project created by the original MAMZO team (Mohamed Salah, Ahmed Ibrahim, Marwan Atef, Ziad Ahmed and Omar Hany; the name comes from their first names), as assigned by Dr. Mohamed Elhamahmy. The cross-file attack-chain rules and the chat-webhook, gateway-URL and browser-data indicators were inspired by the team's public repository "mamzo-suite-for-static-malware-analysis" (github.com/abdelkadirr112). They are written from scratch here; no code was copied.
