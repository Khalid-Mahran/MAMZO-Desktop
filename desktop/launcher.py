"""MAMZO desktop launcher (macOS, Windows, Linux).

Starts the analysis API on 127.0.0.1 (random port) and shows the UI in a native window.
If a native window is not available (Linux without GTK/WebKit), it uses an app window of an installed
Chrome, Chromium, Edge or Brave, and only then the default browser. Samples are only read as bytes. A sample runs only in the Docker sandbox, when the user starts it.
"""
import os
import pathlib
import secrets
import socket
import sys
import threading
import time
import webbrowser

# Windowed builds on Windows have no console: make print() and logging harmless.
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")

# Folder that holds backend/ and desktop/ (the repo root, or PyInstaller's bundle folder).
HOME = pathlib.Path(getattr(sys, "_MEIPASS", pathlib.Path(__file__).resolve().parent.parent))
UI_DIR = HOME / "desktop" / "ui"


def setup_logging(folder: pathlib.Path) -> None:
    """A log file next to the data, so a failed analysis can be diagnosed even in a windowed build with no console."""
    import logging
    import logging.handlers

    try:
        h = logging.handlers.RotatingFileHandler(folder / "mamzo.log", maxBytes=1_000_000, backupCount=2, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        root = logging.getLogger("mamzo")
        root.setLevel(logging.INFO)
        root.addHandler(h)
    except OSError:
        pass


def data_dir() -> pathlib.Path:
    if sys.platform == "darwin":
        return pathlib.Path.home() / "Library" / "Application Support" / "MAMZO"
    if sys.platform.startswith("win"):
        return pathlib.Path(os.environ.get("APPDATA", pathlib.Path.home() / "AppData" / "Roaming")) / "MAMZO"
    return pathlib.Path(os.environ.get("XDG_DATA_HOME", pathlib.Path.home() / ".local" / "share")) / "MAMZO"


DATA = data_dir()


def prepare_environment() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    if not sys.platform.startswith("win"):
        try:
            os.chmod(DATA, 0o700)  # the history database and the log hold file names and hashes: other users of this computer must not read them
        except OSError:
            pass
    setup_logging(DATA)
    quarantine = DATA / "quarantine"
    quarantine.mkdir(mode=0o700, exist_ok=True)
    os.environ["DATABASE_URL"] = f"sqlite:///{(DATA / 'mamzo.db').as_posix()}"
    os.environ["REDIS_URL"] = "redis://127.0.0.1:1/0"  # not used by the desktop app
    os.environ["SECRET_KEY"] = secrets.token_hex(16)
    os.environ["QUARANTINE_DIR"] = str(quarantine)
    os.environ["MAX_UPLOAD_MB"] = "5120"  # 5 GB; files are streamed to disk and memory-mapped
    os.environ["MAMZO_SETTINGS"] = str(DATA / "settings.json")
    os.environ.setdefault("MAMZO_TOKEN", secrets.token_urlsafe(24))  # only this run's window knows it (tests may set their own)
    os.environ["MAMZO_TICKET"] = secrets.token_urlsafe(24)  # opens the first page, then loses its value
    os.environ.setdefault("MAMZO_REQUIRE_TOKEN", "1")  # without a token the API refuses to answer
    sys.path.insert(0, str(HOME / "backend"))


def free_port() -> int:
    if os.environ.get("MAMZO_PORT"):  # tests: fixed port
        return int(os.environ["MAMZO_PORT"])
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Api:
    """Exposed to the UI: lets the user save a report/rule through a native Save dialog."""

    def __init__(self):
        self._window = None

    def save_text(self, filename: str, text: str):
        import webview

        safe = "".join(c for c in filename if c.isalnum() or c in "._- ")[:80] or "mamzo.txt"
        picked = self._window.create_file_dialog(webview.SAVE_DIALOG, save_filename=safe)
        if not picked:
            return {"saved": False}
        path = picked if isinstance(picked, str) else picked[0]
        pathlib.Path(path).write_text(text, encoding="utf-8")
        return {"saved": True, "path": str(path)}

    def save_b64(self, filename: str, b64: str):
        """Same as save_text for binary files (the Word report). The content is base64."""
        import base64

        import webview

        safe = "".join(c for c in filename if c.isalnum() or c in "._- ")[:80] or "mamzo.bin"
        picked = self._window.create_file_dialog(webview.SAVE_DIALOG, save_filename=safe)
        if not picked:
            return {"saved": False}
        path = picked if isinstance(picked, str) else picked[0]
        pathlib.Path(path).write_bytes(base64.b64decode(b64))
        return {"saved": True, "path": str(path)}


def say(text: str) -> None:
    """print() that never crashes. The windowed Windows build can have no usable stdout (a closed or invalid handle
    raises OSError [Errno 22]), and a status line is not worth failing to start."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        pass


IN_TAB, QUIT = threading.Event(), threading.Event()  # shown in an ordinary browser tab; the Quit button was pressed


def start_server():
    import uvicorn
    from fastapi.staticfiles import StaticFiles

    from app.core.init_db import init_db
    from app.main import app

    import logging
    import re

    from sqlalchemy.exc import DatabaseError

    try:
        init_db()
    except DatabaseError as err:
        if not re.search("not a database|malformed", str(err.orig or err)):  # in use or not writable is not damaged: nothing may be moved
            logging.getLogger("mamzo").error("the history database cannot be opened: %s", err.orig or err)
            say(f"The history file cannot be opened ({err.orig or err}). Close other MAMZO windows and check that {DATA} can be written.")
            sys.exit(1)
        # the file is damaged: keep it aside and start with an empty one instead of not starting
        from app.core.database import engine

        engine.dispose()
        bad = DATA / f"mamzo.db.damaged-{time.strftime('%Y%m%d-%H%M%S')}"
        os.replace(DATA / "mamzo.db", bad)
        logging.getLogger("mamzo").error("the database was damaged (%s); it is kept as %s", type(err.orig or err).__name__, bad.name)
        say(f"The history file was damaged. It is kept as {bad}, and a new one was started.")
        init_db()

    @app.get("/api/quit")
    def can_quit():
        return {"available": IN_TAB.is_set()}

    @app.post("/api/quit")
    def quit_now():
        QUIT.set()
        return {"ok": True}

    app.mount("/", StaticFiles(directory=str(UI_DIR), html=True), name="ui")
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", log_config=None, proxy_headers=False))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.1)
    return server, port


def show_native_window(port: int) -> bool:
    """Returns True if a native window was shown and then closed by the user."""
    try:
        import webview
    except Exception:
        return False
    try:
        api = Api()
        api._window = webview.create_window(
            "MAMZO", f"http://127.0.0.1:{port}/?t={os.environ['MAMZO_TICKET']}", js_api=api, width=1320, height=860,
            min_size=(980, 640), background_color="#071225",
        )
        webview.start()
        return True
    except Exception as exc:  # no GTK/WebKit, no WebView2, ...
        say(f"Native window not available ({exc}); trying another way.")
        return False


def show_app_window(open_url: str) -> bool:
    """Linux: a window of its own, without tabs or an address bar, drawn by an installed Chrome, Chromium, Edge or Brave.

    It uses a separate profile, so nothing is shared with the user's browser and closing the window ends MAMZO.
    """
    import shutil
    import subprocess
    import tempfile

    env = dict(os.environ)
    env.pop("MAMZO_TOKEN", None)
    env.pop("MAMZO_TICKET", None)
    if getattr(sys, "frozen", False):  # PyInstaller puts its own libraries first; the browser needs those of the system
        old = env.pop("LD_LIBRARY_PATH_ORIG", None)
        env.pop("LD_LIBRARY_PATH", None)
        if old:
            env["LD_LIBRARY_PATH"] = old
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable", "brave-browser"):
        exe = shutil.which(name)
        if not exe:
            continue
        begin = time.monotonic()
        # A profile for this run only: with a shared one the browser hands the window to an older MAMZO that is still open, and ends at once.
        with tempfile.TemporaryDirectory(prefix="mamzo-window-", ignore_cleanup_errors=True) as profile:
            try:
                code = subprocess.run([exe, f"--app={open_url}", f"--user-data-dir={profile}", "--class=MAMZO", "--window-size=1280,860", "--no-first-run", "--no-default-browser-check",
                                       "--disable-sync", "--disable-extensions", "--disable-background-networking"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
            except OSError:
                continue
        if code == 0 or time.monotonic() - begin > 5:
            return True
    return False


def run_mcp() -> None:
    """`MAMZO --mcp`: speak the Model Context Protocol on stdin/stdout so an AI client (for example Claude Desktop)
    can use MAMZO. stdout carries the protocol, so nothing else may print there. Read-only: the sandbox cannot be started from here."""
    prepare_environment()
    if sys.stdin is None or getattr(sys.stdout, "name", None) == os.devnull:
        # The windowed Windows build has no console pipes, so the protocol cannot run there.
        (DATA / "mcp-error.txt").write_text("MAMZO --mcp needs a console. Run it from source: python desktop/launcher.py --mcp\n")
        sys.exit(2)
    from app.mcp_server import main as mcp_main

    mcp_main()


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "--ember-child":  # the app scoring one file in a separate process
        sys.path.insert(0, str(HOME / "backend"))
        from app.services.static_analysis.ml_ember import child_main
        child_main(sys.argv[2])
        return
    if sys.argv[1:] == ["--yara-child"]:  # the app scanning with YARA rules in a separate process
        sys.path.insert(0, str(HOME / "backend"))
        from app.services.static_analysis.yara_scan import child_main as yara_main
        yara_main()
        return
    if sys.argv[1:2] in (["scan"], ["evidence"], ["--help"]):  # the command line, also in the packaged app
        sys.path.insert(0, str(HOME / "backend"))
        from app.cli import entry
        sys.exit(entry(sys.argv[1:]))
    if "--mcp" in sys.argv[1:]:
        run_mcp()
        return
    prepare_environment()
    if os.name != "nt":
        import signal
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # leave through the normal way: the window closes and its profile is removed
    server, port = start_server()
    url = f"http://127.0.0.1:{port}/"
    open_url = f"{url}?t={os.environ['MAMZO_TICKET']}"  # not printed
    say(f"MAMZO is running at {url}")
    try:
        if os.environ.get("MAMZO_HEADLESS") == "1":  # tests: serve only, no window, no browser
            while True:
                time.sleep(1)
        elif not show_native_window(port) and not (sys.platform == "linux" and show_app_window(open_url)):
            IN_TAB.set()
            if getattr(sys, "frozen", False) and sys.platform == "linux":  # the browser needs the libraries of the system, not ours
                old = os.environ.pop("LD_LIBRARY_PATH_ORIG", None)
                os.environ.pop("LD_LIBRARY_PATH", None)
                if old:
                    os.environ["LD_LIBRARY_PATH"] = old
            webbrowser.open(open_url)
            say("Press Quit MAMZO in the page, or Ctrl+C here, to stop MAMZO.")
            while not QUIT.wait(1):
                pass
            time.sleep(0.5)  # let the answer of the button reach the page
    except KeyboardInterrupt:
        pass
    finally:
        server.should_exit = True


if __name__ == "__main__":
    main()
