"""Starts the sandbox: one throw-away Docker container for one sample. The application itself never starts a sample.

What the container gets: the bytes of the sample on standard input. What it does not get: a network card, a folder of this computer,
a writable disk (only a small memory disk), any privilege, root, or more than 1 GB of memory and one processor.

A sample really runs in the container: a Linux program under strace, a Windows program under Wine. A container shares the kernel of the machine it is on. Docker Desktop on macOS and
Windows puts it in a virtual machine of its own. On a Linux computer there is no such wall, so MAMZO asks for a confirmation that
the computer is an isolated VM.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAX_SAMPLE = 100 * 1024 * 1024
MAX_OUTPUT = 80 * 1024 * 1024
_one = threading.Lock()  # one sample at a time
_start = threading.Lock()
_build = {"state": "idle", "log": "", "step": ""}
_ENV = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SystemRoot", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "ProgramData", "ProgramFiles", "TEMP", "TMP", "TMPDIR", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG",
        "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")


class SandboxError(Exception):
    """Safe to show."""


def image() -> str:
    """The tag holds a hash of the recipe, so an old box is never used with a new MAMZO."""
    h = hashlib.sha256()
    for n in ("Dockerfile", "guest.py"):
        h.update((HERE / n).read_bytes().replace(b"\r\n", b"\n"))
    return "mamzo-sandbox:" + h.hexdigest()[:12]


def docker() -> str | None:
    found = shutil.which("docker")
    if found:
        return found
    for p in ("/usr/local/bin/docker", "/opt/homebrew/bin/docker", str(Path.home() / ".docker/bin/docker"), "/Applications/Docker.app/Contents/Resources/bin/docker",
              r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"):  # an app started from the Dock or Explorer has a short PATH
        if Path(p).is_file():
            return p
    return None


def _env() -> dict:
    env = {k: os.environ[k] for k in _ENV if k in os.environ}
    exe = docker()
    if exe:  # helpers such as docker-credential-desktop sit next to it
        env["PATH"] = str(Path(exe).parent) + os.pathsep + env.get("PATH", "")
    return env


def _call(args: list, timeout: float, data: bytes | None = None):
    exe = docker()
    if not exe:
        raise SandboxError(f"Docker is not installed. Install {_NAME}, start it, and try again.")
    return subprocess.run([exe, *args], input=data, stdin=subprocess.DEVNULL if data is None else None, capture_output=True, timeout=timeout, env=_env(), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _run_box(args: list, timeout: float, data: bytes):
    """Like _call, but stops reading at a limit: the sample must not be able to fill the memory of this computer."""
    exe = docker()
    if not exe:
        raise SandboxError(f"Docker is not installed. Install {_NAME}, start it, and try again.")
    p = subprocess.Popen([exe, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_env(), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    got = {"out": bytearray(), "err": bytearray()}
    over = []

    def feed():
        try:
            p.stdin.write(data)
            p.stdin.close()
        except OSError:
            pass

    def drain(stream, key, limit):
        while part := stream.read1(1 << 16):
            if len(got[key]) + len(part) > limit:
                over.append(key)
                p.kill()
                return
            got[key] += part

    threads = [threading.Thread(target=t, args=a, daemon=True) for t, a in ((feed, ()), (drain, (p.stdout, "out", MAX_OUTPUT)), (drain, (p.stderr, "err", 1 << 20)))]
    for t in threads:
        t.start()
    try:
        p.wait(timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        raise
    finally:
        for t in threads:
            t.join(5)
    if over:
        raise SandboxError("The sandbox returned too much data and was stopped.")
    return subprocess.CompletedProcess(args, p.returncode, bytes(got["out"]), bytes(got["err"]))


_NAME = "Docker" if sys.platform.startswith("linux") else "Docker Desktop"


def status() -> dict:
    out = {"docker": bool(docker()), "running": False, "ready": False, "own_vm": False, "can_start": False, "build": _build["state"], "step": _build["step"], "log": _build["log"][-1500:]}
    if not out["docker"]:
        return {**out, "message": f"Docker is not installed. Install {_NAME}, start it, then press Check again. All other tabs work without it."}
    try:
        r = _call(["version", "--format", "{{.Server.Os}}/{{.Server.Arch}}"], 15)
        if r.returncode or b"/" not in r.stdout:
            if b"permission denied" in r.stderr.lower():
                return {**out, "message": "Docker is running, but this user may not use it. An administrator can add the user to the docker group (that group has the same power as root), or set up rootless Docker."}
            out["can_start"] = _starter() is not None
            return {**out, "message": "Docker is installed but not running." + (" It is started when you press the button." if out["can_start"] else f" Start {_NAME}.")}
        out["running"] = True
        out["own_vm"] = sys.platform in ("darwin", "win32") and _local()
        out["platform"] = r.stdout.decode("utf-8", "replace").strip()
        if not out["platform"].startswith("linux/"):
            return {**out, "message": "Docker is set to Windows containers. Switch it to Linux containers."}
        out["ready"] = _call(["image", "inspect", "--format", "{{.Id}}", image()], 15).returncode == 0
    except (subprocess.TimeoutExpired, OSError, SandboxError):
        return {**out, "message": "Docker did not answer."}
    return {**out, "message": "Ready." if out["ready"] else "The sandbox is not prepared yet."}


def _local() -> bool:
    """Is Docker on this computer? A context can point to a server, and there the sample would share the kernel of that server."""
    r = _call(["context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], 15)
    return r.returncode == 0 and r.stdout.decode("utf-8", "replace").strip().startswith(("unix://", "npipe://"))


def _starter() -> list | None:
    """The command that opens Docker Desktop. On Linux Docker is a service that only an administrator starts."""
    if sys.platform == "darwin" and Path("/Applications/Docker.app").is_dir():
        return ["/usr/bin/open", "-g", "-a", "/Applications/Docker.app"]
    exe = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Docker" / "Docker" / "Docker Desktop.exe"
    return [str(exe)] if sys.platform == "win32" and exe.is_file() else None


def _wake() -> None:
    """Open Docker Desktop and wait until it answers."""
    subprocess.Popen(_starter() or [], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=_env())
    end = time.monotonic() + 240
    while time.monotonic() < end:
        time.sleep(3)
        if status()["running"]:
            return
    raise SandboxError("Docker Desktop was opened but did not become ready in four minutes. Look at its window: it may ask for something.")


def prepare() -> dict:
    """Make the box ready in the background: open Docker Desktop if it is closed, and build the image if it is missing. Building is the only
    step that uses the internet, and it happens once."""
    with _start:
        busy = _build["state"] == "running"
        if not busy:
            _build.update(state="running", log="", step="")
    if busy:
        return status()

    def work():
        try:
            st = status()
            if not st["running"]:
                _build["step"] = "Starting Docker Desktop…"
                _wake()
                st = status()
            if st["ready"]:
                return _build.update(state="idle", step="")
            if not st.get("platform", "").startswith("linux/"):
                raise SandboxError(st["message"])
            _build["step"] = "Building the sandbox, only this first time. It downloads about 500 MB and takes some minutes…"
            args = ["build", "--platform", "linux/amd64", "-t", image()]
            if os.environ.get("MAMZO_SANDBOX_BASE"):
                args += ["--build-arg", "BASE=" + os.environ["MAMZO_SANDBOX_BASE"]]
            r = _call([*args, str(HERE)], 1800)
            _build.update(state="idle" if r.returncode == 0 else "failed", log=(r.stdout + r.stderr).decode("utf-8", "replace")[-4000:])
        except subprocess.TimeoutExpired:
            _build.update(state="failed", log="Building took longer than 30 minutes.")
        except Exception as e:  # noqa: BLE001
            _build.update(state="failed", log=str(e)[:500])
        return None

    threading.Thread(target=work, daemon=True, name="mamzo-sandbox-build").start()
    return status()


def command(name: str, windows: bool = False) -> list:
    return ["run", "--rm", "-i", "--name", name, "--pull", "never", "--platform", "linux/amd64", "--network", "none", *(["--dns", "127.0.0.1"] if windows else []), "--read-only", "--tmpfs", "/work:rw,exec,nosuid,nodev,size=192m,mode=1777",
            "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=64m,mode=1777", "--tmpfs", "/var/tmp:rw,exec,nosuid,nodev,size=32m,mode=1777", "--tmpfs", "/dev/shm:rw,exec,nosuid,nodev,size=32m,mode=1777", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534", "--pids-limit", "128", "--memory", "1g",
            "--memory-swap", "1g", "--cpus", "1", "--ipc", "private", "--hostname", "desktop", "--log-driver", "none", "--ulimit", "core=0", "--ulimit", "nofile=1024", image()]


def run(mode: str, name: str, data: bytes, seconds: int, isolated_vm: bool = False) -> dict:
    """The guest's answer. Raises SandboxError with a message for the user."""
    if len(data) > MAX_SAMPLE:
        raise SandboxError("The sandbox takes files up to 100 MB.")
    st = status()
    if not st["ready"]:
        raise SandboxError(st["message"])
    if mode in ("trace", "windows") and not st["own_vm"] and not isolated_vm:
        raise SandboxError("Here the container shares the kernel of the machine Docker runs on. Confirm that this machine is an isolated VM with a snapshot first.")
    if not _one.acquire(blocking=False):
        raise SandboxError("Another sample is in the sandbox. Wait until it ends.")
    try:
        busy = _call(["ps", "-q", "--filter", "name=^/?mamzo-"], 15).stdout.strip()
    except (subprocess.TimeoutExpired, OSError):
        busy = b""
    if busy:  # a MAMZO that was closed or crashed leaves its box running until its own time limit
        _one.release()
        raise SandboxError("Another sample is still in the sandbox, perhaps from a MAMZO that was closed. It ends by itself within about two minutes.")
    box = "mamzo-" + uuid.uuid4().hex[:16]
    try:
        head = json.dumps({"mode": mode, "name": name, "seconds": seconds}).encode() + b"\n"
        try:
            r = _run_box(command(box, mode == "windows"), seconds + (90 if mode == "windows" else 45), head + bytes(data))
        except subprocess.TimeoutExpired:
            raise SandboxError("The sandbox did not end in time and was stopped.")
        finally:
            try:
                _call(["rm", "-f", box], 20)
            except (subprocess.TimeoutExpired, OSError):
                pass
        try:
            out = json.loads(r.stdout)
        except ValueError:
            if r.returncode in (137, -9):
                raise SandboxError("The sandbox was stopped by Docker, most likely because the sample used too much memory.")
            why = " ".join(r.stderr.decode("utf-8", "replace").split())[-250:]
            raise SandboxError("The sandbox gave no readable answer" + (f": {why}" if why else "."))
        if not isinstance(out, dict):
            raise SandboxError("The answer of the sandbox could not be read.")
        if out.get("error"):
            raise SandboxError("Sandbox: " + str(out["error"])[:300])
        return out
    finally:
        _one.release()
