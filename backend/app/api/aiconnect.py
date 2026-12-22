"""Helps the user connect an AI client (Claude Desktop, Claude Code, other MCP clients) to MAMZO's MCP server.

Nothing here talks to an AI service. It only shows the command that starts the MCP server and, when the user presses the
button, adds a `mamzo` entry to Claude Desktop's own config file (after making a backup copy of it).
"""
import json
import os
import shutil
import tempfile
import sys
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.core.config import settings

router = APIRouter()


def server_command() -> tuple[str, list[str], str | None]:
    """(command, args, problem). A problem means this build cannot be used as an MCP server."""
    if getattr(sys, "frozen", False):
        if sys.platform.startswith("win"):
            return sys.executable, ["--mcp"], "The packaged Windows app has no console, so it cannot be an MCP server. Run MAMZO from source on Windows (python desktop/launcher.py --mcp)."
        if "/AppTranslocation/" in sys.executable:  # macOS runs a downloaded app from a temporary place that disappears
            return sys.executable, ["--mcp"], "Move MAMZO to the Applications folder, open it from there, and come back here."
        return sys.executable, ["--mcp"], None
    launcher = Path(__file__).resolve().parents[3] / "desktop" / "launcher.py"
    return sys.executable, [str(launcher), "--mcp"], None


def samples_dir() -> Path:
    return Path(settings.quarantine_dir).resolve().parent / "samples"


def desktop_config_path() -> Path:
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    if sys.platform.startswith("win"):
        return Path(os.environ.get("APPDATA", home / "AppData" / "Roaming")) / "Claude" / "claude_desktop_config.json"
    return home / ".config" / "Claude" / "claude_desktop_config.json"


def entry(folders: list[str]) -> dict:
    command, args, _ = server_command()
    env = {"MAMZO_MCP_DIRS": os.pathsep.join(folders)}
    return {"command": command, "args": args, "env": env}


def _folders(extra: list[str] | None) -> list[str]:
    out = [str(samples_dir())]
    for f in extra or []:
        p = Path(f).expanduser()
        if not p.is_absolute() or not p.is_dir():
            raise HTTPException(400, f"Not an existing folder with a full path: {f}")
        r = p.resolve()
        home = Path.home().resolve()
        if r == r.parent or r == home or r in home.parents:  # a drive root, the home folder or one of its parents gives the AI far too much
            raise HTTPException(400, f"Too broad: {f}. Pick the folder that holds your samples.")
        out.append(str(r))
    return list(dict.fromkeys(out))


class FoldersBody(BaseModel):
    folders: list[str] = []


@router.get("/ai/info")
def info() -> dict:
    command, args, problem = server_command()
    cfg = desktop_config_path()
    configured = False
    try:
        configured = "mamzo" in (json.loads(cfg.read_text(encoding="utf-8")).get("mcpServers") or {})
    except (OSError, ValueError, AttributeError):
        pass
    folders = [str(samples_dir())]
    e = entry(folders)
    quoted = " ".join([f'"{command}"'] + [f'"{a}"' for a in args])
    return {
        "problem": problem,
        "samples_folder": folders[0],
        "claude_desktop_config": str(cfg),
        "claude_desktop_config_exists": cfg.exists(),
        "configured_in_claude_desktop": configured,
        "json": json.dumps({"mcpServers": {"mamzo": e}}, indent=2),
        "claude_code_command": f'claude mcp add mamzo -e MAMZO_MCP_DIRS="{folders[0]}" -- {quoted}',
    }


@router.post("/ai/claude-desktop")
def add_to_claude_desktop(body: FoldersBody) -> dict:
    _, _, problem = server_command()
    if problem:
        raise HTTPException(400, problem)
    folders = _folders(body.folders)
    Path(folders[0]).mkdir(parents=True, exist_ok=True)
    cfg = desktop_config_path().resolve()  # a link stays a link
    data: dict = {}
    if cfg.exists():
        try:
            data = json.loads(cfg.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise HTTPException(400, "Claude Desktop's config file could not be read as JSON, so it was left unchanged.")
        if not isinstance(data, dict) or not isinstance(data.get("mcpServers", {}), dict):
            raise HTTPException(400, "Claude Desktop's config has an unexpected shape, so it was left unchanged.")
        backup = cfg.with_name(f"{cfg.name}.bak-mamzo-{time.strftime('%Y%m%d-%H%M%S')}")
        shutil.copy2(cfg, backup)
    else:
        cfg.parent.mkdir(parents=True, exist_ok=True)
        backup = None
    data.setdefault("mcpServers", {})["mamzo"] = entry(folders)
    mode = cfg.stat().st_mode & 0o777 if cfg.exists() else 0o600  # the file can hold secrets of other servers: keep its rights
    fd, tmp = tempfile.mkstemp(dir=cfg.parent, prefix=cfg.name + ".")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.chmod(tmp, mode)
    os.replace(tmp, cfg)
    return {"ok": True, "config": str(cfg), "backup": str(backup) if backup else None, "folders": folders,
            "next": "Quit Claude Desktop completely and open it again, then ask it to call mamzo_info."}
