#!/usr/bin/env python3
"""macOS LaunchAgent lifecycle manager for TunnelDeck."""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
import time
from pathlib import Path

LABEL = "local.tunneldeck.keeper"
SCRIPT_REL = "src/deck_keeper.py"


def domain() -> str:
    return f"gui/{os.getuid()}"


def launchctl(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["/bin/launchctl", *args], capture_output=True, text=True, timeout=20)


def plist_path(home: Path | str | None = None) -> Path:
    base = Path(home) if home else Path.home()
    return base / "Library" / "LaunchAgents" / f"{LABEL}.plist"


def agent_config(repo: Path | str) -> dict:
    repo = Path(repo).resolve()
    py = str(repo / ".venv/bin/python") if (repo / ".venv/bin/python").is_file() else sys.executable
    log_dir = Path.home() / "Library" / "Logs" / "TunnelDeck"
    return {
        "Label": LABEL,
        "ProgramArguments": [py, "-B", str(repo / SCRIPT_REL)],
        "EnvironmentVariables": {"PYTHONDONTWRITEBYTECODE": "1"},
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 2,
        "ProcessType": "Background",
        "WorkingDirectory": str(repo),
        "StandardOutPath": str(log_dir / "keeper.out.log"),
        "StandardErrorPath": str(log_dir / "keeper.err.log"),
    }


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.truncate(0)
        stream.write(data)


def status(home: Path | str | None = None) -> dict:
    plist = plist_path(home)
    res = launchctl("list")
    loaded = False
    if res.returncode == 0:
        for line in res.stdout.splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) >= 3 and parts[2].strip() == LABEL:
                loaded = True
                break
    return {
        "label": LABEL,
        "plist_present": plist.is_file(),
        "loaded": loaded,
    }


def _wait_ready(timeout: float = 15.0) -> None:
    import deck_core
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if deck_core.port_open(deck_core.DECK_PROXY_PORT):
            return
        time.sleep(0.2)


def start(repo: Path | str, home: Path | str | None = None) -> dict:
    plist = plist_path(home)
    cfg = agent_config(repo)
    if not Path(cfg["ProgramArguments"][-1]).is_file():
        raise ValueError(f"Missing keeper script: {cfg['ProgramArguments'][-1]}")
    Path(cfg["StandardOutPath"]).parent.mkdir(parents=True, exist_ok=True)
    new_bytes = plistlib.dumps(cfg)
    same_plist = plist.is_file() and not plist.is_symlink() and plist.read_bytes() == new_bytes
    if same_plist and status(home)["loaded"]:
        res = launchctl("kickstart", "-k", f"{domain()}/{LABEL}")
        if res.returncode == 0:
            _wait_ready()
            return status(home)
    _write_private(plist, new_bytes)
    if status(home)["loaded"]:
        launchctl("bootout", f"{domain()}/{LABEL}")
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline and status(home)["loaded"]:
            time.sleep(0.15)
    res = launchctl("bootstrap", domain(), str(plist))
    if res.returncode != 0:
        raise ValueError("launchctl bootstrap failed: " + res.stderr.strip())
    launchctl("kickstart", f"{domain()}/{LABEL}")
    _wait_ready()
    return status(home)


def restart(repo: Path | str, home: Path | str | None = None) -> dict:
    plist = plist_path(home)
    if plist.is_file() and status(home)["loaded"]:
        res = launchctl("kickstart", "-k", f"{domain()}/{LABEL}")
        if res.returncode == 0:
            _wait_ready()
            return status(home)
    return start(repo, home)


def stop(home: Path | str | None = None) -> dict:
    plist = plist_path(home)
    if status(home)["loaded"]:
        res = launchctl("bootout", f"{domain()}/{LABEL}")
        if res.returncode != 0:
            raise ValueError("launchctl bootout failed: " + res.stderr.strip())
    if plist.is_symlink():
        raise ValueError("Refusing symlink plist")
    if plist.exists():
        if plistlib.loads(plist.read_bytes()).get("Label") != LABEL:
            raise ValueError("Unexpected LaunchAgent label; not removed")
        plist.unlink()
    return status(home)
