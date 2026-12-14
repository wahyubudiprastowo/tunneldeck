"""Windows service control for TunnelDeck via Scheduled Tasks.

The macOS build drives a LaunchAgent through ``deck_service``; on Windows the
same keeper runs as a logon scheduled task with highest privileges.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from ouc_common import CREATE_NO_WINDOW, task_exists

TASK_NAME = "TunnelDeck-Keeper"


def _popen(args: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    kwargs = {
        "capture_output": True,
        "text": True,
        "timeout": timeout,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    return subprocess.run(["schtasks", *args], **kwargs)


def task_state() -> str:
    try:
        res = _popen(["/Query", "/TN", TASK_NAME, "/FO", "LIST", "/V"], timeout=30.0)
        if res.returncode != 0:
            return ""
        for line in (res.stdout or "").splitlines():
            if line.lower().startswith("status:"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return ""


def _keeper_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --keeper'
    pyw = Path(sys.executable).with_name("pythonw.exe")
    runner = pyw if pyw.is_file() else Path(sys.executable)
    script = Path(__file__).resolve().parent / "deck_keeper_win.py"
    return f'"{runner}" "{script}"'


def register() -> tuple[bool, str]:
    cmd = _keeper_command()
    try:
        res = _popen(
            ["/Create", "/TN", TASK_NAME, "/TR", cmd, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F"],
            timeout=30.0,
        )
    except Exception as exc:
        return False, str(exc)
    if res.returncode == 0:
        return True, f"Registered scheduled task {TASK_NAME}"
    return False, (res.stderr or res.stdout or "schtasks create failed").strip()


def status(home: Path | None = None) -> dict:
    loaded = task_exists(TASK_NAME)
    state = task_state() if loaded else ""
    return {
        "loaded": loaded,
        "running": state.lower() == "running",
        "task": TASK_NAME,
        "state": state or ("Ready" if loaded else "Not installed"),
    }


def start(root: Path | None = None, home: Path | None = None) -> dict:
    if not task_exists(TASK_NAME):
        ok, msg = register()
        if not ok:
            raise ValueError(msg)
    res = _popen(["/Run", "/TN", TASK_NAME], timeout=30.0)
    if res.returncode != 0:
        raise ValueError((res.stderr or res.stdout or "schtasks run failed").strip())
    for _ in range(10):
        time.sleep(0.3)
        st = status(home)
        if st["running"]:
            break
    return status(home)


def stop(home: Path | None = None) -> dict:
    _popen(["/End", "/TN", TASK_NAME], timeout=30.0)
    time.sleep(0.4)
    return status(home)


def restart(root: Path | None = None, home: Path | None = None) -> dict:
    stop(home)
    time.sleep(0.6)
    return start(root, home)


def main() -> int:
    action = sys.argv[1].lower() if len(sys.argv) > 1 else "status"
    try:
        if action == "start":
            print(start())
        elif action == "stop":
            print(stop())
        elif action == "restart":
            print(restart())
        elif action == "install":
            ok, msg = register()
            print(msg)
            return 0 if ok else 1
        else:
            print(status())
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
