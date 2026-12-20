"""Windows service control for TunnelDeck via Scheduled Tasks.

The macOS build drives a LaunchAgent through ``deck_service``; on Windows the
same keeper runs as a scheduled task with highest privileges. The task is
registered from Task Scheduler XML so a re-registration (for example when the
user presses Start after an upgrade) keeps the hardened settings instead of
reverting to ``schtasks /Create`` defaults:

* ``ExecutionTimeLimit`` is ``PT0S`` (unlimited). The default is 72 hours,
  which silently terminates the keeper three days after it starts.
* ``RestartOnFailure`` retries a crashed keeper, and a five-minute repetition
  trigger revives it if the process was ended or the task was stopped.
* Battery and missed-start restrictions are disabled, matching launchd's
  KeepAlive behaviour on macOS.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from xml.sax.saxutils import escape

from ouc_common import CREATE_NO_WINDOW, task_exists

TASK_NAME = "TunnelDeck-Keeper"
REPEAT_INTERVAL = "PT5M"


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


def _keeper_parts() -> tuple[str, str, str]:
    """Return (command, arguments, working directory) for the keeper task."""
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable)
        return str(exe), "--keeper", str(exe.parent)
    pyw = Path(sys.executable).with_name("pythonw.exe")
    runner = pyw if pyw.is_file() else Path(sys.executable)
    script = Path(__file__).resolve().parent / "deck_keeper_win.py"
    return str(runner), f'"{script}"', str(Path(__file__).resolve().parents[1])


def _keeper_command() -> str:
    command, args, _workdir = _keeper_parts()
    return f'"{command}" {args}'


def _current_user_id() -> str:
    """Return the current user's SID (or DOMAIN\\user fallback) for the task."""
    try:
        kwargs: dict = {"capture_output": True, "text": True, "timeout": 5.0}
        if sys.platform == "win32":
            kwargs["creationflags"] = CREATE_NO_WINDOW
        res = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], **kwargs)
        line = (res.stdout or "").strip().splitlines()[0] if (res.stdout or "").strip() else ""
        fields = [f.strip().strip('"') for f in line.split(",")]
        for field in reversed(fields):
            if field.upper().startswith("S-1-"):
                return field
    except Exception:
        pass
    user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    domain = os.environ.get("USERDOMAIN") or os.environ.get("COMPUTERNAME") or ""
    if user and domain:
        return f"{domain}\\{user}"
    return user


def build_keeper_task_xml() -> str:
    """Return Task Scheduler XML for a self-healing keeper task."""
    command, arguments, workdir = _keeper_parts()
    user_id = _current_user_id()
    start_boundary = time.strftime("%Y-%m-%dT%H:%M:%S")
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>TunnelDeck tunnel and app proxy keeper</Description>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>{escape(user_id)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <RestartOnFailure>
      <Count>3</Count>
      <Interval>PT1M</Interval>
    </RestartOnFailure>
    <StartWhenAvailable>true</StartWhenAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>
  </Settings>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
    <TimeTrigger>
      <StartBoundary>{start_boundary}</StartBoundary>
      <Repetition>
        <Interval>{REPEAT_INTERVAL}</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(command)}</Command>
      <Arguments>{escape(arguments)}</Arguments>
      <WorkingDirectory>{escape(workdir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def register() -> tuple[bool, str]:
    try:
        xml = build_keeper_task_xml()
    except Exception as exc:
        return False, str(exc)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / f"{TASK_NAME}.xml"
            xml_path.write_text(xml, encoding="utf-16")
            res = _popen(
                ["/Create", "/TN", TASK_NAME, "/XML", str(xml_path), "/F"],
                timeout=30.0,
            )
    except Exception as exc:
        return False, str(exc)
    if res.returncode == 0:
        return True, f"Registered scheduled task {TASK_NAME}"
    detail = (res.stderr or res.stdout or "schtasks create failed").strip()
    return False, detail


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
    st = status(home)
    if st["running"]:
        return st
    # Re-registering an existing task repairs settings written by older builds
    # (schtasks defaults with a 72-hour execution limit and no auto-restart).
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
    return st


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
