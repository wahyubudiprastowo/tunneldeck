"""Task Scheduler registration for the Windows keeper."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import deck_service_win


class KeeperTaskXmlTests(unittest.TestCase):
    def test_task_has_no_execution_limit_and_self_heals(self) -> None:
        with mock.patch.object(sys, "frozen", True, create=True), \
             mock.patch.object(sys, "executable", r"C:\Users\me\AppData\Local\opencode-unlimited\tunneldeck-app\TunnelDeck.exe"):
            xml = deck_service_win.build_keeper_task_xml()

        # Windows' default for a task is a 72-hour limit, which killed the keeper.
        self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", xml)
        self.assertIn("<RestartOnFailure>", xml)
        self.assertIn("<Interval>PT5M</Interval>", xml)
        self.assertIn("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", xml)
        self.assertIn("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>", xml)
        self.assertIn("<StartWhenAvailable>true</StartWhenAvailable>", xml)
        self.assertIn("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>", xml)
        self.assertIn("<LogonTrigger>", xml)
        self.assertIn("<TimeTrigger>", xml)
        self.assertIn("<Arguments>--keeper</Arguments>", xml)
        self.assertIn("TunnelDeck.exe", xml)

    def test_register_writes_utf16_xml_and_calls_schtasks(self) -> None:
        calls: list[list[str]] = []

        def fake_popen(args, timeout=20.0):
            calls.append(list(args))
            if args[0] == "/Create":
                xml_path = Path(args[args.index("/XML") + 1])
                raw = xml_path.read_bytes()
                self.assertIn(b"\xff\xfe", raw[:2], "Task Scheduler expects UTF-16 with BOM")
                self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", raw.decode("utf-16"))
            return SimpleNamespace(returncode=0, stdout="SUCCESS", stderr="")

        with mock.patch.object(deck_service_win, "_popen", side_effect=fake_popen):
            ok, msg = deck_service_win.register()

        self.assertTrue(ok, msg)
        self.assertEqual(
            calls[0][:3], ["/Create", "/TN", deck_service_win.TASK_NAME]
        )
        self.assertEqual(calls[0][-1], "/F")

    def test_installer_end_of_missing_task_does_not_abort_registration(self) -> None:
        script = (ROOT / "install-windows-tunneldeck.ps1").read_text(encoding="utf-8")
        # A fresh install has no task to end; bare schtasks under EAP=Stop
        # throws before Register-ScheduledTask runs.
        self.assertNotIn("schtasks /End /TN $task 2>$null", script)
        self.assertIn('cmd.exe /c "schtasks /End /TN `"$task`" >nul 2>&1"', script)

    def test_installer_owns_shortcuts_and_uninstall_removes_leftovers(self) -> None:
        iss = (ROOT / "TunnelDeck.iss").read_text(encoding="utf-8")
        ps1 = (ROOT / "install-windows-tunneldeck.ps1").read_text(encoding="utf-8")
        self.assertIn("[switch]$NoShortcuts", ps1)
        self.assertIn("if (-not $NoShortcuts)", ps1)
        self.assertIn("-InPlace -NoLaunch -NoShortcuts", iss)
        self.assertIn('Type: filesandordirs; Name: "{app}\\_internal"', iss)
        self.assertIn("DelTree(ExpandConstant('{app}'), True, True, True)", iss)
        self.assertIn('"{userdesktop}\\TunnelDeck.lnk"', iss)
        self.assertIn('"{userprograms}\\TunnelDeck.lnk"', iss)

    def test_start_repairs_a_stopped_task_before_running_it(self) -> None:
        events: list[list[str]] = []

        def fake_popen(args, timeout=20.0):
            if args[0] == "/Query":
                return SimpleNamespace(returncode=0, stdout="Status: Ready\n", stderr="")
            events.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        states = iter([
            {"loaded": True, "running": False, "task": "TunnelDeck-Keeper", "state": "Ready"},
            {"loaded": True, "running": True, "task": "TunnelDeck-Keeper", "state": "Running"},
        ])
        with mock.patch.object(deck_service_win, "_popen", side_effect=fake_popen), \
             mock.patch.object(deck_service_win, "status", side_effect=lambda *_: next(states)), \
             mock.patch.object(deck_service_win, "register", return_value=(True, "ok")) as register:
            st = deck_service_win.start()

        self.assertTrue(st["running"])
        register.assert_called_once_with()
        self.assertEqual(events[0][0], "/Run")
        self.assertEqual(events[0][2], deck_service_win.TASK_NAME)

    def test_start_leaves_a_running_task_alone(self) -> None:
        running = {"loaded": True, "running": True, "task": "TunnelDeck-Keeper", "state": "Running"}
        with mock.patch.object(deck_service_win, "status", return_value=running), \
             mock.patch.object(deck_service_win, "register") as register, \
             mock.patch.object(deck_service_win, "_popen") as popen:
            st = deck_service_win.start()

        self.assertTrue(st["running"])
        register.assert_not_called()
        popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
