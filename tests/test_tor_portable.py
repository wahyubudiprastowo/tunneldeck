"""Portable Tor process ownership tests (shared macOS and Windows)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import tor_manager


class _FakeProc:
    def __init__(self, pid: int, name: str, exe: str, cmdline: list[str]) -> None:
        self.pid = pid
        self.info = {"pid": pid, "name": name, "exe": exe, "cmdline": cmdline}
        self.killed = False

    def name(self) -> str:
        return str(self.info["name"])

    def kill(self) -> None:
        self.killed = True


class PortableTorProcessTests(unittest.TestCase):
    def test_sweep_finds_deck_portable_tor_only(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            tor_dir = base / "tor"
            data_dir = tor_dir / "data"
            portable = _FakeProc(
                101,
                "tor.exe",
                str(tor_dir / "tor" / "tor.exe"),
                ["tor.exe", "--DataDirectory", str(data_dir), "--SocksPort", "127.0.0.1:9050"],
            )
            browser = _FakeProc(
                102,
                "tor",
                "/Applications/Tor Browser.app/Contents/MacOS/Tor/tor",
                ["tor", "--DataDirectory", "/Applications/Tor Browser.app/Data/Tor"],
            )
            other = _FakeProc(103, "explorer.exe", r"C:\Windows\explorer.exe", ["explorer.exe"])
            fake_psutil = SimpleNamespace(process_iter=lambda attrs: [portable, browser, other])
            with mock.patch.object(tor_manager, "TOR_DIR", tor_dir), \
                 mock.patch.object(tor_manager, "TOR_DATA_DIR", data_dir), \
                 mock.patch.dict(sys.modules, {"psutil": fake_psutil}):
                found = tor_manager._portable_tor_processes()
        self.assertEqual([proc.pid for proc in found], [101])

    def test_stop_kills_orphan_without_pid_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            tor_dir = base / "tor"
            data_dir = tor_dir / "data"
            pid_file = base / "tor.pid"
            portable = _FakeProc(
                201,
                "tor.exe",
                str(tor_dir / "tor" / "tor.exe"),
                ["tor.exe", "--DataDirectory", str(data_dir)],
            )
            fake_psutil = SimpleNamespace(
                process_iter=lambda attrs: [portable],
                Process=lambda pid: portable,
            )
            with mock.patch.object(tor_manager, "TOR_DIR", tor_dir), \
                 mock.patch.object(tor_manager, "TOR_DATA_DIR", data_dir), \
                 mock.patch.object(tor_manager, "TOR_PID_FILE", pid_file), \
                 mock.patch("tor_manager.test_socks5_alive", return_value=False), \
                 mock.patch("tor_manager.time.sleep"), \
                 mock.patch.dict(sys.modules, {"psutil": fake_psutil}):
                ok, msg = tor_manager.stop_portable_tor()
        self.assertTrue(ok, msg)
        self.assertTrue(portable.killed)
        self.assertIn("201", msg)
        self.assertFalse(pid_file.exists())

    def test_stop_reports_clean_when_nothing_is_running(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            pid_file = base / "tor.pid"
            with mock.patch.object(tor_manager, "TOR_PID_FILE", pid_file), \
                 mock.patch("tor_manager._portable_tor_processes", return_value=[]):
                ok, msg = tor_manager.stop_portable_tor()
        self.assertTrue(ok, msg)
        self.assertIn("not running", msg.lower())

    def test_start_kills_child_when_socks_never_opens(self) -> None:
        class _Proc:
            def __init__(self) -> None:
                self.pid = 4242
                self.killed = False

            def kill(self) -> None:
                self.killed = True

        proc = _Proc()
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            exe = base / "tor"
            exe.write_text("#!/bin/sh\n", encoding="utf-8")
            pid_file = base / "tor.pid"
            with mock.patch.object(tor_manager, "TOR_PID_FILE", pid_file), \
                 mock.patch.object(tor_manager, "TOR_DATA_DIR", base / "data"), \
                 mock.patch.object(tor_manager, "TOR_LOG_FILE", base / "tor.log"), \
                 mock.patch("tor_manager.find_tor_exe", return_value=exe), \
                 mock.patch("tor_manager.tor_ready", return_value=None), \
                 mock.patch("tor_manager.is_portable_tor_running", return_value=False), \
                 mock.patch("tor_manager.stop_portable_tor", return_value=(True, "")), \
                 mock.patch("tor_manager.test_socks5_alive", return_value=False), \
                 mock.patch("tor_manager.time.sleep"), \
                 mock.patch("tor_manager.subprocess.Popen", return_value=proc):
                ok, msg = tor_manager.start_portable_tor()
        self.assertFalse(ok)
        self.assertTrue(proc.killed, "a tor.exe that never listens must be killed")
        self.assertFalse(pid_file.exists())
        self.assertIn("did not respond", msg)

    def test_tor_ready_accepts_open_listener_when_handshake_times_out(self) -> None:
        with mock.patch("tor_manager.test_socks5_alive", return_value=False), \
             mock.patch("tor_manager.is_port_open", side_effect=lambda port, **kw: port == 9050), \
             mock.patch("tor_manager.time.sleep"):
            self.assertEqual(tor_manager.tor_ready(), ("127.0.0.1", 9050))

    def test_tor_ready_none_when_nothing_listens(self) -> None:
        with mock.patch("tor_manager.test_socks5_alive", return_value=False), \
             mock.patch("tor_manager.is_port_open", return_value=False), \
             mock.patch("tor_manager.time.sleep"):
            self.assertIsNone(tor_manager.tor_ready())

    def test_start_reuses_a_bootstrapping_tor_without_killing_it(self) -> None:
        with mock.patch("tor_manager.tor_ready", return_value=None), \
             mock.patch("tor_manager.is_portable_tor_running", return_value=True), \
             mock.patch("tor_manager.test_socks5_alive", side_effect=[False, True]), \
             mock.patch("tor_manager.time.sleep"), \
             mock.patch("tor_manager.stop_portable_tor") as m_stop, \
             mock.patch("tor_manager.subprocess.Popen") as m_popen:
            ok, msg = tor_manager.start_portable_tor()
        self.assertTrue(ok, msg)
        m_stop.assert_not_called()
        m_popen.assert_not_called()

    def test_start_returns_early_when_tor_already_runs(self) -> None:
        with mock.patch("tor_manager.tor_ready", return_value=("127.0.0.1", 9050)), \
             mock.patch("tor_manager.subprocess.Popen") as m_popen:
            ok, msg = tor_manager.start_portable_tor()
        self.assertTrue(ok, msg)
        self.assertIn("already running", msg)
        m_popen.assert_not_called()

