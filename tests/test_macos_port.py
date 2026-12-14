"""Unit tests for the macOS TunnelDeck port across core modules."""

from __future__ import annotations

import plistlib
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import account_pool
import auto_resume
import desktop_brand
import macos_dashboard
import macos_service
import ouc_common
import ouc_firewall
import ouc_watchdog
import tor_manager


@unittest.skipUnless(sys.platform == "darwin", "macOS integration tests")
class MacOSCommonTests(unittest.TestCase):
    def test_get_warp_local_v6_matches_utun_cloudflare(self) -> None:
        fake_addrs = {
            "lo0": [SimpleNamespace(family=socket.AF_INET6, address="::1")],
            "utun4": [
                SimpleNamespace(family=socket.AF_INET6, address="fe80::1%utun4"),
                SimpleNamespace(family=socket.AF_INET6, address="2606:4700:110:8::1"),
            ],
        }
        fake_psutil = SimpleNamespace(net_if_addrs=lambda: fake_addrs)
        with mock.patch.dict(sys.modules, {"psutil": fake_psutil}):
            self.assertEqual(ouc_common.get_warp_local_v6(), "2606:4700:110:8::1")

    def test_task_exists_and_enabled_on_darwin(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            plist = Path(d) / "local.tunneldeck.keeper.plist"
            plist.write_bytes(plistlib.dumps({"Label": "local.tunneldeck.keeper", "Disabled": False}))
            with mock.patch.object(sys, "platform", "darwin"), \
                 mock.patch.object(ouc_common, "macos_launch_plist", return_value=plist):
                self.assertTrue(ouc_common.task_exists(ouc_common.TASK_KEEPER))
                self.assertTrue(ouc_common.task_enabled(ouc_common.TASK_KEEPER))

                plist.write_bytes(plistlib.dumps({"Label": "local.tunneldeck.keeper", "Disabled": True}))
                self.assertFalse(ouc_common.task_enabled(ouc_common.TASK_KEEPER))


@unittest.skipUnless(sys.platform == "darwin", "macOS integration tests")
class MacOSFirewallTests(unittest.TestCase):
    def test_install_and_remove_pfctl_killswitch(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            anchor_file = Path(d) / "com.apple.opencode_leakguard"

            def fake_run(args, timeout=10.0):
                return SimpleNamespace(returncode=0, stdout="block drop out quick\n", stderr="")

            with mock.patch.object(sys, "platform", "darwin"), \
                 mock.patch.object(ouc_firewall, "PF_ANCHOR_FILE", anchor_file), \
                 mock.patch.object(ouc_firewall, "is_admin", return_value=True), \
                 mock.patch.object(ouc_firewall, "run_hidden", side_effect=fake_run):
                ok, msg = ouc_firewall.install_killswitch()
                self.assertTrue(ok, msg)
                self.assertTrue(anchor_file.is_file())
                self.assertTrue(ouc_firewall.is_killswitch_installed())

                ok_rm, msg_rm = ouc_firewall.remove_killswitch()
                self.assertTrue(ok_rm, msg_rm)
                self.assertFalse(anchor_file.exists())

    def test_install_requires_admin_on_darwin(self) -> None:
        with mock.patch.object(sys, "platform", "darwin"), \
             mock.patch.object(ouc_firewall, "is_admin", return_value=False):
            ok, msg = ouc_firewall.install_killswitch()
            self.assertFalse(ok)
            self.assertIn("administrator", msg.lower())


@unittest.skipUnless(sys.platform == "darwin", "macOS integration tests")
class MacOSWatchdogTests(unittest.TestCase):
    def test_start_task_uses_launchctl_kickstart(self) -> None:
        with mock.patch.object(sys, "platform", "darwin"), \
             mock.patch.object(ouc_watchdog, "run_hidden", return_value=SimpleNamespace(returncode=0)) as m:
            self.assertTrue(ouc_watchdog._start_task("OpencodeUnlimited-Guard"))
            args = m.call_args[0][0]
            self.assertEqual(args[0], "/bin/launchctl")
            self.assertEqual(args[1], "kickstart")

    def test_kill_script_matches_python3_on_darwin(self) -> None:
        fake_proc = mock.MagicMock()
        fake_proc.pid = 12345
        fake_proc.info = {"name": "Python", "cmdline": ["/usr/bin/python3", "zen_guard.py"]}
        fake_psutil = SimpleNamespace(process_iter=lambda attrs: [fake_proc])
        with mock.patch.object(sys, "platform", "darwin"), \
             mock.patch.dict(sys.modules, {"psutil": fake_psutil}):
            killed = ouc_watchdog._kill_script("zen_guard.py")
        self.assertEqual(killed, 1)
        fake_proc.kill.assert_called_once()


@unittest.skipUnless(sys.platform == "darwin", "macOS integration tests")
class MacOSTorAndPoolTests(unittest.TestCase):
    def test_tor_bundle_platform_darwin(self) -> None:
        with mock.patch.object(sys, "platform", "darwin"), \
             mock.patch("tor_manager.platform.machine", return_value="arm64"):
            self.assertEqual(tor_manager._tor_bundle_platform(), "macos-aarch64")

    def test_start_portable_tor_no_creationflags_on_darwin(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            tor_bin = base / "tor"
            tor_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            tor_bin.chmod(0o755)
            with mock.patch.object(sys, "platform", "darwin"), \
                 mock.patch.object(tor_manager, "TOR_DIR", base), \
                 mock.patch.object(tor_manager, "TOR_DATA_DIR", base / "data"), \
                 mock.patch.object(tor_manager, "TOR_PID_FILE", base / "tor.pid"), \
                 mock.patch.object(tor_manager, "TOR_LOG_FILE", base / "tor.log"), \
                 mock.patch.object(tor_manager, "tor_ready", return_value=None), \
                 mock.patch.object(tor_manager, "find_tor_exe", return_value=tor_bin), \
                 mock.patch.object(tor_manager, "test_socks5_alive", side_effect=[False, False, True]), \
                 mock.patch("tor_manager.subprocess.Popen", return_value=SimpleNamespace(pid=4242)) as popen:
                ok, msg = tor_manager.start_portable_tor()
            self.assertTrue(ok, msg)
            self.assertNotIn("creationflags", popen.call_args.kwargs)
            self.assertTrue(popen.call_args.kwargs.get("start_new_session"))

    def test_account_pool_no_creationflags_on_darwin(self) -> None:
        with mock.patch.object(sys, "platform", "darwin"), \
             mock.patch.object(account_pool, "find_opencode_cli", return_value="/usr/local/bin/opencode"), \
             mock.patch("account_pool.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="[]")) as m:
            self.assertEqual(account_pool.accounts(), [])
            self.assertNotIn("creationflags", m.call_args.kwargs)


@unittest.skipUnless(sys.platform == "darwin", "macOS integration tests")
class MacOSAutoResumeAndDesktopTests(unittest.TestCase):
    def test_send_continue_keystroke_uses_osascript_on_darwin(self) -> None:
        with mock.patch.object(sys, "platform", "darwin"), \
             mock.patch("auto_resume.subprocess.run", return_value=SimpleNamespace(returncode=0)) as m:
            self.assertTrue(auto_resume.send_continue_keystroke(reload_first=True))
            self.assertEqual(m.call_args[0][0][0], "osascript")

    def test_desktop_brand_mac_app_paths(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            app = Path(d) / "OpenCode.app"
            (app / "Contents" / "Resources").mkdir(parents=True)
            (app / "Contents" / "MacOS").mkdir(parents=True)
            (app / "Contents" / "Resources" / "app.asar").write_bytes(b"asar")
            exe = app / "Contents" / "MacOS" / "OpenCode"
            exe.write_bytes(b"bin")
            self.assertEqual(desktop_brand._asar_path(app), app / "Contents" / "Resources" / "app.asar")
            self.assertEqual(desktop_brand._desktop_exe(app), exe)


@unittest.skipUnless(sys.platform == "darwin", "macOS integration tests")
class MacOSServiceAndDashboardTests(unittest.TestCase):
    def test_worker_config_and_install_mock(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            with mock.patch.object(macos_service, "launchctl", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
                cfg = macos_service.worker_config("keeper", ROOT)
                self.assertEqual(cfg["Label"], "local.tunneldeck.keeper")
                self.assertTrue(cfg["ProgramArguments"][1].endswith("src/warp_keeper.py"))
                st = macos_service.install_worker("keeper", home, ROOT)
                self.assertTrue(st["plist_present"])
                self.assertTrue(st["loaded"])
                st_after = macos_service.uninstall_worker("keeper", home)
                self.assertFalse(st_after["plist_present"])

    def test_dashboard_tunneldeck_status(self) -> None:
        api = macos_dashboard.DashboardAPI()
        with mock.patch("macos_service.launchctl", return_value=SimpleNamespace(returncode=1, stdout="", stderr="")), \
             mock.patch("account_pool.accounts", return_value=[]):
            st = api.tunneldeck_status()
        self.assertTrue(st["ok"])
        self.assertIn("keeper", st["workers"])
        self.assertIn("egress", st)
        self.assertIn("firewall", st)
        self.assertIn("desktop_brand", st)

    def test_dashboard_logs_config_and_security(self) -> None:
        api = macos_dashboard.DashboardAPI()
        with tempfile.TemporaryDirectory() as d:
            log_file = Path(d) / "guard.log"
            log_file.write_text("line1\nline2\n", encoding="utf-8")
            with mock.patch("ouc_common.GUARD_LOG_FILE", log_file):
                res = api.read_logs("guard", tail_lines=10)
            self.assertTrue(res["ok"])
            self.assertIn("line2", res["text"])

        sec = api.security_audit()
        self.assertTrue(sec["ok"])
        self.assertIn("checks", sec)

        cfg = api.get_config()
        self.assertTrue(cfg["ok"])
        self.assertIn("relay_port", cfg)

        with tempfile.TemporaryDirectory() as d2:
            lane_dir = Path(d2)
            with mock.patch("ouc_common.LANE_DIR", lane_dir), \
                 mock.patch("proxy_chain.EGRESS_CONFIG_FILE", lane_dir / "egress_mode.json"):
                saved = api.save_config("tun", False)
                self.assertTrue(saved["ok"])
                self.assertEqual(saved["egress"]["warp_scope"], "tun")

    def test_firewall_action_prompts_osascript_when_unprivileged(self) -> None:
        api = macos_dashboard.DashboardAPI()
        with mock.patch.object(sys, "platform", "darwin"), \
             mock.patch("ouc_firewall.install_killswitch", return_value=(False, "administrator privileges required")), \
             mock.patch("macos_dashboard.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="installed macOS pf anchor com.apple/opencode_leakguard\n", stderr="")) as m:
            res = api.firewall_action("install")
        self.assertTrue(res["ok"])
        self.assertIn("with administrator privileges", m.call_args[0][0][2])

    def test_relay_wire_action_delegates_to_zen_relay(self) -> None:
        api = macos_dashboard.DashboardAPI()
        with mock.patch("zen_relay.wire_client", return_value="opencode provider -> http://127.0.0.1:41988/v1"), \
             mock.patch("ouc_common.model_relay_wired", return_value=True):
            res = api.relay_wire_action("wire")
        self.assertTrue(res["ok"])
        self.assertTrue(res["relay_wired"])


@unittest.skipUnless(sys.platform == "darwin", "macOS integration tests")
class MacOSPackagingAndDoctorTests(unittest.TestCase):
    def test_build_macos_app_creates_bundle_and_icon(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("build_macos_app", ROOT / "build-macos-app.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as d:
            app = mod.build(ROOT, d, force=True)
            self.assertTrue((app / "Contents" / "Info.plist").is_file())
            self.assertTrue((app / "Contents" / "MacOS" / "TunnelDeck Dashboard").is_file())
            self.assertTrue((app / "Contents" / "Resources" / "TunnelDeck.icns").is_file())
            plist = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
            self.assertEqual(plist["CFBundleIdentifier"], "local.tunneldeck.dashboard")
            self.assertIn("arm64", plist["LSArchitecturePriority"])

    def test_shell_scripts_syntax_valid(self) -> None:
        import subprocess
        for script in ("build-macos.sh", "install-macos.sh", "uninstall-macos.sh"):
            res = subprocess.run(["bash", "-n", str(ROOT / script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{script}: {res.stderr}")

    def test_doctor_reuses_posix_mutex_and_task(self) -> None:
        import doctor
        self.assertIs(doctor._is_mutex_held, ouc_common.is_mutex_held)
        self.assertIs(doctor._task_exists, ouc_common.task_exists)


if __name__ == "__main__":
    unittest.main()
