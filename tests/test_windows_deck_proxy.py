"""Windows TunnelDeck proxy routing and OpenCode connection regressions."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import deck_core_win
import deck_dashboard_win
import deck_tunnels_win


class WindowsProxyDiagnosticTests(unittest.TestCase):
    def test_windows_tunnel_modes_map_to_their_local_proxy_listeners(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            patches = (
                mock.patch.object(deck_core_win, "DECK_DIR", base),
                mock.patch.object(deck_core_win, "DECK_LOGS_DIR", base / "logs"),
                mock.patch.object(deck_core_win, "DECK_LOCKS_DIR", base / "locks"),
                mock.patch.object(deck_core_win, "DECK_CONFIG_FILE", base / "config.json"),
                mock.patch.object(deck_core_win, "DECK_EGRESS_FILE", base / "egress_mode.json"),
                mock.patch.object(deck_core_win, "DECK_PROXY_INDEX_FILE", base / "proxy_index.txt"),
                mock.patch.object(deck_core_win, "DECK_RENEW_FILE", base / "renew_state.json"),
                mock.patch.object(deck_core_win, "DECK_TOR_RENEW_FILE", base / "tor_renew_state.json"),
                mock.patch.object(deck_core_win, "port_open", return_value=True),
            )
            with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8]:
                expected = {
                    "warp_userspace": f"socks5://127.0.0.1:{deck_tunnels_win.WARP_USERSPACE_PORT}",
                    "xray": f"socks5://127.0.0.1:{deck_tunnels_win.XRAY_SOCKS_PORT}",
                    "singbox": f"socks5://127.0.0.1:{deck_tunnels_win.SINGBOX_PROFILE_PORT}",
                    "i2p": f"http://127.0.0.1:{deck_tunnels_win.I2PD_HTTP_PORT}",
                    "ssh": f"socks5://127.0.0.1:{deck_core_win.DECK_SSH_DEFAULT_PORT}",
                }
                for mode, target in expected.items():
                    with self.subTest(mode=mode):
                        ok, msg, egress = deck_core_win.set_egress(mode)
                        self.assertTrue(ok, msg)
                        self.assertEqual(egress["mode"], "custom")
                        self.assertEqual(egress["custom_proxy"], target)
                        self.assertEqual(deck_core_win.load_config()["active_tunnel"], mode)

    def test_direct_ip_does_not_make_a_dead_tunnel_probe_successful(self) -> None:
        with mock.patch.object(deck_core_win, "load_config", return_value={"proxy_port": 41990}), \
             mock.patch.object(deck_core_win, "get_egress", return_value={"mode": "xray"}), \
             mock.patch.object(deck_core_win, "port_open", return_value=True), \
             mock.patch.object(deck_core_win, "_http_ip", side_effect=["203.0.113.10", ""]):
            result = deck_core_win.compare_egress_ips(timeout=0.1)

        self.assertFalse(result["ok"])
        self.assertTrue(result["proxy_listening"])
        self.assertEqual(result["direct_ip"], "203.0.113.10")
        self.assertEqual(result["proxy_ip"], "")
        self.assertIn("tunnel timed out", result["message"])

    def test_service_proxy_wiring_preserves_existing_settings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            service_file = Path(tmp) / "service.json"
            service_file.write_text(
                json.dumps({
                    "password": "keep-this",
                    "other": {"setting": True},
                    "env": {"CUSTOM_FLAG": "keep-this-too"},
                }),
                encoding="utf-8",
            )
            with mock.patch("ouc_common.SERVICE_FILE", service_file):
                ok, msg = deck_core_win.wire_opencode_service_proxy(41991)

            self.assertTrue(ok, msg)
            data = json.loads(service_file.read_text(encoding="utf-8"))
            self.assertEqual(data["password"], "keep-this")
            self.assertEqual(data["other"], {"setting": True})
            self.assertEqual(data["env"]["CUSTOM_FLAG"], "keep-this-too")
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "https_proxy"):
                self.assertEqual(data["env"][key], "http://127.0.0.1:41991")
            self.assertEqual(data["env"]["NO_PROXY"], "127.0.0.1,localhost,::1")


class WindowsOpenCodeConnectTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = deck_dashboard_win.DeckDashboardAPI()
        self.find_app = mock.patch(
            "ouc_common.find_opencode_desktop", return_value=r"C:\OpenCode\OpenCode.exe"
        )
        self.find_app.start()
        self.addCleanup(self.find_app.stop)

    def test_does_not_close_opencode_when_proxy_listener_is_down(self) -> None:
        with mock.patch.object(
            deck_core_win, "load_config", return_value={"proxy_port": 41990}
        ), mock.patch.object(deck_core_win, "port_open", return_value=False), mock.patch.object(
            deck_core_win, "relaunch_app_through_proxy"
        ) as relaunch, mock.patch.object(
            deck_core_win, "wire_opencode_service_proxy"
        ) as wire:
            result = self.api.connect_opencode()

        self.assertFalse(result["ok"])
        self.assertIn("proxy :41990 is offline", result["message"])
        relaunch.assert_not_called()
        wire.assert_not_called()

    def test_relaunches_desktop_using_the_selected_proxy_when_listener_is_up(self) -> None:
        with mock.patch.object(
            deck_core_win, "load_config", return_value={"proxy_port": 41991}
        ), mock.patch.object(deck_core_win, "port_open", return_value=True), mock.patch.object(
            deck_core_win, "wire_opencode_service_proxy", return_value=(True, "service wired")
        ), mock.patch(
            "ouc_common.find_opencode_cli", return_value=None
        ), mock.patch.object(
            deck_core_win,
            "relaunch_app_through_proxy",
            return_value=(True, "Launched OpenCode.exe via proxy"),
        ) as relaunch:
            result = self.api.connect_opencode()

        self.assertTrue(result["ok"])
        relaunch.assert_called_once_with(r"C:\OpenCode\OpenCode.exe")
        self.assertIn("service wired", result["message"])

    def test_restarts_open_code_service_before_relaunching_desktop(self) -> None:
        with mock.patch.object(
            deck_core_win, "load_config", return_value={"proxy_port": 41990}
        ), mock.patch.object(deck_core_win, "port_open", return_value=True), mock.patch.object(
            deck_core_win, "wire_opencode_service_proxy", return_value=(True, "service wired")
        ), mock.patch(
            "ouc_common.find_opencode_cli", return_value=r"C:\OpenCode\opencode-cli.exe"
        ), mock.patch(
            "ouc_common.run_hidden", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")
        ) as run, mock.patch.object(
            deck_core_win, "relaunch_app_through_proxy", return_value=(True, "restarted")
        ):
            result = self.api.connect_opencode()

        self.assertTrue(result["ok"])
        self.assertIn("background service restarted", result["message"])
        run.assert_called_once()
        self.assertEqual(
            run.call_args.args[0],
            [r"C:\OpenCode\opencode-cli.exe", "service", "restart"],
        )

    def test_reports_missing_desktop_without_touching_running_apps(self) -> None:
        with mock.patch(
            "ouc_common.find_opencode_desktop", return_value=None
        ), mock.patch.object(deck_core_win, "relaunch_app_through_proxy") as relaunch:
            result = self.api.connect_opencode()

        self.assertFalse(result["ok"])
        self.assertIn("was not found", result["message"])
        relaunch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
