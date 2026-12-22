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

    def test_launching_opencode_writes_the_service_proxy_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "OpenCode.exe"
            exe.write_bytes(b"MZ")
            with mock.patch.object(deck_core_win, "load_config", return_value={"proxy_port": 41991}), \
                 mock.patch.object(deck_core_win, "_installed_map", return_value={}), \
                 mock.patch.object(deck_core_win, "_is_chromium", return_value=True), \
                 mock.patch.object(deck_core_win, "_matching_app_processes", return_value=[]), \
                 mock.patch.object(deck_core_win.subprocess, "Popen"), \
                 mock.patch.object(deck_core_win, "wire_opencode_service_proxy", return_value=(True, "wired")) as wire, \
                 mock.patch.object(deck_core_win, "sync_opencode_service_proxy") as sync:
                ok, msg = deck_core_win.launch_app_through_proxy(str(exe), proxy_port=41991)

        self.assertTrue(ok, msg)
        wire.assert_called_once_with(41991)
        sync.assert_not_called()

    def test_launching_another_app_keeps_opencode_service_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "Cursor.exe"
            exe.write_bytes(b"MZ")
            with mock.patch.object(deck_core_win, "load_config", return_value={"proxy_port": 41991}), \
                 mock.patch.object(deck_core_win, "_installed_map", return_value={}), \
                 mock.patch.object(deck_core_win, "_is_chromium", return_value=False), \
                 mock.patch.object(deck_core_win, "_matching_app_processes", return_value=[]), \
                 mock.patch.object(deck_core_win.subprocess, "Popen"), \
                 mock.patch.object(deck_core_win, "wire_opencode_service_proxy") as wire, \
                 mock.patch.object(deck_core_win, "sync_opencode_service_proxy") as sync:
                ok, msg = deck_core_win.launch_app_through_proxy(str(exe), proxy_port=41991)

        self.assertTrue(ok, msg)
        wire.assert_not_called()
        sync.assert_called_once_with(41991)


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
            "ouc_common.find_opencode_desktop_cli", return_value=None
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

    def test_stops_open_code_service_before_relaunching_desktop(self) -> None:
        with mock.patch.object(
            deck_core_win, "load_config", return_value={"proxy_port": 41990}
        ), mock.patch.object(deck_core_win, "port_open", return_value=True), mock.patch.object(
            deck_core_win, "wire_opencode_service_proxy", return_value=(True, "service wired")
        ), mock.patch(
            "ouc_common.find_opencode_desktop_cli",
            return_value=r"C:\Users\me\AppData\Roaming\ai.opencode.desktop\cli\2.5.1-x64\opencode-cli.exe",
        ), mock.patch(
            "ouc_common.run_hidden", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")
        ) as run, mock.patch.object(
            deck_core_win, "relaunch_app_through_proxy", return_value=(True, "restarted")
        ):
            result = self.api.connect_opencode()

        self.assertTrue(result["ok"])
        self.assertIn("background service stopped", result["message"])
        run.assert_called_once()
        self.assertEqual(
            run.call_args.args[0],
            [
                r"C:\Users\me\AppData\Roaming\ai.opencode.desktop\cli\2.5.1-x64\opencode-cli.exe",
                "service",
                "stop",
            ],
        )

    def test_falls_back_to_cli_on_path_when_desktop_cli_is_missing(self) -> None:
        with mock.patch.object(
            deck_core_win, "load_config", return_value={"proxy_port": 41990}
        ), mock.patch.object(deck_core_win, "port_open", return_value=True), mock.patch.object(
            deck_core_win, "wire_opencode_service_proxy", return_value=(True, "service wired")
        ), mock.patch(
            "ouc_common.find_opencode_desktop_cli", return_value=None
        ), mock.patch(
            "ouc_common.find_opencode_cli", return_value=r"C:\Shims\opencode.cmd"
        ), mock.patch(
            "ouc_common.run_hidden", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")
        ) as run, mock.patch.object(
            deck_core_win, "relaunch_app_through_proxy", return_value=(True, "restarted")
        ):
            result = self.api.connect_opencode()

        self.assertTrue(result["ok"])
        run.assert_called_once()
        self.assertEqual(
            run.call_args.args[0][1:],
            ["/c", r"C:\Shims\opencode.cmd", "service", "stop"],
        )

    def test_reports_missing_desktop_without_touching_running_apps(self) -> None:
        with mock.patch(
            "ouc_common.find_opencode_desktop", return_value=None
        ), mock.patch.object(deck_core_win, "relaunch_app_through_proxy") as relaunch:
            result = self.api.connect_opencode()

        self.assertFalse(result["ok"])
        self.assertIn("was not found", result["message"])
        relaunch.assert_not_called()



class WindowsOpenCodeProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        patchers = (
            mock.patch.object(deck_core_win, "DECK_DIR", self.base),
            mock.patch.object(deck_core_win, "DECK_LOGS_DIR", self.base / "logs"),
            mock.patch.object(deck_core_win, "DECK_LOCKS_DIR", self.base / "locks"),
            mock.patch.object(deck_core_win, "DECK_CONFIG_FILE", self.base / "config.json"),
            mock.patch.object(deck_core_win, "DECK_EGRESS_FILE", self.base / "egress_mode.json"),
            mock.patch.object(deck_core_win, "DECK_PROXY_INDEX_FILE", self.base / "proxy_index.txt"),
            mock.patch.object(deck_core_win, "DECK_PROXY_LOG", self.base / "logs" / "proxy.log"),
            mock.patch.object(deck_core_win, "DECK_RELAY_LOG", self.base / "logs" / "relay.log"),
        )
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_default_profile_is_created_and_additional_profile_is_isolated(self) -> None:
        profiles = deck_core_win.get_opencode_profiles()
        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0]["id"], "default")
        self.assertEqual(profiles[0]["proxy"], "")

        ok, msg, profiles = deck_core_win.add_opencode_profile("OpenCode 2", "socks5://127.0.0.1:40081")
        self.assertTrue(ok, msg)
        self.assertEqual([p["id"] for p in profiles], ["default", "profile-2"])
        self.assertEqual(profiles[0]["port"], deck_core_win.OPENCODE_PROFILE_PORT_BASE)
        self.assertEqual(profiles[1]["port"], deck_core_win.OPENCODE_PROFILE_PORT_BASE + 1)

        second = deck_core_win.get_opencode_profile("profile-2")
        self.assertIsNotNone(second)
        assert second is not None
        self.assertTrue(deck_core_win.opencode_profile_is_isolated(second))
        env = deck_core_win.opencode_profile_env(second, "http://127.0.0.1:42101")
        root = self.base / "opencode_profiles" / "profile-2"
        self.assertEqual(env["APPDATA"], str(root / "appdata"))
        self.assertEqual(env["XDG_CONFIG_HOME"], str(root / "config"))
        self.assertEqual(env["XDG_DATA_HOME"], str(root / "data"))
        self.assertEqual(env["XDG_STATE_HOME"], str(root / "state"))
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:42101")
        self.assertEqual(env["TUNNELDECK_OPENCODE_PROFILE"], "profile-2")
        self.assertEqual(
            deck_core_win.opencode_profile_service_file(second, env),
            root / "config" / "opencode" / "service.json",
        )

        proxy_url, port, route_label, dedicated = deck_core_win.opencode_profile_proxy_info(second)
        self.assertEqual(proxy_url, "http://127.0.0.1:42101")
        self.assertEqual(port, 42101)
        self.assertTrue(dedicated)
        self.assertIn("40081", route_label)

        egress, _label = deck_core_win.opencode_profile_egress(second)
        self.assertEqual(egress["mode"], "custom")
        self.assertEqual(egress["custom_proxy"], "socks5://127.0.0.1:40081")
        self.assertEqual(egress["warp_scope"], "isolated")

    def test_primary_profile_uses_the_main_proxy_without_a_dedicated_listener(self) -> None:
        primary = deck_core_win.get_opencode_profile("default")
        assert primary is not None
        proxy_url, port, _label, dedicated = deck_core_win.opencode_profile_proxy_info(primary)
        self.assertEqual(proxy_url, f"http://127.0.0.1:{deck_core_win.DECK_PROXY_PORT}")
        self.assertEqual(port, deck_core_win.DECK_PROXY_PORT)
        self.assertFalse(dedicated)
        self.assertFalse(deck_core_win.opencode_profile_is_isolated(primary))
        egress, label = deck_core_win.opencode_profile_egress(primary)
        self.assertIsNone(egress)
        self.assertEqual(label, "main")

    def test_invalid_profile_proxy_is_rejected(self) -> None:
        ok, msg, _profiles = deck_core_win.add_opencode_profile("Bad", "not a proxy::")
        self.assertFalse(ok)
        self.assertIn("Invalid proxy", msg)

    def test_launching_isolated_profile_wires_its_own_service_and_marker(self) -> None:
        ok, msg, profiles = deck_core_win.add_opencode_profile("OpenCode 2", "socks5://127.0.0.1:40081")
        self.assertTrue(ok, msg)
        exe = self.base / "OpenCode.exe"
        exe.write_bytes(b"MZ")
        second_profile = deck_core_win.get_opencode_profile("profile-2")
        assert second_profile is not None
        deck_core_win.write_opencode_profile_proxy_state(
            second_profile,
            deck_core_win.opencode_profile_fingerprint(second_profile),
            42101,
            "socks5://127.0.0.1:40081",
        )
        with mock.patch("ouc_common.find_opencode_desktop", return_value=str(exe)), \
             mock.patch.object(deck_core_win, "port_open", return_value=True), \
             mock.patch.object(deck_core_win, "_opencode_profile_pids", return_value=[]), \
             mock.patch("ouc_common.find_opencode_desktop_cli", return_value=None), \
             mock.patch("ouc_common.find_opencode_cli", return_value=None), \
             mock.patch.object(deck_core_win.subprocess, "Popen") as popen:
            popen.return_value = SimpleNamespace(pid=4321)
            ok, message = deck_core_win.launch_opencode_profile("profile-2")

        self.assertTrue(ok, message)
        popen.assert_called_once()
        args = popen.call_args.args[0]
        self.assertEqual(args[0], str(exe))
        self.assertIn("--proxy-server=http://127.0.0.1:42101", args)
        self.assertIn("--tunneldeck-profile=profile-2", args)
        env = popen.call_args.kwargs["env"]
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:42101")
        self.assertEqual(env["XDG_CONFIG_HOME"], str(self.base / "opencode_profiles" / "profile-2" / "config"))
        service_file = self.base / "opencode_profiles" / "profile-2" / "config" / "opencode" / "service.json"
        service = json.loads(service_file.read_text(encoding="utf-8"))
        self.assertEqual(service["env"]["HTTPS_PROXY"], "http://127.0.0.1:42101")
        self.assertEqual(service["port"], 43101)
        instance = json.loads((self.base / "opencode_profiles" / "profile-2" / "instance.json").read_text(encoding="utf-8"))
        self.assertEqual(instance["pid"], 4321)
        self.assertEqual(instance["port"], 42101)
        self.assertIn("Isolated profile", message)

    def test_isolated_profiles_get_distinct_stable_service_ports(self) -> None:
        deck_core_win.add_opencode_profile("OpenCode 2", "socks5://127.0.0.1:40081")
        deck_core_win.add_opencode_profile("OpenCode 3", "socks5://127.0.0.1:40082")
        second = deck_core_win.get_opencode_profile("profile-2")
        third = deck_core_win.get_opencode_profile("profile-3")
        primary = deck_core_win.get_opencode_profile("default")
        assert second is not None and third is not None and primary is not None
        self.assertIsNone(deck_core_win.opencode_profile_service_port(primary))
        port2 = deck_core_win.opencode_profile_service_port(second)
        port3 = deck_core_win.opencode_profile_service_port(third)
        self.assertEqual(port2, 43101)
        self.assertEqual(port3, 43102)
        self.assertNotEqual(port2, port3)
        # The configured port is reused after the first launch.
        service_file = deck_core_win.opencode_profile_service_file(second)
        wire_ok, wire_msg = deck_core_win.wire_opencode_service_proxy(
            42101, service_file=service_file, service_port=port2
        )
        self.assertTrue(wire_ok, wire_msg)
        self.assertEqual(deck_core_win.opencode_profile_service_port(second), port2)

    def test_profile_service_stop_skips_missing_config(self) -> None:
        deck_core_win.add_opencode_profile("OpenCode 2", "socks5://127.0.0.1:40081")
        profile = deck_core_win.get_opencode_profile("profile-2")
        assert profile is not None
        env = deck_core_win.opencode_profile_env(profile, "http://127.0.0.1:42101")
        with mock.patch.object(deck_core_win, "run_hidden") as run_hidden:
            note = deck_core_win._stop_opencode_profile_service(profile, env)
        self.assertEqual(note, "")
        run_hidden.assert_not_called()

    def test_wire_service_proxy_sets_port_without_dropping_existing_keys(self) -> None:
        service_file = self.base / "service.json"
        service_file.write_text(
            json.dumps({"password": "keep", "env": {"CUSTOM": "yes"}}),
            encoding="utf-8",
        )
        ok, msg = deck_core_win.wire_opencode_service_proxy(
            42101, service_file=service_file, service_port=43101
        )
        self.assertTrue(ok, msg)
        data = json.loads(service_file.read_text(encoding="utf-8"))
        self.assertEqual(data["password"], "keep")
        self.assertEqual(data["env"]["CUSTOM"], "yes")
        self.assertEqual(data["port"], 43101)
        self.assertIn("service port 43101", msg)

    def test_profile_pids_respect_profile_markers(self) -> None:
        deck_core_win.add_opencode_profile("OpenCode 2", "socks5://127.0.0.1:40081")
        exe = str(self.base / "OpenCode.exe")
        fakes = [
            SimpleNamespace(info={
                "pid": 100,
                "name": "OpenCode.exe",
                "exe": exe,
                "cmdline": [exe, "--tunneldeck-profile=default"],
            }),
            SimpleNamespace(info={
                "pid": 200,
                "name": "OpenCode.exe",
                "exe": exe,
                "cmdline": [exe, "--proxy-server=http://127.0.0.1:42101", "--tunneldeck-profile=profile-2"],
            }),
            SimpleNamespace(info={
                "pid": 300,
                "name": "opencode-cli.exe",
                "exe": exe,
                "cmdline": [exe, "serve", "--service"],
            }),
        ]
        proc = SimpleNamespace(children=lambda recursive=True: [])
        fake_psutil = SimpleNamespace(
            process_iter=lambda attrs=None: fakes,
            Process=lambda pid: proc,
        )
        with mock.patch.dict(sys.modules, {"psutil": fake_psutil}):
            primary = deck_core_win.get_opencode_profile("default")
            second = deck_core_win.get_opencode_profile("profile-2")
            assert primary is not None and second is not None
            self.assertEqual(deck_core_win._opencode_profile_pids(primary, exe), [100])
            self.assertEqual(deck_core_win._opencode_profile_pids(second, exe), [200])

    def test_keeper_reconciles_dedicated_listeners_for_profiles(self) -> None:
        import deck_keeper_win

        deck_core_win.add_opencode_profile("OpenCode 2", "socks5://127.0.0.1:40081")
        created: list = []

        def fake_start(port, egress=None):
            srv = SimpleNamespace(shutdown=mock.Mock(), server_close=mock.Mock())
            created.append((port, egress, srv))
            return srv, port, ""

        state: dict = {}
        with mock.patch.object(deck_core_win, "port_open", return_value=False), \
             mock.patch.object(deck_keeper_win.zen_proxy, "start_proxy_server", side_effect=fake_start):
            deck_keeper_win._reconcile_opencode_profile_listeners(state)

        self.assertEqual([item[0] for item in created], [42101])
        self.assertEqual(created[0][1]["custom_proxy"], "socks5://127.0.0.1:40081")
        self.assertIn("profile-2", state)
        profile_state = deck_core_win.read_opencode_profile_proxy_state(
            deck_core_win.get_opencode_profile("profile-2") or {}
        )
        self.assertEqual(profile_state["port"], 42101)
        self.assertEqual(profile_state["fingerprint"], deck_core_win.opencode_profile_fingerprint(
            deck_core_win.get_opencode_profile("profile-2") or {}
        ))

        # Same route + listening port is left untouched on the next tick.
        with mock.patch.object(deck_core_win, "port_open", return_value=True), \
             mock.patch.object(deck_keeper_win.zen_proxy, "start_proxy_server", side_effect=fake_start):
            deck_keeper_win._reconcile_opencode_profile_listeners(state)
        self.assertEqual(len(created), 1)

        # Changing the route swaps the listener.
        ok, msg, _profiles = deck_core_win.update_opencode_profile(
            "profile-2", proxy="socks5://127.0.0.1:40082"
        )
        self.assertTrue(ok, msg)
        with mock.patch.object(deck_core_win, "port_open", return_value=True), \
             mock.patch.object(deck_keeper_win.zen_proxy, "start_proxy_server", side_effect=fake_start):
            deck_keeper_win._reconcile_opencode_profile_listeners(state)
        self.assertEqual(len(created), 2)
        created[0][2].shutdown.assert_called_once()
        created[0][2].server_close.assert_called_once()
        self.assertEqual(created[1][1]["custom_proxy"], "socks5://127.0.0.1:40082")

        # Removing the profile stops its listener.
        ok, msg, _profiles = deck_core_win.remove_opencode_profile("profile-2")
        self.assertTrue(ok, msg)
        with mock.patch.object(deck_core_win, "port_open", return_value=True), \
             mock.patch.object(deck_keeper_win.zen_proxy, "start_proxy_server", side_effect=fake_start):
            deck_keeper_win._reconcile_opencode_profile_listeners(state)
        self.assertNotIn("profile-2", state)
        created[1][2].shutdown.assert_called_once()

    def test_waits_for_listener_to_switch_to_the_new_profile_route(self) -> None:
        deck_core_win.add_opencode_profile("OpenCode 2", "socks5://127.0.0.1:40081")
        profile = deck_core_win.get_opencode_profile("profile-2")
        assert profile is not None
        old_fingerprint = deck_core_win.opencode_profile_fingerprint(profile)
        deck_core_win.write_opencode_profile_proxy_state(profile, old_fingerprint, 42101, "old")
        deck_core_win.update_opencode_profile("profile-2", proxy="socks5://127.0.0.1:40082")
        updated = deck_core_win.get_opencode_profile("profile-2")
        assert updated is not None
        with mock.patch.object(deck_core_win, "port_open", return_value=True):
            ready, msg = deck_core_win.wait_opencode_profile_proxy(updated, timeout=0.1)
        self.assertFalse(ready)
        self.assertIn("still switching", msg)

        # Once the keeper publishes the new fingerprint the listener is ready.
        deck_core_win.write_opencode_profile_proxy_state(
            updated,
            deck_core_win.opencode_profile_fingerprint(updated),
            42101,
            "socks5://127.0.0.1:40082",
        )
        with mock.patch.object(deck_core_win, "port_open", return_value=True):
            ready, msg = deck_core_win.wait_opencode_profile_proxy(updated, timeout=0.1)
        self.assertTrue(ready, msg)

    def test_wait_requires_published_route_even_when_port_is_open(self) -> None:
        deck_core_win.add_opencode_profile("OpenCode 2", "socks5://127.0.0.1:40081")
        profile = deck_core_win.get_opencode_profile("profile-2")
        assert profile is not None
        with mock.patch.object(deck_core_win, "port_open", return_value=True):
            ready, msg = deck_core_win.wait_opencode_profile_proxy(profile, timeout=0.1)
        self.assertFalse(ready)
        self.assertIn("still switching", msg)

    def test_dashboard_api_exposes_profile_actions(self) -> None:
        added = self.api_add_profile("OpenCode 2", "socks5://127.0.0.1:40081")
        self.assertTrue(added["ok"], added.get("message"))
        self.assertEqual([p["id"] for p in added["profiles"]], ["default", "profile-2"])
        listed = self.api_profiles()
        self.assertTrue(listed["ok"])
        self.assertEqual(len(listed["profiles"]), 2)
        with mock.patch.object(deck_core_win, "port_open", return_value=True), \
             mock.patch("ouc_common.find_opencode_desktop", return_value=None):
            launched = self.api_launch_profile("profile-2")
        self.assertFalse(launched["ok"])
        self.assertIn("was not found", launched["message"])

    def api_add_profile(self, name: str, proxy: str) -> dict:
        return deck_dashboard_win.DeckDashboardAPI().add_opencode_profile(name, proxy)

    def api_profiles(self) -> dict:
        return deck_dashboard_win.DeckDashboardAPI().opencode_profiles()

    def api_launch_profile(self, profile_id: str) -> dict:
        return deck_dashboard_win.DeckDashboardAPI().launch_opencode_profile(profile_id)


class FixedRouteProxyIsolationTests(unittest.TestCase):
    def test_fixed_route_listener_skips_primary_rotation_and_repair(self) -> None:
        import zen_proxy

        egress = {
            "mode": "custom",
            "warp_scope": "isolated",
            "custom_proxy": "socks5://127.0.0.1:9050",
            "custom_type": "socks5",
        }
        with mock.patch.object(
            zen_proxy, "_open_upstream", side_effect=ConnectionRefusedError("tor down")
        ) as opened, mock.patch.object(zen_proxy, "_rotation_in_progress") as rotating, \
             mock.patch.object(zen_proxy, "_active_tunnels", return_value=0), \
             mock.patch.object(zen_proxy, "_repair_warp_tunnel") as repair:
            with self.assertRaises(ConnectionRefusedError):
                zen_proxy._connect_upstream("opencode.ai", 443, mock.Mock(), egress)

        self.assertEqual(opened.call_count, 1)
        self.assertEqual(opened.call_args.args[3], egress)
        rotating.assert_not_called()
        repair.assert_not_called()

    def test_primary_listener_keeps_three_argument_open_upstream_call(self) -> None:
        import zen_proxy

        sentinel = object()
        seen: list[tuple] = []

        def fake_open(*args):
            seen.append(args)
            return sentinel

        with mock.patch.object(zen_proxy, "_open_upstream", side_effect=fake_open), \
             mock.patch.object(zen_proxy, "_rotation_in_progress", return_value=False):
            result = zen_proxy._connect_upstream("opencode.ai", 443, mock.Mock())

        self.assertIs(result, sentinel)
        self.assertEqual(len(seen), 1)
        self.assertEqual(len(seen[0]), 3)

    def test_open_upstream_uses_the_profile_egress_without_reading_primary_config(self) -> None:
        import proxy_chain
        import zen_proxy

        egress = {
            "mode": "custom",
            "warp_scope": "isolated",
            "custom_proxy": "socks5://127.0.0.1:9050",
            "custom_type": "socks5",
        }
        sentinel = object()
        with mock.patch.object(
            proxy_chain, "open_multi_egress_upstream", return_value=sentinel
        ) as routed, mock.patch.object(proxy_chain, "get_egress_config") as primary:
            result = zen_proxy._open_upstream("opencode.ai", 443, mock.Mock(), egress)

        self.assertIs(result, sentinel)
        primary.assert_not_called()
        self.assertEqual(routed.call_args.kwargs["cfg"], egress)


class WindowsDashboardOpenCodeUiTests(unittest.TestCase):
    def test_reconnect_opencode_stays_in_app_launcher(self) -> None:
        html = (ROOT / "src" / "ui" / "deck_dashboard_windows.html").read_text(encoding="utf-8")
        apps = html.index('id="secApps"')
        reconnect = html.index('id="btnConnectOpenCode"')
        assigned = html.index("Assigned Apps (Multi-App Pool)")
        self.assertLess(apps, reconnect)
        self.assertLess(reconnect, assigned)
        self.assertIn('id="ocProfilesPanel"', html)
        self.assertIn("add_opencode_profile", html)
        self.assertIn("launch_opencode_profile", html)

    def test_windows_ui_generator_matches_checked_in_file(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import make_windows_ui

        source = (ROOT / "src" / "ui" / "deck_dashboard.html").read_text(encoding="utf-8")
        target = (ROOT / "src" / "ui" / "deck_dashboard_windows.html").read_text(encoding="utf-8")
        self.assertEqual(make_windows_ui.render(source), target)


if __name__ == "__main__":
    unittest.main()
