"""Unit tests for TunnelDeck (macOS tunnel & per-app proxy controller)."""

from __future__ import annotations

import importlib.util
import json
import plistlib
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import deck_core
import deck_dashboard
import deck_keeper
import deck_service
import macos_dashboard
import proxy_chain


@unittest.skipUnless(sys.platform == "darwin", "macOS desktop integration tests")
class DeckConfigAndEgressTests(unittest.TestCase):
    def test_set_egress_custom_and_ssh_modes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with mock.patch.object(deck_core, "DECK_DIR", base), \
                 mock.patch.object(deck_core, "DECK_LOGS_DIR", base / "logs"), \
                 mock.patch.object(deck_core, "DECK_LOCKS_DIR", base / "locks"), \
                 mock.patch.object(deck_core, "DECK_CONFIG_FILE", base / "config.json"), \
                 mock.patch.object(deck_core, "DECK_EGRESS_FILE", base / "egress_mode.json"):
                ok, msg, eg = deck_core.set_egress("custom", custom_proxy="socks5://127.0.0.1:10808")
                self.assertTrue(ok, msg)
                self.assertEqual(eg["mode"], "custom")
                self.assertEqual(eg["custom_proxy"], "socks5://127.0.0.1:10808")

                ok_bad, _, _ = deck_core.set_egress("custom", custom_proxy="not a valid proxy")
                self.assertFalse(ok_bad)

                ok_ssh, _, eg_ssh = deck_core.set_egress("ssh")
                self.assertTrue(ok_ssh)
                self.assertEqual(eg_ssh["custom_proxy"], f"socks5://127.0.0.1:{deck_core.DECK_SSH_DEFAULT_PORT}")

                ok_wu, _, eg_wu = deck_core.set_egress("warp_userspace")
                self.assertTrue(ok_wu)
                self.assertEqual(eg_wu["mode"], "custom")
                self.assertEqual(eg_wu["custom_proxy"], "socks5://127.0.0.1:40080")

                ok_xr, _, eg_xr = deck_core.set_egress("xray")
                self.assertTrue(ok_xr)
                self.assertEqual(eg_xr["custom_proxy"], "socks5://127.0.0.1:40081")

                ok_i2p, _, eg_i2p = deck_core.set_egress("i2p")
                self.assertTrue(ok_i2p)
                self.assertEqual(eg_i2p["custom_proxy"], "http://127.0.0.1:4444")

    def test_bad_ssh_key_is_rejected_before_stopping_the_tunnel(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with mock.patch.object(deck_core, "DECK_DIR", base), \
                 mock.patch.object(deck_core, "DECK_LOGS_DIR", base / "logs"), \
                 mock.patch.object(deck_core, "DECK_LOCKS_DIR", base / "locks"), \
                 mock.patch.object(deck_core, "DECK_CONFIG_FILE", base / "config.json"), \
                 mock.patch.object(deck_core, "stop_ssh_tunnel") as stop:
                ok, msg = deck_core.start_ssh_tunnel(
                    "user@example.com", identity_file="/nonexistent/key"
                )
                self.assertFalse(ok)
                self.assertIn("not found", msg)
                stop.assert_not_called()

    def test_sync_strict_flag_follows_the_deck_config(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            lane = Path(d) / "lane"
            lane.mkdir()
            with mock.patch.object(proxy_chain, "LANE_DIR", lane):
                deck_core.sync_strict_flag({"strict_proxy": True})
                self.assertTrue((lane / "strict_proxy.flag").is_file())
                deck_core.sync_strict_flag({"strict_proxy": False})
                self.assertFalse((lane / "strict_proxy.flag").exists())

    def test_deck_tunnels_config_builders_and_status(self) -> None:
        import deck_tunnels
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            wg_dir = base / "wgcf"
            xr_dir = base / "xray"
            wg_dir.mkdir(parents=True)
            (wg_dir / "wgcf-profile.conf").write_text(
                "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                "Address = 172.16.0.2/32, 2606:4700::2/128\nMTU = 1280\n"
                "[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 162.159.192.1:2408\n",
                encoding="utf-8",
            )
            with mock.patch.object(deck_tunnels, "ENGINE_BASE", base), \
                 mock.patch.object(deck_tunnels, "WGCF_DIR", wg_dir), \
                 mock.patch.object(deck_tunnels, "XRAY_DIR", xr_dir), \
                 mock.patch.object(deck_tunnels, "I2PD_DIR", base / "i2pd"):
                ok_sb, _, sb_path = deck_tunnels.build_singbox_warp_config()
                self.assertTrue(ok_sb)
                self.assertTrue(sb_path.is_file())
                ok_xr, _, xr_path = deck_tunnels.build_xray_default_config()
                self.assertTrue(ok_xr)
                self.assertTrue(xr_path.is_file())
                snap = deck_tunnels.status_snapshot()
                self.assertIn("warp_userspace", snap)
                self.assertIn("xray", snap)
                self.assertIn("i2p", snap)
                self.assertIn("tor_bridges", snap)

    def test_routing_scope_summary_distinguishes_per_app_vs_host(self) -> None:
        with mock.patch("ouc_firewall.is_killswitch_installed", return_value=False):
            tor_scope = deck_core.routing_scope_summary("tor", "tun")
            self.assertEqual(tor_scope["scope"], "per-app only")
            warp_scope = deck_core.routing_scope_summary("warp", "tun")
            self.assertIn("host-wide", warp_scope["scope"])

        with mock.patch("ouc_firewall.is_killswitch_installed", return_value=True), \
             mock.patch("ouc_firewall.killswitch_status_detail", return_value=(True, "Active in pf")):
            fw_scope = deck_core.routing_scope_summary("tor", "isolated")
            self.assertEqual(fw_scope["scope"], "host-wide")

        with mock.patch("ouc_firewall.is_killswitch_installed", return_value=True), \
             mock.patch("ouc_firewall.killswitch_status_detail", return_value=(True, "Anchor file on disk (click Remove Kill-Switch to clear)")):
            stale_scope = deck_core.routing_scope_summary("tor", "isolated")
            self.assertIn("per-app only", stale_scope["scope"])

    def test_legacy_macos_dashboard_custom_proxy_fix(self) -> None:
        api = macos_dashboard.DashboardAPI()
        with tempfile.TemporaryDirectory() as d:
            eg_file = Path(d) / "egress_mode.json"
            with mock.patch("proxy_chain.EGRESS_CONFIG_FILE", eg_file), \
                 mock.patch("ouc_common.LANE_DIR", Path(d)):
                res = api.set_egress_mode("custom", "socks5://127.0.0.1:10808")
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["egress"]["custom_proxy"], "socks5://127.0.0.1:10808")


@unittest.skipUnless(sys.platform == "darwin", "macOS desktop integration tests")
class DeckAppLauncherTests(unittest.TestCase):
    def test_launch_app_uses_chromium_proxy_flag_for_electron(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            app = Path(d) / "Cursor.app"
            (app / "Contents" / "Resources").mkdir(parents=True)
            (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleName": "Cursor"}))
            (app / "Contents" / "Resources" / "app.asar").write_bytes(b"asar")
            with mock.patch("deck_core.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as m:
                ok, msg = deck_core.launch_app_through_proxy(str(app), proxy_port=41990)
            self.assertTrue(ok, msg)
            cmd = m.call_args[0][0]
            self.assertIn("--proxy-server=http://127.0.0.1:41990", cmd)
            self.assertIn("HTTPS_PROXY=http://127.0.0.1:41990", cmd)
            self.assertIn("--env", cmd)
            env = m.call_args.kwargs["env"]
            self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:41990")

    def test_multi_app_assign_launch_and_stop(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            app1 = base / "OpenCode.app"
            app2 = base / "WarpClient.app"
            for app, name in ((app1, "OpenCode"), (app2, "WarpClient")):
                (app / "Contents" / "Resources").mkdir(parents=True)
                (app / "Contents" / "Info.plist").write_bytes(
                    plistlib.dumps({"CFBundleName": name, "CFBundleIdentifier": f"test.{name.lower()}"})
                )
            with mock.patch.object(deck_core, "DECK_DIR", base), \
                 mock.patch.object(deck_core, "DECK_LOGS_DIR", base / "logs"), \
                 mock.patch.object(deck_core, "DECK_LOCKS_DIR", base / "locks"), \
                 mock.patch.object(deck_core, "DECK_CONFIG_FILE", base / "config.json"), \
                 mock.patch.object(deck_core, "DECK_EGRESS_FILE", base / "egress_mode.json"):
                ok1, _, a1 = deck_core.assign_app(str(app1))
                ok2, _, a2 = deck_core.assign_app(str(app2), extra_args="--incognito")
                self.assertTrue(ok1 and ok2)
                self.assertEqual(len(a2), 2)
                # Duplicate assign updates instead of duplicating
                ok3, _, a3 = deck_core.assign_app(str(app1), extra_args="--new-window")
                self.assertTrue(ok3)
                self.assertEqual(len(a3), 2)

                with mock.patch("deck_core.launch_app_through_proxy", return_value=(True, "ok")) as mlaunch:
                    lok, lmsg, results = deck_core.launch_assigned_apps(relaunch=False)
                self.assertTrue(lok, lmsg)
                self.assertEqual(len(results), 2)
                self.assertEqual(mlaunch.call_count, 2)

                ok_un, _, a4 = deck_core.unassign_app(str(app2))
                self.assertTrue(ok_un)
                self.assertEqual(len(a4), 1)
                self.assertEqual(a4[0]["name"], "OpenCode")

                ok_self, msg_self = deck_core.stop_app("/Applications/TunnelDeck.app")
                self.assertFalse(ok_self)
                self.assertIn("TunnelDeck", msg_self)

    def test_running_apps_and_compare_egress_ips(self) -> None:
        fake_proc = mock.MagicMock()
        fake_proc.info = {
            "pid": 12345,
            "name": "OpenCode",
            "exe": "/Applications/OpenCode.app/Contents/MacOS/OpenCode",
            "cmdline": ["/Applications/OpenCode.app/Contents/MacOS/OpenCode", "--proxy-server=http://127.0.0.1:41990"],
            "cpu_percent": 1.5,
            "memory_info": SimpleNamespace(rss=120 * 1024 * 1024),
            "create_time": 1000.0,
            "uids": SimpleNamespace(real=deck_core.os.getuid()),
        }
        fake_proc.net_connections.return_value = [
            SimpleNamespace(status="ESTABLISHED", laddr=SimpleNamespace(port=50000), raddr=SimpleNamespace(port=41990))
        ]
        with mock.patch("psutil.process_iter", return_value=[fake_proc]), \
             mock.patch("deck_core.port_open", return_value=True), \
             mock.patch("ouc_common.model_relay_wired", return_value=True):
            stats = deck_core.list_running_apps_and_proxy_stats()
        self.assertGreaterEqual(stats["proxy_stats"]["proxied_app_count"], 1)
        matched = [r for r in stats["running_apps"] if r["path"] == "/Applications/OpenCode.app"]
        self.assertTrue(matched and matched[0]["proxied"])
        self.assertEqual(stats["proxy_stats"]["active_proxy_sockets"], 1)

        with mock.patch("deck_core.port_open", return_value=True), \
             mock.patch("deck_core._curl_ip", side_effect=["1.2.3.4", "5.6.7.8"]):
            cmp_res = deck_core.compare_egress_ips()
        self.assertTrue(cmp_res["different"])
        self.assertEqual(cmp_res["direct_ip"], "1.2.3.4")
        self.assertEqual(cmp_res["proxy_ip"], "5.6.7.8")

    def test_vpn_conflict_detection_and_relay_handle_error(self) -> None:
        with mock.patch("deck_core.find_warp_cli", return_value="/usr/local/bin/warp-cli"), \
             mock.patch("deck_core.warp_status", return_value=(True, "connected", "")), \
             mock.patch("deck_core.warp_mode", return_value="warp"), \
             mock.patch("deck_core.global_secure_access_present", return_value=True), \
             mock.patch("deck_core.load_config", return_value={"active_tunnel": "tor"}):
            vc = deck_core.vpn_conflict_info()
        self.assertTrue(vc["conflict"])
        self.assertIn("Global Secure Access", vc["message"])

        import zen_relay
        srv = zen_relay._Server.__new__(zen_relay._Server)
        try:
            raise ConnectionResetError(54, "Connection reset by peer")
        except ConnectionResetError:
            # Should suppress cleanly without NameError on sys
            srv.handle_error(None, ("127.0.0.1", 1234))

    def test_launch_cli_passes_proxy_env_in_osascript(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("deck_core.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as m:
                ok, msg = deck_core.launch_cli_through_proxy("curl https://api.ipify.org", workdir=d, proxy_port=41990)
            self.assertTrue(ok, msg)
            args = m.call_args[0][0]
            self.assertEqual(args[0], "/usr/bin/osascript")
            self.assertIn("http://127.0.0.1:41990", args[3])


@unittest.skipUnless(sys.platform == "darwin", "macOS desktop integration tests")
class DeckServiceAndBackoffTests(unittest.TestCase):
    def test_agent_uses_bundled_python_without_writing_bytecode(self) -> None:
        cfg = deck_service.agent_config(ROOT)
        args = cfg["ProgramArguments"]
        self.assertEqual(args[1], "-B")
        self.assertTrue(args[-1].endswith("src/deck_keeper.py"))
        self.assertEqual(cfg["EnvironmentVariables"]["PYTHONDONTWRITEBYTECODE"], "1")

    def test_service_lifecycle_mock(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            with mock.patch.object(deck_service, "launchctl", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
                st = deck_service.start(ROOT, home)
                self.assertTrue(st["plist_present"])
                st_r = deck_service.restart(ROOT, home)
                self.assertTrue(st_r["plist_present"])
                st_s = deck_service.stop(home)
                self.assertFalse(st_s["plist_present"])

    def test_keeper_backoff_resets_when_tunnel_healthy(self) -> None:
        with mock.patch("deck_core.load_config", return_value={"auto_reconnect": True, "active_tunnel": "tor"}), \
             mock.patch("deck_core.get_egress", return_value={"mode": "tor"}), \
             mock.patch("tor_manager.get_active_tor_target", return_value=("127.0.0.1", 9050)):
            self.assertEqual(deck_keeper._ensure_tunnel_health(3), 0)

    def test_auto_ip_renew_all_modes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with mock.patch.object(deck_core, "DECK_DIR", base), \
                 mock.patch.object(deck_core, "DECK_LOGS_DIR", base / "logs"), \
                 mock.patch.object(deck_core, "DECK_LOCKS_DIR", base / "locks"), \
                 mock.patch.object(deck_core, "DECK_CONFIG_FILE", base / "config.json"), \
                 mock.patch.object(deck_core, "DECK_EGRESS_FILE", base / "egress_mode.json"), \
                 mock.patch.object(deck_core, "DECK_RENEW_FILE", base / "renew_state.json"), \
                 mock.patch.object(deck_core, "DECK_TOR_RENEW_FILE", base / "tor_renew_state.json"), \
                 mock.patch.object(deck_core, "DECK_KEEPER_LOG", base / "logs" / "keeper.log"), \
                 mock.patch("tor_manager.get_active_tor_target", return_value=("127.0.0.1", 9050)), \
                 mock.patch("tor_manager.stop_portable_tor") as m_stop, \
                 mock.patch("tor_manager.signal_tor_newnym", return_value=True) as m_sig:
                deck_core.save_config({"active_tunnel": "tor", "auto_renew": True, "renew_minutes": 15})
                # Initial arm does not fire SIGNAL NEWNYM prematurely
                anchor = deck_keeper._maybe_renew_ip(0.0)
                self.assertGreater(anchor, 0.0)
                self.assertEqual(m_sig.call_count, 0)
                # Before 15m elapsed: still does not fire
                still = deck_keeper._maybe_renew_ip(anchor)
                self.assertEqual(still, anchor)
                self.assertEqual(m_sig.call_count, 0)
                # After >= 15m elapsed: fires SIGNAL NEWNYM seamlessly without stopping Tor
                deck_core._save_renew_state("tor", anchor - 905.0, "armed", "test armed")
                fired = deck_keeper._maybe_renew_ip(anchor - 905.0)
                self.assertGreater(fired, anchor)
                m_sig.assert_called_once_with(9051)
                m_stop.assert_not_called()
                st = deck_core.get_renew_status()
                self.assertTrue(st["auto_renew"])
                self.assertEqual(st["renew_minutes"], 15)
                self.assertGreater(st["seconds_remaining"], 0)
                # Unsupported mode skips renewal instead of touching the tunnel
                deck_core.save_config({"active_tunnel": "ssh"})
                self.assertEqual(deck_keeper._maybe_renew_ip(fired), 0.0)

    def test_deck_dashboard_status_and_apps(self) -> None:
        api = deck_dashboard.DeckDashboardAPI()
        with mock.patch("deck_service.launchctl", return_value=SimpleNamespace(returncode=1, stdout="", stderr="")):
            st = api.deck_status()
        self.assertTrue(st["ok"])
        self.assertIn("routing", st)
        self.assertIn("ssh", st)
        self.assertIn("opencode", st)
        self.assertIn("accounts", st)
        apps = api.list_apps()
        self.assertTrue(apps["ok"])

        with mock.patch("deck_core.refresh_tunnel_ip", return_value=(True, "Tor rotated")):
            self.assertTrue(api.hop_now()["ok"])
        with mock.patch("account_pool.switch", return_value=True):
            self.assertTrue(api.switch_account("cred_1")["ok"])
        with mock.patch("zen_relay.wire_client", return_value="wired"), \
             mock.patch("ouc_common.model_relay_wired", return_value=True):
            self.assertTrue(api.relay_wire_action("wire")["ok"])

    def test_build_macos_tunneldeck_app_bundle(self) -> None:
        spec = importlib.util.spec_from_file_location("build_macos_tunneldeck", ROOT / "build-macos-tunneldeck.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as d:
            app = mod.build(ROOT, d, force=True)
            self.assertTrue((app / "Contents" / "Info.plist").is_file())
            self.assertTrue((app / "Contents" / "MacOS" / "TunnelDeck").is_file())
            plist = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
            self.assertEqual(plist["CFBundleIdentifier"], "local.tunneldeck.app")


@unittest.skipUnless(sys.platform == "darwin", "macOS desktop integration tests")
class DeckDashboardTorModeTests(unittest.TestCase):
    def test_tor_mode_starts_portable_tor_before_switching(self) -> None:
        api = deck_dashboard.DeckDashboardAPI()
        with mock.patch("tor_manager.tor_ready", return_value=None), \
             mock.patch("tor_manager.start_portable_tor", return_value=(True, "started")) as m_start, \
             mock.patch("deck_core.set_egress", return_value=(True, "Tunnel mode set to TOR", {"mode": "tor"})) as m_set, \
             mock.patch("deck_tunnels.stop_warp_userspace"), \
             mock.patch("deck_tunnels.stop_xray"), \
             mock.patch("deck_tunnels.stop_singbox_profile"), \
             mock.patch("deck_tunnels.stop_i2pd"):
            out = api.set_tunnel_mode("tor")
        self.assertTrue(out["ok"], out)
        m_start.assert_called_once_with()
        m_set.assert_called_once_with("tor", custom_proxy="")

    def test_switch_away_from_tor_stops_portable_tor(self) -> None:
        api = deck_dashboard.DeckDashboardAPI()
        with mock.patch("deck_tunnels.start_xray", return_value=(True, "xray started")), \
             mock.patch("deck_core.save_config"), \
             mock.patch("deck_core.set_egress", return_value=(True, "Tunnel mode set to XRAY", {"mode": "custom"})), \
             mock.patch("tor_manager.stop_portable_tor", return_value=(True, "stopped")) as m_stop, \
             mock.patch("deck_tunnels.stop_warp_userspace"), \
             mock.patch("deck_tunnels.stop_singbox_profile"), \
             mock.patch("deck_tunnels.stop_i2pd"):
            out = api.set_tunnel_mode("xray", "config.json")
        self.assertTrue(out["ok"], out)
        m_stop.assert_called_once_with()

    def test_failed_egress_switch_stops_the_tor_it_just_started(self) -> None:
        api = deck_dashboard.DeckDashboardAPI()
        with mock.patch("tor_manager.tor_ready", return_value=None), \
             mock.patch("tor_manager.start_portable_tor", return_value=(True, "started")), \
             mock.patch("tor_manager.stop_portable_tor", return_value=(True, "stopped")) as m_stop, \
             mock.patch("deck_core.set_egress", return_value=(False, "cannot write egress config", {})):
            out = api.set_tunnel_mode("tor")
        self.assertFalse(out["ok"], out)
        m_stop.assert_called_once_with()

    def test_failed_switch_away_from_tor_keeps_tor_running(self) -> None:
        api = deck_dashboard.DeckDashboardAPI()
        with mock.patch("deck_tunnels.start_xray", return_value=(False, "xray refused")), \
             mock.patch("tor_manager.stop_portable_tor") as m_stop:
            out = api.set_tunnel_mode("xray", "bad.json")
        self.assertFalse(out["ok"], out)
        m_stop.assert_not_called()


@unittest.skipUnless(sys.platform == "darwin", "macOS desktop integration tests")
class DeckOpenCodeConnectTests(unittest.TestCase):
    def test_service_wiring_writes_proxy_env_and_keeps_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            service_file = Path(d) / "service.json"
            service_file.write_text(
                json.dumps({"password": "keep-this", "env": {"CUSTOM_FLAG": "keep-too"}}),
                encoding="utf-8",
            )
            with mock.patch("ouc_common.SERVICE_FILE", service_file):
                ok, msg = deck_core.wire_opencode_service_proxy(41991)

            self.assertTrue(ok, msg)
            data = json.loads(service_file.read_text(encoding="utf-8"))
            self.assertEqual(data["password"], "keep-this")
            self.assertEqual(data["env"]["CUSTOM_FLAG"], "keep-too")
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "https_proxy"):
                self.assertEqual(data["env"][key], "http://127.0.0.1:41991")
            self.assertEqual(data["env"]["NO_PROXY"], "127.0.0.1,localhost,::1")

    def test_service_wiring_creates_the_env_block_for_an_empty_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            service_file = Path(d) / "service.json"
            with mock.patch("ouc_common.SERVICE_FILE", service_file):
                ok, msg = deck_core.wire_opencode_service_proxy(41992)
            self.assertTrue(ok, msg)
            data = json.loads(service_file.read_text(encoding="utf-8"))
            self.assertEqual(data["env"]["HTTPS_PROXY"], "http://127.0.0.1:41992")

    def test_launching_opencode_wires_the_service_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            app = Path(d) / "OpenCode.app"
            (app / "Contents" / "Resources").mkdir(parents=True)
            (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleName": "OpenCode"}))
            (app / "Contents" / "Resources" / "app.asar").write_bytes(b"asar")
            with mock.patch("deck_core.wire_opencode_service_proxy", return_value=(True, "wired")) as wire, \
                 mock.patch("deck_core.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
                ok, msg = deck_core.launch_app_through_proxy(str(app), proxy_port=41990)
            self.assertTrue(ok, msg)
            wire.assert_called_once_with(41990)

    def test_launching_another_app_does_not_rewrite_opencode_service(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            app = Path(d) / "Cursor.app"
            (app / "Contents" / "Resources").mkdir(parents=True)
            (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleName": "Cursor"}))
            (app / "Contents" / "Resources" / "app.asar").write_bytes(b"asar")
            with mock.patch("deck_core.wire_opencode_service_proxy") as wire, \
                 mock.patch("deck_core.sync_opencode_service_proxy") as sync, \
                 mock.patch("deck_core.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
                ok, msg = deck_core.launch_app_through_proxy(str(app), proxy_port=41990)
            self.assertTrue(ok, msg)
            wire.assert_not_called()
            sync.assert_called_once_with(41990)

    def test_connect_opencode_wires_service_and_relaunches_the_bundle(self) -> None:
        api = deck_dashboard.DeckDashboardAPI()
        with mock.patch("ouc_common.find_opencode_desktop", return_value="/Applications/OpenCode.app/Contents/MacOS/OpenCode"), \
             mock.patch("ouc_common.find_opencode_desktop_cli", return_value="/tmp/opencode-cli"), \
             mock.patch("ouc_common.run_hidden", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as run, \
             mock.patch.object(deck_core, "load_config", return_value={"proxy_port": 41991}), \
             mock.patch.object(deck_core, "port_open", return_value=True), \
             mock.patch.object(deck_core, "wire_opencode_service_proxy", return_value=(True, "service wired")) as wire, \
             mock.patch.object(deck_core, "relaunch_app_through_proxy", return_value=(True, "restarted")):
            result = api.connect_opencode()

        self.assertTrue(result["ok"], result)
        wire.assert_called_once_with(41991)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], ["/tmp/opencode-cli", "service", "stop"])
        self.assertIn("service wired", result["message"])

    def test_connect_opencode_keeps_the_proxy_listener_up_requirement(self) -> None:
        api = deck_dashboard.DeckDashboardAPI()
        with mock.patch("ouc_common.find_opencode_desktop", return_value="/Applications/OpenCode.app/Contents/MacOS/OpenCode"), \
             mock.patch.object(deck_core, "load_config", return_value={"proxy_port": 41990}), \
             mock.patch.object(deck_core, "port_open", return_value=False), \
             mock.patch.object(deck_core, "wire_opencode_service_proxy") as wire, \
             mock.patch.object(deck_core, "relaunch_app_through_proxy") as relaunch:
            result = api.connect_opencode()

        self.assertFalse(result["ok"])
        self.assertIn("proxy :41990 is offline", result["message"])
        wire.assert_not_called()
        relaunch.assert_not_called()

    def test_connect_opencode_reports_missing_desktop(self) -> None:
        api = deck_dashboard.DeckDashboardAPI()
        with mock.patch("ouc_common.find_opencode_desktop", return_value=None), \
             mock.patch.object(deck_core, "relaunch_app_through_proxy") as relaunch:
            result = api.connect_opencode()
        self.assertFalse(result["ok"])
        self.assertIn("was not found", result["message"])
        relaunch.assert_not_called()



if __name__ == "__main__":
    unittest.main()
