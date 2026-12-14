"""sing-box profile engine tests (shared macOS and Windows implementations)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import deck_core
import deck_tunnels
import deck_tunnels_win

ENGINES = (deck_tunnels, deck_tunnels_win)


class WarpProfileConfigTests(unittest.TestCase):
    def test_warp_profile_uses_doh_instead_of_udp_dns(self) -> None:
        profile = (
            "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            "Address = 172.16.0.2/32, 2606:4700::2/128\nMTU = 1280\n"
            "[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
            "Endpoint = 162.159.192.1:2408\n"
        )
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), tempfile.TemporaryDirectory() as d:
                base = Path(d)
                wg_dir = base / "wgcf"
                wg_dir.mkdir()
                (wg_dir / "wgcf-profile.conf").write_text(profile, encoding="utf-8")
                with mock.patch.object(engine, "ENGINE_BASE", base), \
                     mock.patch.object(engine, "WGCF_DIR", wg_dir):
                    ok, msg, cfg_path = engine.build_singbox_warp_config()
                self.assertTrue(ok, msg)
                cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                server = cfg["dns"]["servers"][0]
                self.assertEqual(server["type"], "https")
                self.assertEqual(server["server"], "1.1.1.1")
                self.assertEqual(server["detour"], "warp-wg")
                self.assertEqual(cfg["route"]["default_domain_resolver"], "warp-dns")


class PrepareProfileTests(unittest.TestCase):
    def test_full_config_gets_local_mixed_inbound_and_proxy_route(self) -> None:
        raw = {
            "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"]}],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {
                    "type": "hysteria2",
                    "tag": "hy2",
                    "server": "example.com",
                    "server_port": 443,
                    "password": "secret",
                },
            ],
            "route": {
                "rules": [
                    {"inbound": ["tun-in"], "outbound": "hy2"},
                    {"domain_suffix": ["ads.example"], "outbound": "direct"},
                ],
                "final": "direct",
            },
        }
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__):
                ok, msg, cfg = engine.prepare_singbox_profile(raw)
                self.assertTrue(ok, msg)
                self.assertEqual(
                    cfg["inbounds"],
                    [
                        {
                            "type": "mixed",
                            "tag": "mixed-in",
                            "listen": "127.0.0.1",
                            "listen_port": engine.SINGBOX_PROFILE_PORT,
                        }
                    ],
                )
                self.assertEqual(cfg["outbounds"][0]["tag"], "hy2")
                self.assertEqual(cfg["route"]["final"], "hy2")
                self.assertEqual(len(cfg["route"]["rules"]), 1)
                self.assertIn("domain_suffix", cfg["route"]["rules"][0])
                # The caller's object stays untouched.
                self.assertEqual(raw["inbounds"][0]["type"], "tun")
                self.assertEqual(raw["outbounds"][0]["tag"], "direct")
                self.assertEqual(raw["route"]["final"], "direct")

    def test_bare_outbound_is_wrapped(self) -> None:
        raw = {"type": "trojan", "server": "example.com", "server_port": 443, "password": "secret"}
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__):
                ok, msg, cfg = engine.prepare_singbox_profile(raw)
                self.assertTrue(ok, msg)
                self.assertEqual(len(cfg["outbounds"]), 1)
                self.assertEqual(cfg["outbounds"][0]["type"], "trojan")
                self.assertEqual(cfg["outbounds"][0]["tag"], "proxy")
                self.assertEqual(cfg["inbounds"][0]["listen_port"], engine.SINGBOX_PROFILE_PORT)

    def test_wireguard_endpoint_profile_is_supported(self) -> None:
        raw = {
            "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"]}],
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "wg-out",
                    "system": True,
                    "mtu": 1280,
                    "address": ["172.16.0.2/32"],
                    "private_key": "private",
                    "peers": [{"address": "162.159.192.1", "port": 2408, "public_key": "public"}],
                }
            ],
            "route": {
                "rules": [{"inbound": ["tun-in"], "outbound": "wg-out"}],
                "final": "direct",
            },
        }
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__):
                ok, msg, cfg = engine.prepare_singbox_profile(raw)
                self.assertTrue(ok, msg)
                self.assertEqual(cfg["inbounds"][0]["type"], "mixed")
                self.assertEqual(cfg["endpoints"][0]["tag"], "wg-out")
                self.assertFalse(cfg["endpoints"][0]["system"])
                self.assertEqual(cfg["route"]["final"], "wg-out")
                self.assertEqual(cfg["route"]["rules"], [])

    def test_bare_wireguard_endpoint_is_wrapped(self) -> None:
        raw = {
            "type": "wireguard",
            "tag": "wg-out",
            "private_key": "private",
            "address": ["172.16.0.2/32"],
            "peers": [{"address": "162.159.192.1", "port": 2408, "public_key": "public"}],
        }
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__):
                ok, msg, cfg = engine.prepare_singbox_profile(raw)
                self.assertTrue(ok, msg)
                self.assertEqual(cfg["endpoints"][0]["tag"], "wg-out")
                self.assertFalse(cfg["endpoints"][0]["system"])
                self.assertEqual(cfg["route"]["final"], "wg-out")
                self.assertEqual(cfg["inbounds"][0]["listen_port"], engine.SINGBOX_PROFILE_PORT)

    def test_config_paths_accept_quotes_and_bom(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "profile.json"
            path.write_bytes(
                b'\xef\xbb\xbf{"outbounds":[{"type":"socks","tag":"ok","server":"127.0.0.1","server_port":40081}]}'
            )
            for engine in ENGINES:
                with self.subTest(engine=engine.__name__):
                    resolved = engine._resolve_config_path(f'"{path}"')
                    self.assertEqual(resolved, path)
                    ok, msg, raw = engine._read_json_config(path, "sing-box")
                    self.assertTrue(ok, msg)
                    self.assertEqual(raw["outbounds"][0]["tag"], "ok")

    def test_environment_variables_expand_in_profile_paths(self) -> None:
        with mock.patch.dict(os.environ, {"SB_PROFILE_TEST": "/tmp/sing-box.json"}):
            for engine in ENGINES:
                with self.subTest(engine=engine.__name__):
                    self.assertEqual(
                        engine._resolve_config_path("$SB_PROFILE_TEST"),
                        Path("/tmp/sing-box.json"),
                    )

    def test_rejects_profiles_without_a_proxy_outbound(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__):
                ok, _, _ = engine.prepare_singbox_profile(
                    {"outbounds": [{"type": "direct", "tag": "direct"}]}
                )
                self.assertFalse(ok)
                ok_empty, _, _ = engine.prepare_singbox_profile({"outbounds": []})
                self.assertFalse(ok_empty)
                ok_list, _, _ = engine.prepare_singbox_profile([])  # type: ignore[arg-type]
                self.assertFalse(ok_list)

    def test_start_rejects_bad_inputs_before_touching_the_daemon(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__):
                with mock.patch.object(engine, "_find_bin", return_value="/bin/true"):
                    ok, msg = engine.start_singbox_profile("")
                    self.assertFalse(ok)
                    self.assertIn("profile path", msg)

                    ok_file, msg_file = engine.start_singbox_profile("/nonexistent/profile.json")
                    self.assertFalse(ok_file)
                    self.assertIn("not found", msg_file)

                    ok_rotate, msg_rotate = engine.start_singbox_profile("/tmp/x.json", rotate_key=True)
                    self.assertFalse(ok_rotate)
                    self.assertIn("credentials", msg_rotate)

    def test_invalid_profile_edit_keeps_the_last_working_profile(self) -> None:
        source = {
            "outbounds": [
                {"type": "socks", "tag": "ok", "server": "127.0.0.1", "server_port": 40081}
            ]
        }
        with tempfile.TemporaryDirectory() as d:
            source_path = Path(d) / "user-profile.json"
            source_path.write_text(json.dumps(source), encoding="utf-8")
            for engine in ENGINES:
                with self.subTest(engine=engine.__name__), tempfile.TemporaryDirectory() as e:
                    sb_dir = Path(e)
                    active = sb_dir / "profile.json"
                    active.write_text('{"sentinel": true}', encoding="utf-8")
                    with mock.patch.object(engine, "SINGBOX_DIR", sb_dir), \
                         mock.patch.object(engine, "_find_bin", return_value="/bin/true"), \
                         mock.patch.object(engine, "_singbox_check", return_value=(False, "bad profile")):
                        ok, msg = engine.start_singbox_profile(str(source_path))
                        self.assertFalse(ok)
                        self.assertIn("bad profile", msg)
                        self.assertEqual(active.read_text(encoding="utf-8"), '{"sentinel": true}')
                        self.assertFalse((sb_dir / "profile.pending.json").exists())


class WarpEgressProbeTests(unittest.TestCase):
    def test_probe_is_only_ok_when_the_hop_reports_warp_on(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), \
                 mock.patch.object(engine, "_find_bin", return_value="/usr/bin/curl"), \
                 mock.patch.object(engine.subprocess, "run") as run:
                run.return_value = mock.Mock(returncode=0, stdout="ip=1\nwarp=on\n", stderr="")
                ok, msg = engine.warp_egress_ok(40080)
                self.assertTrue(ok, msg)
                cmd = run.call_args[0][0]
                self.assertIn("socks5h://127.0.0.1:40080", cmd)

                run.return_value = mock.Mock(returncode=0, stdout="ip=1\nwarp=off\n", stderr="")
                ok_off, msg_off = engine.warp_egress_ok(40080)
                self.assertFalse(ok_off)
                self.assertIn("probe failed", msg_off)

                run.return_value = mock.Mock(returncode=7, stdout="", stderr="connection refused")
                ok_err, msg_err = engine.warp_egress_ok(40080)
                self.assertFalse(ok_err)
                self.assertIn("probe failed", msg_err)

    def test_a_missing_curl_does_not_claim_the_tunnel_is_dead(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), \
                 mock.patch.object(engine, "_find_bin", return_value=""):
                ok, _msg = engine.warp_egress_ok(40080)
                self.assertTrue(ok)


class WarpStartRecoveryTests(unittest.TestCase):
    def test_a_dead_handshake_rotates_the_key_and_endpoint_once(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), \
                 mock.patch.object(
                     engine,
                     "_start_warp_userspace_once",
                     side_effect=[(True, "up"), (True, "up after rotation")],
                 ) as once, \
                 mock.patch.object(
                     engine,
                     "warp_egress_ok",
                     side_effect=[(False, "probe failed"), (True, "WARP egress OK")],
                 ), \
                 mock.patch.object(engine, "append_log"):
                ok, msg = engine.start_warp_userspace()
                self.assertTrue(ok, msg)
                self.assertEqual(once.call_count, 2)
                self.assertEqual(once.call_args_list[0], mock.call(False, False))
                self.assertEqual(once.call_args_list[1], mock.call(True, True))

    def test_a_healthy_handshake_is_not_rotated(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), \
                 mock.patch.object(
                     engine, "_start_warp_userspace_once", return_value=(True, "up")
                 ) as once, \
                 mock.patch.object(engine, "warp_egress_ok", return_value=(True, "WARP egress OK")):
                ok, msg = engine.start_warp_userspace()
                self.assertTrue(ok, msg)
                once.assert_called_once_with(False, False)

    def test_xray_rotates_the_key_when_the_builtin_hop_is_dead(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), tempfile.TemporaryDirectory() as d:
                cfg = Path(d) / "xray.json"
                cfg.write_text("{}", encoding="utf-8")
                with mock.patch.object(engine, "_find_bin", return_value="/bin/true"), \
                     mock.patch.object(engine, "build_xray_default_config", return_value=(True, "cfg", cfg)), \
                     mock.patch.object(engine, "_xray_check", return_value=(True, "ok")), \
                     mock.patch.object(engine, "_stop_pid", return_value=(True, "stopped")), \
                     mock.patch.object(engine, "_port_open", return_value=False), \
                     mock.patch.object(engine, "_start_daemon", return_value=(True, "xray up")), \
                     mock.patch.object(engine, "warp_egress_ok", side_effect=[(False, "probe failed"), (True, "WARP egress OK")]), \
                     mock.patch.object(engine, "ensure_wgcf_profile", return_value=(True, "rotated", cfg)) as rotate, \
                     mock.patch.object(engine, "advance_warp_endpoint", return_value=("162.159.192.1", 2408)), \
                     mock.patch.object(engine, "append_log"):
                    ok, msg = engine.start_xray("")
                self.assertTrue(ok, msg)
                self.assertTrue(any(call.kwargs.get("force_new") for call in rotate.call_args_list))


class BuiltinWarpProfileTests(unittest.TestCase):
    def test_builtin_warp_profile_is_rebuilt_before_each_start(self) -> None:
        source = {
            "outbounds": [
                {"type": "socks", "tag": "ok", "server": "127.0.0.1", "server_port": 40081}
            ]
        }
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), tempfile.TemporaryDirectory() as d:
                base = Path(d)
                wg_dir = base / "wgcf"
                wg_dir.mkdir()
                builtin = wg_dir / "singbox-warp.json"
                builtin.write_text(json.dumps(source), encoding="utf-8")
                with mock.patch.object(engine, "WGCF_DIR", wg_dir), \
                     mock.patch.object(engine, "SINGBOX_DIR", base / "singbox"), \
                     mock.patch.object(engine, "_find_bin", return_value="/bin/true"), \
                     mock.patch.object(engine, "_singbox_check", return_value=(False, "stop here")), \
                     mock.patch.object(engine, "build_singbox_warp_config") as rebuild:
                    ok, msg = engine.start_singbox_profile(str(builtin))
                self.assertFalse(ok)
                self.assertEqual(msg, "stop here")
                rebuild.assert_called_once_with(port=engine.SINGBOX_PROFILE_PORT)

    def test_a_custom_profile_is_never_rebuilt(self) -> None:
        source = {
            "outbounds": [
                {"type": "hysteria2", "tag": "hy2", "server": "example.com", "server_port": 443}
            ]
        }
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), tempfile.TemporaryDirectory() as d:
                base = Path(d)
                custom = base / "custom-profile.json"
                custom.write_text(json.dumps(source), encoding="utf-8")
                with mock.patch.object(engine, "WGCF_DIR", base / "wgcf"), \
                     mock.patch.object(engine, "SINGBOX_DIR", base / "singbox"), \
                     mock.patch.object(engine, "_find_bin", return_value="/bin/true"), \
                     mock.patch.object(engine, "_singbox_check", return_value=(False, "stop here")), \
                     mock.patch.object(engine, "build_singbox_warp_config") as rebuild:
                    ok, msg = engine.start_singbox_profile(str(custom))
                self.assertFalse(ok)
                self.assertEqual(msg, "stop here")
                rebuild.assert_not_called()


class DaemonLifecycleTests(unittest.TestCase):
    def test_a_daemon_that_never_listens_is_stopped(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), tempfile.TemporaryDirectory() as d:
                base = Path(d)
                pid_file = base / "engine.pid"
                fake = mock.Mock(pid=4321)
                fake.poll.return_value = None
                with mock.patch.object(engine, "ENGINE_BASE", base / "engines"), \
                     mock.patch.object(engine, "ENGINE_LOG", base / "engines.log"), \
                     mock.patch.object(engine, "_port_open", return_value=False), \
                     mock.patch.object(engine.subprocess, "Popen", return_value=fake), \
                     mock.patch.object(engine.time, "monotonic", side_effect=[0.0, 0.0, 10.0]):
                    ok, msg = engine._start_daemon(
                        ["engine"], pid_file, 4321, "test", wait_seconds=5.0
                    )
                self.assertFalse(ok)
                self.assertIn("did not open", msg)
                fake.terminate.assert_called_once()
                self.assertFalse(pid_file.exists())

    def test_a_listener_does_not_hide_a_daemon_that_exits(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), tempfile.TemporaryDirectory() as d:
                base = Path(d)
                pid_file = base / "engine.pid"
                fake = mock.Mock(pid=4321, returncode=7)
                fake.poll.return_value = 7
                with mock.patch.object(engine, "ENGINE_BASE", base / "engines"), \
                     mock.patch.object(engine, "ENGINE_LOG", base / "engines.log"), \
                     mock.patch.object(engine, "_port_open", return_value=True), \
                     mock.patch.object(engine.subprocess, "Popen", return_value=fake), \
                     mock.patch.object(engine.time, "sleep"):
                    ok, msg = engine._start_daemon(
                        ["engine"], pid_file, 4321, "test", wait_seconds=5.0
                    )
                self.assertFalse(ok)
                self.assertIn("exited with code 7", msg)
                self.assertFalse(pid_file.exists())

    def test_a_live_listener_reports_success(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), tempfile.TemporaryDirectory() as d:
                base = Path(d)
                pid_file = base / "engine.pid"
                fake = mock.Mock(pid=4321)
                fake.poll.return_value = None
                with mock.patch.object(engine, "ENGINE_BASE", base / "engines"), \
                     mock.patch.object(engine, "ENGINE_LOG", base / "engines.log"), \
                     mock.patch.object(engine, "_port_open", return_value=True), \
                     mock.patch.object(engine.subprocess, "Popen", return_value=fake), \
                     mock.patch.object(engine.time, "sleep"):
                    ok, msg = engine._start_daemon(
                        ["engine"], pid_file, 4321, "test", wait_seconds=5.0
                    )
                self.assertTrue(ok, msg)
                self.assertIn("active on 127.0.0.1:4321", msg)
                self.assertTrue(pid_file.exists())

    def test_a_daemon_that_exits_immediately_clears_its_pid_file(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__), tempfile.TemporaryDirectory() as d:
                base = Path(d)
                pid_file = base / "engine.pid"
                fake = mock.Mock(pid=4321)
                fake.poll.return_value = 2
                fake.returncode = 2
                with mock.patch.object(engine, "ENGINE_BASE", base / "engines"), \
                     mock.patch.object(engine, "ENGINE_LOG", base / "engines.log"), \
                     mock.patch.object(engine, "_port_open", return_value=False), \
                     mock.patch.object(engine.subprocess, "Popen", return_value=fake):
                    ok, msg = engine._start_daemon(
                        ["engine"], pid_file, 4321, "test", wait_seconds=5.0
                    )
                self.assertFalse(ok)
                self.assertIn("exited with code 2", msg)
                fake.terminate.assert_not_called()
                self.assertFalse(pid_file.exists())


class XrayConfigTests(unittest.TestCase):
    def test_custom_config_must_expose_a_socks_inbound(self) -> None:
        raw = {
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "http"}],
            "outbounds": [{"protocol": "freedom"}],
        }
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "xray.json"
            cfg.write_text(json.dumps(raw), encoding="utf-8")
            for engine in ENGINES:
                with self.subTest(engine=engine.__name__), \
                     mock.patch.object(engine, "XRAY_DIR", Path(d) / "xray"), \
                     mock.patch.object(engine, "_find_bin", return_value="/bin/true"):
                    ok, msg = engine.start_xray(str(cfg))
                    self.assertFalse(ok)
                    self.assertIn("SOCKS", msg)

    def test_custom_socks_inbound_is_pinned_to_the_local_port(self) -> None:
        raw = {
            "inbounds": [
                {"listen": "0.0.0.0", "port": 1080, "protocol": "socks"},
            ],
            "outbounds": [{"protocol": "freedom"}],
        }
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "xray.json"
            cfg.write_text(json.dumps(raw), encoding="utf-8")
            for engine in ENGINES:
                with self.subTest(engine=engine.__name__):
                    xray_dir = Path(d) / f"xray-{engine.__name__}"
                    with mock.patch.object(engine, "XRAY_DIR", xray_dir), \
                         mock.patch.object(engine, "_find_bin", return_value="/bin/true"), \
                         mock.patch.object(engine, "_xray_check", return_value=(True, "")), \
                         mock.patch.object(engine, "_stop_pid", return_value=(True, "")), \
                         mock.patch.object(engine, "_start_daemon", return_value=(True, "ok")):
                        ok, msg = engine.start_xray(str(cfg))
                        self.assertTrue(ok, msg)
                        patched = json.loads(
                            (xray_dir / "config.custom.json").read_text(encoding="utf-8")
                        )
                        self.assertEqual(patched["inbounds"][0]["listen"], "127.0.0.1")
                        self.assertEqual(patched["inbounds"][0]["port"], engine.XRAY_SOCKS_PORT)
                        self.assertEqual(patched["inbounds"][0]["protocol"], "socks")

    def test_a_patched_config_write_failure_is_reported(self) -> None:
        raw = {
            "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"protocol": "freedom"}],
        }
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "xray.json"
            cfg.write_text(json.dumps(raw), encoding="utf-8")
            # Patch only after the source config exists so the fixture write works.
            with mock.patch("pathlib.Path.write_text", side_effect=OSError("disk full")):
                for engine in ENGINES:
                    with self.subTest(engine=engine.__name__):
                        with mock.patch.object(engine, "XRAY_DIR", Path(d) / "xray"), \
                             mock.patch.object(engine, "_find_bin", return_value="/bin/true"):
                            ok, msg = engine.start_xray(str(cfg))
                            self.assertFalse(ok)
                            self.assertIn("Could not write", msg)


class SingboxEgressTests(unittest.TestCase):
    def test_mode_maps_to_the_local_profile_port(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with mock.patch.object(deck_core, "DECK_DIR", base), \
                 mock.patch.object(deck_core, "DECK_LOGS_DIR", base / "logs"), \
                 mock.patch.object(deck_core, "DECK_LOCKS_DIR", base / "locks"), \
                 mock.patch.object(deck_core, "DECK_CONFIG_FILE", base / "config.json"), \
                 mock.patch.object(deck_core, "DECK_EGRESS_FILE", base / "egress_mode.json"), \
                 mock.patch.object(deck_core, "DECK_PROXY_INDEX_FILE", base / "proxy_index.txt"), \
                 mock.patch.object(deck_core, "port_open", return_value=True):
                ok, msg, egress = deck_core.set_egress("singbox")
                self.assertTrue(ok, msg)
                self.assertEqual(
                    egress["custom_proxy"],
                    f"socks5://127.0.0.1:{deck_tunnels.SINGBOX_PROFILE_PORT}",
                )
                self.assertEqual(deck_core.load_config()["active_tunnel"], "singbox")

    def test_mode_refuses_to_point_at_a_dead_profile_port(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with mock.patch.object(deck_core, "DECK_DIR", base), \
                 mock.patch.object(deck_core, "DECK_LOGS_DIR", base / "logs"), \
                 mock.patch.object(deck_core, "DECK_LOCKS_DIR", base / "locks"), \
                 mock.patch.object(deck_core, "DECK_CONFIG_FILE", base / "config.json"), \
                 mock.patch.object(deck_core, "DECK_EGRESS_FILE", base / "egress_mode.json"), \
                 mock.patch.object(deck_core, "DECK_PROXY_INDEX_FILE", base / "proxy_index.txt"), \
                 mock.patch.object(deck_core, "port_open", return_value=False):
                ok, msg, _ = deck_core.set_egress("singbox")
                self.assertFalse(ok)
                self.assertIn("not running", msg)
                self.assertNotEqual(deck_core.load_config().get("active_tunnel"), "singbox")

    def test_warp_scope_saves_without_reapplying_a_stopped_profile(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with mock.patch.object(deck_core, "DECK_DIR", base), \
                 mock.patch.object(deck_core, "DECK_LOGS_DIR", base / "logs"), \
                 mock.patch.object(deck_core, "DECK_LOCKS_DIR", base / "locks"), \
                 mock.patch.object(deck_core, "DECK_CONFIG_FILE", base / "config.json"), \
                 mock.patch.object(deck_core, "DECK_EGRESS_FILE", base / "egress_mode.json"), \
                 mock.patch.object(deck_core, "DECK_PROXY_INDEX_FILE", base / "proxy_index.txt"):
                deck_core.save_config({"active_tunnel": "singbox"})
                ok, msg = deck_core.save_warp_scope("tun")
                self.assertTrue(ok, msg)
                self.assertEqual(deck_core.get_egress()["warp_scope"], "tun")
                self.assertEqual(deck_core.load_config()["active_tunnel"], "singbox")

    def test_non_warp_mode_ignores_a_missing_warp_client(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with mock.patch.object(deck_core, "DECK_DIR", base), \
                 mock.patch.object(deck_core, "DECK_LOGS_DIR", base / "logs"), \
                 mock.patch.object(deck_core, "DECK_LOCKS_DIR", base / "locks"), \
                 mock.patch.object(deck_core, "DECK_CONFIG_FILE", base / "config.json"), \
                 mock.patch.object(deck_core, "DECK_EGRESS_FILE", base / "egress_mode.json"), \
                 mock.patch.object(deck_core, "DECK_PROXY_INDEX_FILE", base / "proxy_index.txt"), \
                 mock.patch.object(deck_core, "find_warp_cli", return_value=None):
                ok, msg, _ = deck_core.set_egress("xray", warp_scope="isolated")
                self.assertTrue(ok, msg)
                self.assertEqual(deck_core.load_config()["active_tunnel"], "xray")

    def test_failed_warp_scope_does_not_change_the_active_mode(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with mock.patch.object(deck_core, "DECK_DIR", base), \
                 mock.patch.object(deck_core, "DECK_LOGS_DIR", base / "logs"), \
                 mock.patch.object(deck_core, "DECK_LOCKS_DIR", base / "locks"), \
                 mock.patch.object(deck_core, "DECK_CONFIG_FILE", base / "config.json"), \
                 mock.patch.object(deck_core, "DECK_EGRESS_FILE", base / "egress_mode.json"), \
                 mock.patch.object(deck_core, "DECK_PROXY_INDEX_FILE", base / "proxy_index.txt"), \
                 mock.patch.object(deck_core, "find_warp_cli", return_value=None):
                deck_core.save_config({"active_tunnel": "xray"})
                ok, msg, _ = deck_core.set_egress("warp", warp_scope="isolated")
                self.assertFalse(ok)
                self.assertIn("WARP", msg)
                self.assertEqual(deck_core.load_config()["active_tunnel"], "xray")

    def test_a_mode_switch_arms_a_fresh_renewal_schedule(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with mock.patch.object(deck_core, "DECK_DIR", base), \
                 mock.patch.object(deck_core, "DECK_LOGS_DIR", base / "logs"), \
                 mock.patch.object(deck_core, "DECK_LOCKS_DIR", base / "locks"), \
                 mock.patch.object(deck_core, "DECK_CONFIG_FILE", base / "config.json"), \
                 mock.patch.object(deck_core, "DECK_EGRESS_FILE", base / "egress_mode.json"), \
                 mock.patch.object(deck_core, "DECK_PROXY_INDEX_FILE", base / "proxy_index.txt"), \
                 mock.patch.object(deck_core, "DECK_RENEW_FILE", base / "renew_state.json"), \
                 mock.patch.object(deck_core, "DECK_TOR_RENEW_FILE", base / "tor_renew_state.json"), \
                 mock.patch.object(deck_core, "port_open", return_value=True):
                deck_core.save_config({"active_tunnel": "xray"})
                # A stale anchor from the previous mode must not fire a renewal
                # the moment the user selects a different tunnel.
                deck_core._save_renew_state("xray", time.time() - 3600, "ok", "old")
                ok, msg, _ = deck_core.set_egress("singbox")
                self.assertTrue(ok, msg)
                state = deck_core.get_renew_status()
                self.assertEqual(state["last_mode"], "singbox")
                self.assertEqual(state["last_status"], "armed")
                self.assertGreater(state["last_renew_ts"], time.time() - 60)

                ok, msg, _ = deck_core.set_egress("xray")
                self.assertTrue(ok, msg)
                state = deck_core.get_renew_status()
                self.assertEqual(state["last_mode"], "xray")
                self.assertEqual(state["last_status"], "armed")
                self.assertGreater(state["last_renew_ts"], time.time() - 60)

    def test_renewal_reports_that_the_profile_owns_its_endpoint(self) -> None:
        ok, msg = deck_core.renewal_support("singbox", {"singbox_config_path": "/tmp/profile.json"})
        self.assertFalse(ok)
        self.assertIn("sing-box profile", msg)


if __name__ == "__main__":
    unittest.main()
