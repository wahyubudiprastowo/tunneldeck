#!/usr/bin/env python3
"""TunnelDeck — Native Windows dashboard for tunnel & per-app proxy management."""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import platform
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _resource(*parts: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", ROOT))
    return base.joinpath(*parts)


HTML = _resource("src", "ui", "deck_dashboard_windows.html")


def allowed_host() -> bool:
    return platform.system() == "Windows"


_ACCOUNT_CACHE: dict = {"ts": 0.0, "accounts": []}


class DeckDashboardAPI:
    def snapshot(self) -> dict:
        import psutil
        vm = psutil.virtual_memory()
        disk = psutil.disk_usage(str(Path.home()))
        return {
            "os": platform.system(),
            "os_version": platform.version(),
            "arch": platform.machine(),
            "python": platform.python_version(),
            "cpu": round(psutil.cpu_percent(interval=0.1), 1),
            "ram": round(vm.percent, 1),
            "ram_total": round(vm.total / 2**30, 1),
            "disk": round(100 * disk.used / disk.total, 1),
            "disk_free": round(disk.free / 2**30, 1),
            "home": str(Path.home()),
        }

    def overview_summary(self) -> dict:
        import deck_core_win as deck_core
        import deck_service_win as deck_service
        cfg = deck_core.load_config()
        egress = deck_core.get_egress()
        mode = str(cfg.get("active_tunnel") or egress.get("mode", "warp"))
        scope = str(egress.get("warp_scope", "tun"))
        port = int(cfg.get("proxy_port", deck_core.DECK_PROXY_PORT))
        svc = deck_service.status(Path.home())
        running = deck_core.is_deck_mutex_held() or deck_core.port_open(port)
        return {
            "ok": True,
            "service_loaded": svc["loaded"],
            "proxy_running": running,
            "proxy_port": port,
            "mode": mode,
            "routing": deck_core.routing_scope_summary(mode, scope),
        }

    def deck_status(self) -> dict:
        import account_pool
        import desktop_brand
        import deck_core_win as deck_core
        import deck_service_win as deck_service
        import deck_tunnels_win as deck_tunnels
        import ouc_firewall
        import tor_manager
        import zen_relay
        from ouc_common import (
            RELAY_PORT,
            find_opencode_cli,
            find_opencode_desktop,
            find_warp_cli,
            get_warp_local_v6,
            model_relay_wired,
            warp_status,
        )

        cfg = deck_core.load_config()
        egress = deck_core.get_egress()
        mode = str(cfg.get("active_tunnel") or egress.get("mode", "warp"))
        scope = str(egress.get("warp_scope", "tun"))
        port = int(cfg.get("proxy_port", deck_core.DECK_PROXY_PORT))

        svc = deck_service.status(Path.home())
        keeper_running = deck_core.is_deck_mutex_held()
        proxy_listening = deck_core.port_open(port)

        wb = find_warp_cli()
        warp_ok, warp_state, warp_detail = warp_status(wb) if wb else (False, "missing", "warp-cli not found")
        tor_exe = tor_manager.find_tor_exe()
        tor_target = tor_manager.get_active_tor_target()
        ssh_up, ssh_pid = deck_core.ssh_tunnel_running()
        ssh_port = int(cfg.get("ssh_local_port", deck_core.DECK_SSH_DEFAULT_PORT))

        accounts = _ACCOUNT_CACHE["accounts"]
        if not accounts or time.time() - float(_ACCOUNT_CACHE["ts"]) > 45.0:
            try:
                accounts = account_pool.accounts()
            except Exception:
                accounts = []
            _ACCOUNT_CACHE.update({"ts": time.time(), "accounts": accounts})

        try:
            brand = desktop_brand.copy_status()
            if brand.get("patched"):
                brand_state = "Patched"
            elif not brand.get("installed"):
                brand_state = "Not installed"
            elif brand.get("reason"):
                brand_state = f"Unpatched ({brand['reason']})"
            else:
                brand_state = "Original (ready)"
        except Exception as exc:
            brand_state = f"Error: {exc}"

        fw_on, fw_detail = ouc_firewall.killswitch_status_detail()

        return {
            "ok": True,
            "service": {
                **svc,
                "keeper_running": keeper_running or svc.get("running", False),
                "proxy_listening": proxy_listening,
                "proxy_port": port,
                "relay_port": RELAY_PORT,
                "relay_listening": deck_core.port_open(RELAY_PORT),
                "relay_wired": model_relay_wired(),
                "relay_supported": zen_relay.relay_wiring_supported(),
            },
            "config": cfg,
            "egress": egress,
            "mode": mode,
            "routing": deck_core.routing_scope_summary(mode, scope),
            "warp": {
                "installed": bool(wb),
                "connected": warp_ok,
                "state": warp_state,
                "detail": warp_detail,
                "local_v6": get_warp_local_v6() or "",
            },
            "tor": {
                "installed": bool(tor_exe),
                "running": tor_manager.is_portable_tor_running() or bool(tor_target),
                "target": f"{tor_target[0]}:{tor_target[1]}" if tor_target else "",
                **deck_core.get_tor_renew_status(),
            },
            "renew": deck_core.get_renew_status(),
            "ssh": {
                "running": ssh_up,
                "pid": ssh_pid,
                "port_open": deck_core.port_open(ssh_port),
                "local_port": ssh_port,
                "target": cfg.get("ssh_target", ""),
            },
            "custom_proxy": {
                "target": cfg.get("custom_proxy", ""),
                "reachable": deck_core.custom_proxy_reachable(str(cfg.get("custom_proxy", ""))),
            },
            "firewall": {
                "installed": fw_on,
                "detail": fw_detail,
            },
            "vpn_conflict": deck_core.vpn_conflict_info(),
            "engines": deck_tunnels.status_snapshot(
                str(cfg.get("xray_config_path", "")),
                str(cfg.get("singbox_config_path", "")),
            ),
            "opencode": {
                "cli": find_opencode_cli() or "",
                "desktop": find_opencode_desktop() or "",
                "brand_state": brand_state,
            },
            "accounts": accounts,
        }

    def service_action(self, action: str) -> dict:
        import deck_service_win as deck_service
        try:
            if action == "start":
                st = deck_service.start(ROOT, Path.home())
                return {"ok": True, "message": "TunnelDeck keeper started.", "service": st}
            if action == "restart":
                st = deck_service.restart(ROOT, Path.home())
                return {"ok": True, "message": "TunnelDeck keeper restarted.", "service": st}
            if action == "stop":
                st = deck_service.stop(Path.home())
                return {"ok": True, "message": "TunnelDeck keeper stopped.", "service": st}
            return {"ok": False, "message": f"Unknown action: {action}"}
        except Exception as exc:
            return {"ok": False, "message": str(exc)}

    def set_tunnel_mode(self, mode: str, custom_proxy: str = "") -> dict:
        import deck_core_win as deck_core
        import deck_tunnels_win as deck_tunnels
        tor_started_here = False
        if mode == "tor":
            import tor_manager
            if not tor_manager.tor_ready():
                ok_t, msg_t = tor_manager.start_portable_tor()
                if not ok_t:
                    return {"ok": False, "message": msg_t}
                tor_started_here = True
        elif mode == "ssh":
            requested_target = custom_proxy.strip()
            cfg_now = deck_core.load_config()
            target = requested_target or str(cfg_now.get("ssh_target", "")).strip()
            local_port = int(cfg_now.get("ssh_local_port", deck_core.DECK_SSH_DEFAULT_PORT))
            if not deck_core.port_open(local_port):
                if not target:
                    return {
                        "ok": False,
                        "message": "Enter an SSH target and start the -D tunnel first.",
                    }
                ok_h, msg_h = deck_core.start_ssh_tunnel(
                    target,
                    ssh_port=int(cfg_now.get("ssh_port", 22)),
                    local_port=local_port,
                    identity_file=str(cfg_now.get("ssh_key", "")),
                )
                if not ok_h:
                    return {"ok": False, "message": msg_h}
        elif mode == "warp_userspace" and not deck_core.port_open(deck_tunnels.WARP_USERSPACE_PORT):
            ok_s, msg_s = deck_tunnels.start_warp_userspace()
            if not ok_s:
                return {"ok": False, "message": msg_s}
        elif mode == "xray":
            requested = custom_proxy.strip()
            cfg_path = requested or str(deck_core.load_config().get("xray_config_path", ""))
            # A new profile path must reload a running Xray, not just reuse the
            # daemon that is already listening on :40081.
            if requested or not deck_core.port_open(deck_tunnels.XRAY_SOCKS_PORT):
                ok_x, msg_x = deck_tunnels.start_xray(cfg_path)
                if not ok_x:
                    return {"ok": False, "message": msg_x}
                if requested:
                    deck_core.save_config({"xray_config_path": requested})
        elif mode == "singbox":
            requested = custom_proxy.strip()
            cfg_path = requested or str(deck_core.load_config().get("singbox_config_path", ""))
            # A new profile path must reload the daemon, not just reuse whatever
            # happens to be listening on :40082.
            if requested or not deck_core.port_open(deck_tunnels.SINGBOX_PROFILE_PORT):
                ok_sb, msg_sb = deck_tunnels.start_singbox_profile(cfg_path)
                if not ok_sb:
                    return {"ok": False, "message": msg_sb}
                if requested:
                    deck_core.save_config({"singbox_config_path": requested})
        elif mode == "i2p" and not deck_core.port_open(deck_tunnels.I2PD_HTTP_PORT):
            ok_i, msg_i = deck_tunnels.start_i2pd()
            if not ok_i:
                return {"ok": False, "message": msg_i}
        ok, msg, egress = deck_core.set_egress(mode, custom_proxy=custom_proxy)
        if not ok and tor_started_here:
            # The route was never applied, so the Tor we just started has no
            # owner in the UI: stop it and leave the previous mode untouched.
            import tor_manager
            tor_manager.stop_portable_tor()
        if ok:
            # Clean up unused sibling user-space engines so they do not stay idle in RAM.
            if mode != "warp_userspace":
                deck_tunnels.stop_warp_userspace()
            if mode != "xray":
                deck_tunnels.stop_xray()
            if mode != "singbox":
                deck_tunnels.stop_singbox_profile()
            if mode != "i2p":
                deck_tunnels.stop_i2pd()
            # Switching to a non-Tor engine must not leave TunnelDeck's portable Tor
            # running in the background. A custom proxy may legitimately point
            # at :9050, so custom mode keeps it.
            if mode in ("warp", "warp_userspace", "xray", "singbox", "i2p", "ssh"):
                import tor_manager
                tor_manager.stop_portable_tor()
        return {"ok": ok, "message": msg, "egress": egress}

    def engine_control(self, engine: str, action: str, arg: str = "") -> dict:
        import deck_core_win as deck_core
        import deck_tunnels_win as deck_tunnels
        if engine == "warp_userspace":
            if action == "start":
                ok, msg = deck_tunnels.start_warp_userspace()
            elif action == "stop":
                ok, msg = deck_tunnels.stop_warp_userspace()
            elif action == "rotate_key":
                ok, msg = deck_tunnels.start_warp_userspace(rotate_key=True)
            elif action == "rotate_endpoint":
                ok, msg = deck_tunnels.start_warp_userspace(rotate_endpoint=True)
            else:
                return {"ok": False, "message": f"Unknown warp_userspace action: {action}"}
            return {"ok": ok, "message": msg}
        if engine == "xray":
            if action == "start":
                clean_path = arg.strip()
                ok, msg = deck_tunnels.start_xray(clean_path)
                if ok:
                    deck_core.save_config({"xray_config_path": clean_path})
            elif action == "rotate_key":
                ok, msg = deck_tunnels.start_xray(
                    str(deck_core.load_config().get("xray_config_path", "")), rotate_key=True
                )
            elif action == "stop":
                ok, msg = deck_tunnels.stop_xray()
            else:
                return {"ok": False, "message": f"Unknown xray action: {action}"}
            return {"ok": ok, "message": msg}
        if engine == "singbox":
            if action == "start":
                clean_path = arg.strip()
                saved_path = str(deck_core.load_config().get("singbox_config_path", ""))
                effective = clean_path or saved_path
                ok, msg = deck_tunnels.start_singbox_profile(effective)
                if ok and clean_path:
                    deck_core.save_config({"singbox_config_path": clean_path})
            elif action == "stop":
                ok, msg = deck_tunnels.stop_singbox_profile()
            else:
                return {"ok": False, "message": f"Unknown singbox action: {action}"}
            return {"ok": ok, "message": msg}
        if engine == "i2p":
            if action == "start":
                ok, msg = deck_tunnels.start_i2pd()
            elif action == "stop":
                ok, msg = deck_tunnels.stop_i2pd()
            else:
                return {"ok": False, "message": f"Unknown i2p action: {action}"}
            return {"ok": ok, "message": msg}
        if engine == "tor_bridge":
            ok, msg = deck_tunnels.configure_tor_bridge(action, custom_bridge=arg)
            if ok:
                deck_core.save_config({"tor_bridge_mode": action, "tor_bridge_lines": arg.strip()})
            return {"ok": ok, "message": msg}
        return {"ok": False, "message": f"Unknown engine: {engine}"}

    def warp_control(self, action: str) -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.warp_action(action)
        return {"ok": ok, "message": msg}

    def tor_control(self, action: str) -> dict:
        import tor_manager
        if action == "start":
            ok, msg = tor_manager.start_portable_tor()
        elif action == "stop":
            ok, msg = tor_manager.stop_portable_tor()
        elif action == "rotate":
            ok, msg = tor_manager.rotate_tor_circuit()
        elif action == "renew_seamless":
            import deck_core_win as deck_core
            ok, msg = deck_core.seamless_tor_renew()
        else:
            return {"ok": False, "message": f"Unknown Tor action: {action}"}
        return {"ok": ok, "message": msg}

    def hop_now(self) -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.refresh_tunnel_ip()
        return {"ok": ok, "message": msg}

    def renew_ip_now(self) -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.renew_ip_now("manual")
        return {"ok": ok, "message": msg, "renew": deck_core.get_renew_status()}

    def renew_status(self) -> dict:
        import deck_core_win as deck_core
        return {"ok": True, **deck_core.get_renew_status()}

    def clean_endpoint(self) -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.find_and_apply_clean_endpoint()
        return {"ok": ok, "message": msg}

    def check_egress_ip(self) -> dict:
        import deck_core_win as deck_core
        return deck_core.compare_egress_ips(timeout=8.0)

    def switch_account(self, credential_id: str) -> dict:
        import account_pool
        ok = account_pool.switch(credential_id)
        _ACCOUNT_CACHE["ts"] = 0.0
        return {"ok": ok, "message": "Switched active account" if ok else "Account switch failed"}

    def relay_wire_action(self, action: str) -> dict:
        import zen_relay
        from ouc_common import model_relay_wired
        if action == "wire":
            msg = zen_relay.wire_client()
            skipped = msg.startswith("relay wiring skipped")
            # Skipping is the correct outcome for OpenCode 2.5+, not a failure.
            return {
                "ok": skipped or model_relay_wired(),
                "skipped": skipped,
                "message": msg,
            }
        if action == "unwire":
            msg = zen_relay.unwire_client()
            return {"ok": not model_relay_wired(), "message": msg}
        return {"ok": False, "message": f"Unknown relay action: {action}"}

    def desktop_brand_action(self, action: str) -> dict:
        import desktop_brand
        if action == "apply":
            ok, msg = desktop_brand.apply_copy()
            return {"ok": ok, "message": msg}
        if action == "restore":
            ok, msg = desktop_brand.restore_copy()
            return {"ok": ok, "message": msg}
        st = desktop_brand.copy_status()
        return {"ok": True, "message": st.get("reason") or ("Patched" if st.get("patched") else "Unpatched")}

    def ssh_control(self, action: str, target: str = "", ssh_port: int = 22, local_port: int = 10880, key_path: str = "") -> dict:
        import deck_core_win as deck_core
        if action == "start":
            ok, msg = deck_core.start_ssh_tunnel(target, ssh_port=int(ssh_port or 22), local_port=int(local_port or 10880), identity_file=key_path)
            return {"ok": ok, "message": msg}
        if action == "stop":
            ok, msg = deck_core.stop_ssh_tunnel()
            return {"ok": ok, "message": msg}
        return {"ok": False, "message": f"Unknown SSH action: {action}"}

    def save_settings(
        self,
        auto_reconnect: bool = True,
        strict_proxy: bool = False,
        warp_scope: str = "tun",
        auto_renew: bool | None = None,
        renew_minutes: int | None = None,
        tor_auto_renew: bool | None = None,
        tor_renew_minutes: int | None = None,
    ) -> dict:
        import deck_core_win as deck_core
        if warp_scope not in ("tun", "isolated"):
            return {"ok": False, "message": f"Invalid WARP scope: {warp_scope}"}
        # Older callers still pass the Tor-only names; accept both.
        if auto_renew is None:
            auto_renew = tor_auto_renew
        if renew_minutes is None:
            renew_minutes = tor_renew_minutes
        updates: dict = {"auto_reconnect": bool(auto_reconnect), "strict_proxy": bool(strict_proxy)}
        if auto_renew is not None:
            updates["auto_renew"] = bool(auto_renew)
            updates["tor_auto_renew"] = bool(auto_renew)
        if renew_minutes is not None:
            mins = deck_core._clamp_renew_minutes(renew_minutes)
            updates["renew_minutes"] = mins
            updates["tor_renew_minutes"] = mins
        cfg = deck_core.save_config(updates)
        deck_core.sync_strict_flag(cfg)
        mode = str(cfg.get("active_tunnel") or deck_core.get_egress().get("mode", "warp"))
        current_scope = str(deck_core.get_egress().get("warp_scope", "tun"))
        if warp_scope != current_scope:
            if mode == "warp":
                ok, detail, egress = deck_core.set_egress(mode, warp_scope=warp_scope)
                if not ok:
                    return {
                        "ok": False,
                        "message": detail,
                        "config": deck_core.load_config(),
                        "egress": egress,
                    }
            else:
                # Xray/sing-box/Tor and the user-space WARP engine do not use
                # the system WARP route. Persist the scope for the next WARP
                # selection instead of re-applying a stopped tunnel.
                ok, detail = deck_core.save_warp_scope(warp_scope)
                if not ok:
                    return {
                        "ok": False,
                        "message": detail,
                        "config": deck_core.load_config(),
                        "egress": deck_core.get_egress(),
                    }
                egress = deck_core.get_egress()
        else:
            ok, egress = True, deck_core.get_egress()
        return {
            "ok": ok,
            "message": (
                f"Settings saved (auto_reconnect={bool(auto_reconnect)}, strict={bool(strict_proxy)}, "
                f"scope={warp_scope}, auto_renew={bool(cfg.get('auto_renew', True))}"
                f"@{int(cfg.get('renew_minutes', 15))}m)"
            ),
            "config": cfg,
            "egress": egress,
        }

    def list_apps(self) -> dict:
        import deck_core_win as deck_core
        return {"ok": True, "apps": deck_core.list_installed_apps()}

    def apps_overview(self) -> dict:
        import deck_core_win as deck_core
        data = deck_core.list_running_apps_and_proxy_stats()
        return {"ok": True, "apps": deck_core.list_installed_apps(), **data}

    def assign_app(self, app_path: str, extra_args: str = "", launch_now: bool = False) -> dict:
        import deck_core_win as deck_core
        ok, msg, assigned = deck_core.assign_app(app_path, extra_args=extra_args)
        if ok and launch_now:
            lok, lmsg = deck_core.launch_app_through_proxy(app_path, extra_args=extra_args)
            return {"ok": ok and lok, "message": f"{msg} {lmsg}", "assigned_apps": deck_core.list_running_apps_and_proxy_stats()["assigned_apps"]}
        return {"ok": ok, "message": msg, "assigned_apps": assigned}

    def unassign_app(self, app_path: str) -> dict:
        import deck_core_win as deck_core
        ok, msg, assigned = deck_core.unassign_app(app_path)
        return {"ok": ok, "message": msg, "assigned_apps": assigned}

    def launch_app(self, app_path: str, extra_args: str = "") -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.launch_app_through_proxy(app_path, extra_args=extra_args)
        return {"ok": ok, "message": msg}

    def relaunch_app(self, app_path: str, extra_args: str = "") -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.relaunch_app_through_proxy(app_path, extra_args=extra_args)
        return {"ok": ok, "message": msg}

    def opencode_profiles(self) -> dict:
        import deck_core_win as deck_core
        try:
            return {
                "ok": True,
                "profiles": deck_core.list_opencode_profiles_status(),
                "main_port": int(deck_core.load_config().get("proxy_port", deck_core.DECK_PROXY_PORT)),
            }
        except Exception as exc:
            return {"ok": False, "message": str(exc), "profiles": []}

    def add_opencode_profile(self, name: str = "", proxy: str = "") -> dict:
        import deck_core_win as deck_core
        ok, msg, _profiles = deck_core.add_opencode_profile(name=name, proxy=proxy)
        return {
            "ok": ok,
            "message": msg,
            "profiles": deck_core.list_opencode_profiles_status(),
        }

    def update_opencode_profile(self, profile_id: str, name: str = "", proxy: str = "") -> dict:
        import deck_core_win as deck_core
        ok, msg, _profiles = deck_core.update_opencode_profile(
            profile_id,
            name=name if name else None,
            proxy=proxy,
        )
        return {
            "ok": ok,
            "message": msg,
            "profiles": deck_core.list_opencode_profiles_status(),
        }

    def remove_opencode_profile(self, profile_id: str) -> dict:
        import deck_core_win as deck_core
        ok, msg, _profiles = deck_core.remove_opencode_profile(profile_id)
        return {
            "ok": ok,
            "message": msg,
            "profiles": deck_core.list_opencode_profiles_status(),
        }

    def launch_opencode_profile(self, profile_id: str = "default", relaunch: bool = False) -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.launch_opencode_profile(profile_id, relaunch=bool(relaunch))
        return {
            "ok": ok,
            "message": msg,
            "profiles": deck_core.list_opencode_profiles_status(),
        }

    def relaunch_opencode_profile(self, profile_id: str = "default") -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.relaunch_opencode_profile(profile_id)
        return {
            "ok": ok,
            "message": msg,
            "profiles": deck_core.list_opencode_profiles_status(),
        }

    def stop_opencode_profile(self, profile_id: str = "default") -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.stop_opencode_profile(profile_id)
        return {
            "ok": ok,
            "message": msg,
            "profiles": deck_core.list_opencode_profiles_status(),
        }

    def _app_profile_result(self, ok: bool, message: str) -> dict:
        payload = self.app_profiles()
        payload["ok"] = bool(ok)
        payload["message"] = message
        return payload

    def app_profiles(self) -> dict:
        import deck_app_profiles_win as app_profiles
        import deck_core_win as deck_core

        def safe(default, fn):
            try:
                return fn()
            except Exception:
                return default

        return {
            "ok": True,
            "message": "",
            "profiles": safe([], app_profiles.list_app_profiles_status),
            "legacy_opencode": safe([], deck_core.list_opencode_profiles_status),
            "routes": safe([], app_profiles.app_route_catalog),
            "apps": safe([], deck_core.list_installed_apps),
            "main_port": safe(
                deck_core.DECK_PROXY_PORT,
                lambda: int(
                    deck_core.load_config().get("proxy_port", deck_core.DECK_PROXY_PORT)
                ),
            ),
        }

    def add_app_profile(
        self,
        app_path: str = "",
        name: str = "",
        route: str = "primary",
        proxy: str = "",
    ) -> dict:
        import deck_app_profiles_win as app_profiles
        ok, msg, _profiles = app_profiles.add_app_profile(
            app_path=app_path, name=name, route=route or "primary", proxy=proxy
        )
        return self._app_profile_result(ok, msg)

    def update_app_profile(
        self,
        profile_id: str,
        name: str = "",
        route: str = "",
        proxy: str = "",
    ) -> dict:
        import deck_app_profiles_win as app_profiles
        ok, msg, _profiles = app_profiles.update_app_profile(
            profile_id,
            name=name if name else None,
            route=route or None,
            proxy=proxy,
        )
        return self._app_profile_result(ok, msg)

    def remove_app_profile(self, profile_id: str) -> dict:
        import deck_app_profiles_win as app_profiles
        ok, msg, _profiles = app_profiles.remove_app_profile(profile_id)
        return self._app_profile_result(ok, msg)

    def launch_app_profile(self, profile_id: str, relaunch: bool = False) -> dict:
        import deck_app_profiles_win as app_profiles
        ok, msg = app_profiles.launch_app_profile(profile_id, relaunch=bool(relaunch))
        return self._app_profile_result(ok, msg)

    def relaunch_app_profile(self, profile_id: str) -> dict:
        import deck_app_profiles_win as app_profiles
        ok, msg = app_profiles.relaunch_app_profile(profile_id)
        return self._app_profile_result(ok, msg)

    def stop_app_profile(self, profile_id: str) -> dict:
        import deck_app_profiles_win as app_profiles
        ok, msg = app_profiles.stop_app_profile(profile_id)
        return self._app_profile_result(ok, msg)

    def connect_opencode(self) -> dict:
        """Restart OpenCode with the selected TunnelDeck route."""
        import deck_core_win as deck_core
        from ouc_common import (
            find_opencode_cli,
            find_opencode_desktop,
            find_opencode_desktop_cli,
            opencode_command,
            run_hidden,
        )

        app_path = find_opencode_desktop()
        if not app_path:
            return {
                "ok": False,
                "message": "OpenCode Desktop was not found. Install it or choose its OpenCode.exe in the App Launcher.",
            }
        port = int(deck_core.load_config().get("proxy_port", deck_core.DECK_PROXY_PORT))
        if not deck_core.port_open(port):
            return {
                "ok": False,
                "message": (
                    f"TunnelDeck proxy :{port} is offline. Start the Keeper and confirm "
                    "the selected tunnel is running before restarting OpenCode."
                ),
            }
        wired, wire_msg = deck_core.wire_opencode_service_proxy(port)
        if not wired:
            return {"ok": False, "message": wire_msg}

        service_note = ""
        # Stop the old service before the app quits; relaunching through the
        # proxy lets the desktop spawn a fresh service with service.json env.
        cli_path = find_opencode_desktop_cli() or find_opencode_cli()
        if cli_path:
            try:
                result = run_hidden(
                    opencode_command(cli_path, ["service", "stop"]),
                    timeout=15.0,
                )
                if result.returncode == 0:
                    service_note = " OpenCode background service stopped."
                else:
                    detail = (result.stderr or result.stdout or "").strip()
                    service_note = (
                        " OpenCode service stop was not confirmed"
                        + (f": {detail}" if detail else ".")
                    )
            except Exception as exc:
                service_note = f" OpenCode service stop failed: {exc}"
        else:
            service_note = " OpenCode CLI service was not found; desktop proxy will still be applied."

        ok, msg = deck_core.relaunch_app_through_proxy(app_path)
        return {"ok": ok, "message": f"{msg} {wire_msg}{service_note}"}

    def stop_app(self, app_path: str) -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.stop_app(app_path)
        return {"ok": ok, "message": msg}

    def launch_all_assigned(self, relaunch: bool = False) -> dict:
        import deck_core_win as deck_core
        ok, msg, results = deck_core.launch_assigned_apps(relaunch=bool(relaunch))
        return {"ok": ok, "message": msg, "results": results}

    def launch_cli(self, command: str, workdir: str = "~") -> dict:
        import deck_core_win as deck_core
        ok, msg = deck_core.launch_cli_through_proxy(command, workdir=workdir)
        return {"ok": ok, "message": msg}

    def firewall_action(self, action: str) -> dict:
        import ouc_firewall
        if action == "install":
            ok, msg = ouc_firewall.install_killswitch()
        elif action == "remove":
            ok, msg = ouc_firewall.remove_killswitch()
        else:
            ok = ouc_firewall.is_killswitch_installed()
            return {"ok": ok, "message": "installed" if ok else "not installed"}
        return {"ok": ok, "message": msg}

    def network_snapshot(self) -> dict:
        from deck_network_win import snapshot
        return snapshot()

    def network_self_test(self) -> dict:
        from deck_network_win import loopback_test
        return loopback_test()

    def tunnel_status(self) -> dict:
        import deck_core_win as deck_core
        cfg = deck_core.load_config()
        port = int(cfg.get("proxy_port", deck_core.DECK_PROXY_PORT))
        return {
            "mode": cfg.get("active_tunnel") or deck_core.get_egress().get("mode", "warp"),
            "proxy_port": port,
            "proxy_listening": deck_core.port_open(port),
            "warp": deck_core.vpn_conflict_info(),
        }

    def diagnostics(self) -> dict:
        import doctor

        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                rc = doctor.main()
        except Exception as exc:
            return {"ok": False, "message": f"{exc}\n\n{buf.getvalue()}"}
        text = buf.getvalue().strip() or "(no output)"
        return {"ok": rc == 0, "message": text}

    def read_logs(self, kind: str = "keeper", tail_lines: int = 120) -> dict:
        import deck_core_win as deck_core
        import deck_tunnels_win as deck_tunnels
        log_map = {
            "keeper": deck_core.DECK_KEEPER_LOG,
            "ssh": deck_core.DECK_SSH_LOG,
            "proxy": deck_core.DECK_PROXY_LOG,
            "relay": deck_core.DECK_RELAY_LOG,
            "engines": deck_tunnels.ENGINE_LOG,
            "task_err": deck_core.DECK_LOGS_DIR / "task.err.log",
        }
        path = log_map.get(kind)
        if not path:
            return {"ok": False, "message": f"Unknown log: {kind}", "text": ""}
        if not path.is_file():
            return {"ok": True, "text": f"(No log yet at {path})"}
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            return {"ok": True, "text": "\n".join(lines[-int(tail_lines):]) or "(Empty log)"}
        except OSError as exc:
            return {"ok": False, "message": str(exc), "text": ""}


def _log_crash() -> None:
    try:
        import deck_core_win as deck_core
        deck_core.ensure_deck_dirs()
        with (deck_core.DECK_LOGS_DIR / "dashboard.log").open("a", encoding="utf-8") as fh:
            fh.write(time.strftime("[%Y-%m-%d %H:%M:%S] ") + traceback.format_exc() + "\n")
    except Exception:
        pass


def _fatal(message: str) -> None:
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, message, "TunnelDeck", 0x10)
    except Exception:
        print(message, file=sys.stderr)


def main() -> int:
    if "--keeper" in sys.argv[1:]:
        import deck_keeper_win
        return deck_keeper_win.main()

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Print local status and exit")
    args = parser.parse_args()
    if not allowed_host():
        print("Run on Windows as a standard user, with or without elevation.", file=sys.stderr)
        return 2
    api = DeckDashboardAPI()
    if args.check:
        import json
        print(json.dumps(api.deck_status(), indent=2, default=str))
        return 0
    try:
        import webview
        debug_port = os.environ.get("TUNNELDECK_DEBUG_PORT", "").strip()
        if debug_port.isdigit():
            webview.settings["REMOTE_DEBUGGING_PORT"] = int(debug_port)
        content = HTML.read_text(encoding="utf-8")
        webview.create_window(
            "TunnelDeck — Windows Tunnel & App Proxy",
            html=content,
            js_api=api,
            width=1120,
            height=780,
            min_size=(780, 560),
            text_select=True,
        )
        icon = _resource("src", "assets", "TunnelDeck.ico")
        start_kwargs: dict = {"debug": False}
        if icon.is_file():
            start_kwargs["icon"] = str(icon)
        try:
            webview.start(**start_kwargs)
        except TypeError:
            # Older pywebview releases do not accept an icon argument; the
            # executable's own icon is used in that case.
            webview.start(debug=False)
    except Exception as exc:
        _log_crash()
        _fatal(f"TunnelDeck error: {exc}\n\nSee {ROOT / 'src'}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
