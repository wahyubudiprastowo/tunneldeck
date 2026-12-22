"""Background tunnel & proxy keeper for TunnelDeck (Windows).

Hosts the per-app HTTP/CONNECT proxy on DECK_PROXY_PORT (41990) and monitors
the active tunnel (WARP, Tor, SSH -D, or Custom Proxy) with exponential backoff
reconnects only when the tunnel itself drops.
"""

from __future__ import annotations

import os
import signal
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import deck_app_profiles_win as deck_app_profiles
import deck_core_win as deck_core
import proxy_chain
import tor_manager
import zen_proxy
import zen_relay
from ouc_common import (
    RELAY_PORT,
    append_log,
    ensure_warp_mode,
    find_warp_cli,
    model_relay_wired,
    run_warp,
    warp_mode,
    warp_status,
)

_STOP = False
_BACKOFF_STEPS = (2.0, 4.0, 8.0, 16.0, 30.0)


_PROBE_STATE: dict[str, dict[str, float]] = {}
_PROBE_INTERVAL = 60.0
_PROBE_STRIKES = 2


def _hard_dead_hop(msg: str) -> bool:
    """A curl connection timeout through an open local SOCKS port = dead hop."""
    low = (msg or "").lower()
    return "timed out" in low or "error 28" in low or "(28)" in low


def _warp_engine_probe(deck_tunnels, mode: str, port: int) -> str:
    """Return a restart reason when a listening WARP engine is actually dead.

    The keeper only sees an open listener, and a stale WireGuard key keeps the
    listener open while every request through it stalls. Probe the hop itself.
    A hard connection timeout restarts at once; softer errors need two
    consecutive failures so a single blip does not bounce a healthy tunnel.
    """
    state = _PROBE_STATE.setdefault(mode, {"at": 0.0, "fails": 0.0})
    now = time.monotonic()
    if now - state["at"] < _PROBE_INTERVAL:
        return ""
    state["at"] = now
    ok, msg = deck_tunnels.warp_egress_ok(port)
    if ok:
        state["fails"] = 0
        return ""
    state["fails"] += 1
    append_log(
        deck_core.DECK_KEEPER_LOG,
        f"{mode} {msg} ({int(state['fails'])}/{_PROBE_STRIKES})",
    )
    if _hard_dead_hop(msg) or state["fails"] >= _PROBE_STRIKES:
        state["fails"] = 0
        return msg
    return ""
_LOCK_HANDLE = None


def _on_signal(signum, frame) -> None:
    global _STOP
    _STOP = True


def _write_heartbeat() -> None:
    try:
        deck_core.DECK_HEARTBEAT_FILE.write_text(str(int(time.time())), encoding="utf-8")
    except Exception:
        pass


def _sleep_interruptible(seconds: float) -> None:
    steps = max(1, int(seconds / 0.25))
    for _ in range(steps):
        if _STOP:
            break
        time.sleep(0.25)


def _reconcile_warp_scope() -> None:
    """Keep WARP's operation mode aligned with the configured routing scope.

    ``isolated`` needs WarpProxy on 127.0.0.1:40000 (MASQUE), while ``tun``
    needs full-tunnel mode. A crash or an external ``warp-cli`` call can leave
    the two out of step, which silently breaks the TunnelDeck proxy even though WARP
    reports "Connected".
    """
    egress = deck_core.get_egress()
    cfg = deck_core.load_config()
    mode = str(cfg.get("active_tunnel") or egress.get("mode", "warp")).strip().lower()
    if mode != "warp":
        return
    wb = find_warp_cli()
    if not wb:
        return
    if not cfg.get("auto_reconnect", True):
        connected, _, _ = warp_status(wb, force=True)
        if not connected:
            return  # the user left WARP off on purpose
    scope = str(egress.get("warp_scope", "tun") or "tun")
    if warp_mode(wb) == ("proxy" if scope == "isolated" else "warp"):
        return
    try:
        ensure_warp_mode(wb, scope)
        append_log(deck_core.DECK_KEEPER_LOG, f"WARP routing scope aligned to {scope}")
    except Exception as exc:
        append_log(deck_core.DECK_KEEPER_LOG, f"WARP scope {scope} could not be applied: {exc}")


def _ensure_tunnel_health(backoff_idx: int) -> int:
    app_cfg = deck_core.load_config()
    if deck_core.is_deck_mutex_held(deck_core.DECK_RENEW_MUTEX):
        # An IP renewal is restarting the active engine; let it finish instead
        # of racing it with a health-check restart.
        return backoff_idx
    deck_core.sync_strict_flag(app_cfg)
    if app_cfg.get("strict_proxy"):
        os.environ["OUC_STRICT_PROXY"] = "1"
    else:
        os.environ.pop("OUC_STRICT_PROXY", None)

    if not app_cfg.get("auto_reconnect", True):
        return 0

    egress = deck_core.get_egress()
    mode = str(app_cfg.get("active_tunnel") or egress.get("mode", "warp"))

    if mode == "warp":
        wb = find_warp_cli()
        if not wb:
            return backoff_idx
        ok, state, _detail = warp_status(wb, force=True)
        if ok:
            _reconcile_warp_scope()
            return 0
        delay = _BACKOFF_STEPS[min(backoff_idx, len(_BACKOFF_STEPS) - 1)]
        append_log(deck_core.DECK_KEEPER_LOG, f"WARP disconnected ({state}); reconnecting (backoff {delay:.0f}s)")
        run_warp(["connect"], warp_bin=wb, timeout=15.0)
        _sleep_interruptible(min(delay, 6.0))
        return min(backoff_idx + 1, len(_BACKOFF_STEPS) - 1)

    if mode == "tor":
        if tor_manager.tor_ready():
            return 0
        delay = _BACKOFF_STEPS[min(backoff_idx, len(_BACKOFF_STEPS) - 1)]
        append_log(deck_core.DECK_KEEPER_LOG, f"Tor SOCKS unavailable; starting Tor (backoff {delay:.0f}s)")
        br_mode = str(app_cfg.get("tor_bridge_mode", "direct"))
        if br_mode in ("snowflake", "obfs4"):
            import deck_tunnels_win as deck_tunnels
            deck_tunnels.configure_tor_bridge(br_mode, str(app_cfg.get("tor_bridge_lines", "")))
        else:
            tor_manager.start_portable_tor()
        _sleep_interruptible(min(delay, 6.0))
        return min(backoff_idx + 1, len(_BACKOFF_STEPS) - 1)

    if mode in ("warp_userspace", "xray", "singbox", "i2p"):
        import deck_tunnels_win as deck_tunnels
        port_map = {
            "warp_userspace": deck_tunnels.WARP_USERSPACE_PORT,
            "xray": deck_tunnels.XRAY_SOCKS_PORT,
            "singbox": deck_tunnels.SINGBOX_PROFILE_PORT,
            "i2p": deck_tunnels.I2PD_HTTP_PORT,
        }
        if mode == "singbox" and not str(app_cfg.get("singbox_config_path", "")).strip():
            if backoff_idx == 0:
                append_log(
                    deck_core.DECK_KEEPER_LOG,
                    "singbox selected but no profile path is configured; waiting for a profile",
                )
            return 0
        if deck_core.port_open(port_map[mode]):
            probe_needed = mode == "warp_userspace"
            if mode == "xray":
                probe_needed = not str(app_cfg.get("xray_config_path", "")).strip()
            elif mode == "singbox":
                probe_needed = deck_tunnels._is_builtin_warp_profile(
                    Path(str(app_cfg.get("singbox_config_path", "")))
                )
            if not probe_needed or not _warp_engine_probe(deck_tunnels, mode, port_map[mode]):
                return 0
        delay = _BACKOFF_STEPS[min(backoff_idx, len(_BACKOFF_STEPS) - 1)]
        append_log(deck_core.DECK_KEEPER_LOG, f"{mode} down; restarting (backoff {delay:.0f}s)")
        if mode == "warp_userspace":
            ok_r, msg_r = deck_tunnels.start_warp_userspace()
        elif mode == "xray":
            xray_path = str(app_cfg.get("xray_config_path", ""))
            # A custom config owns its credentials; only the built-in WARP
            # config can be recovered by rotating the wgcf registration.
            ok_r, msg_r = deck_tunnels.start_xray(
                xray_path, rotate_key=not xray_path.strip()
            )
        elif mode == "singbox":
            ok_r, msg_r = deck_tunnels.start_singbox_profile(
                str(app_cfg.get("singbox_config_path", ""))
            )
        else:
            ok_r, msg_r = deck_tunnels.start_i2pd()
        if not ok_r:
            append_log(deck_core.DECK_KEEPER_LOG, f"{mode} start failed: {msg_r}")
        _sleep_interruptible(min(delay, 6.0))
        return min(backoff_idx + 1, len(_BACKOFF_STEPS) - 1)

    if mode == "ssh":
        local_port = int(app_cfg.get("ssh_local_port", deck_core.DECK_SSH_DEFAULT_PORT))
        if deck_core.port_open(local_port):
            return 0
        target = str(app_cfg.get("ssh_target", "")).strip()
        if not target:
            return backoff_idx
        delay = _BACKOFF_STEPS[min(backoff_idx, len(_BACKOFF_STEPS) - 1)]
        append_log(deck_core.DECK_KEEPER_LOG, f"SSH -D tunnel down; reconnecting to {target} (backoff {delay:.0f}s)")
        deck_core.start_ssh_tunnel(
            target,
            ssh_port=int(app_cfg.get("ssh_port", 22)),
            local_port=local_port,
            identity_file=str(app_cfg.get("ssh_key", "")),
        )
        _sleep_interruptible(min(delay, 6.0))
        return min(backoff_idx + 1, len(_BACKOFF_STEPS) - 1)

    return 0


def _maybe_renew_ip(last_anchor: float) -> float:
    """Renew the active tunnel exit on the configured interval (all modes).

    Tor uses the seamless ControlPort signal; WARP user-space engines restart
    with a fresh wgcf identity; WARP tun rotates its registration. Modes without
    a rotatable exit (SSH, I2P, single custom proxy) report unsupported and are
    skipped without touching the tunnel.
    """
    app_cfg = deck_core.load_config()
    egress = deck_core.get_egress()
    mode = str(app_cfg.get("active_tunnel") or egress.get("mode", "warp")).strip().lower()
    if not deck_core.auto_renew_enabled(app_cfg):
        return 0.0
    supported, _note = deck_core.renewal_support(mode, app_cfg)
    if not supported:
        return 0.0

    interval_sec = float(deck_core.renew_interval_seconds(app_cfg))
    now = time.time()
    state = deck_core.get_renew_status()
    saved_ts = float(state.get("last_renew_ts", 0.0) or 0.0)
    last_mode = str(state.get("last_mode", "") or "")
    if last_mode and last_mode != mode:
        # The active tunnel changed since the last renewal: start a fresh
        # schedule so this mode's countdown and first rotation line up.
        last_anchor = 0.0
    if (
        last_mode == mode
        and saved_ts > 0.0
        and str(state.get("last_status", "")) in ("ok", "armed")
        and (now - saved_ts) < interval_sec
    ):
        return saved_ts

    if last_anchor <= 0.0:
        if (
            last_mode == mode
            and saved_ts > 0.0
            and str(state.get("last_status", "")) in ("ok", "armed")
        ):
            # Resume after a keeper restart/reboot: hand the persisted anchor
            # back so an overdue renewal fires on the next tick instead of
            # re-arming and waiting another full interval.
            return saved_ts
        deck_core._save_renew_state(
            mode, now, "armed", f"Auto IP renewal armed (every {int(interval_sec // 60)}m)"
        )
        append_log(
            deck_core.DECK_KEEPER_LOG,
            f"Auto IP renewal armed for {mode} every {int(interval_sec // 60)}m",
        )
        return now

    if (now - last_anchor) < interval_sec:
        return last_anchor

    ok, msg = deck_core.renew_ip_now("auto")
    append_log(deck_core.DECK_KEEPER_LOG, f"{mode} auto IP renewal: {msg}")
    if ok:
        return time.time()
    # Retry in 60s on a transient failure without hammering every tick.
    return time.time() - interval_sec + 60.0


def _close_profile_listener(entry: dict) -> None:
    srv = entry.get("server") if isinstance(entry, dict) else entry
    if srv is None:
        return
    try:
        srv.shutdown()
    except Exception:
        pass
    try:
        srv.server_close()
    except Exception:
        pass


def _reconcile_opencode_profile_listeners(state: dict[str, dict]) -> None:
    """Keep one fixed-route proxy listener per OpenCode instance in sync.

    Every OpenCode profile that names its own upstream proxy gets a dedicated
    local listener on the profile's port. The listener route is pinned to that
    profile's config, so two OpenCode instances can run at once through two
    different exits without touching the primary proxy's shared pool index.
    Profiles without a custom proxy use the primary listener and need no entry.
    """
    try:
        profiles = deck_core.get_opencode_profiles()
    except Exception as exc:
        append_log(deck_core.DECK_KEEPER_LOG, f"OpenCode profiles reload failed: {exc}")
        return

    desired: dict[str, dict] = {}
    for profile in profiles:
        pid = str(profile.get("id") or "default")
        raw_proxy = str(profile.get("proxy") or "").strip()
        if not raw_proxy:
            continue
        port = int(profile.get("port") or 0)
        if port <= 0:
            continue
        try:
            egress, route_label = deck_core.opencode_profile_egress(profile)
        except Exception as exc:
            append_log(deck_core.DECK_KEEPER_LOG, f"OpenCode profile {pid} route invalid: {exc}")
            continue
        if not egress:
            continue
        desired[pid] = {
            "profile": profile,
            "port": port,
            "egress": egress,
            "fingerprint": deck_core.opencode_profile_fingerprint(profile),
            "route": route_label,
        }

    # Stop listeners whose profile was removed, switched back to the primary
    # route, or whose upstream/port changed.
    for pid in list(state.keys()):
        current = state.get(pid) or {}
        want = desired.get(pid)
        if want is None:
            _close_profile_listener(current)
            state.pop(pid, None)
            append_log(deck_core.DECK_KEEPER_LOG, f"OpenCode profile {pid} listener stopped")
            continue
        if (
            str(current.get("fingerprint") or "") != want["fingerprint"]
            or int(current.get("port") or 0) != want["port"]
            or (current.get("server") is None)
        ):
            _close_profile_listener(current)
            state.pop(pid, None)
            append_log(
                deck_core.DECK_KEEPER_LOG,
                f"OpenCode profile {pid} listener restarting on :{want['port']} -> {want['route']}",
            )

    for pid, want in desired.items():
        if pid in state:
            profile = want["profile"]
            entry = state[pid]
            if not deck_core.port_open(want["port"]):
                # The listener vanished (or was never bound); rebuild it below.
                _close_profile_listener(entry)
                state.pop(pid, None)
                entry = None
            if entry is not None:
                published = deck_core.read_opencode_profile_proxy_state(profile)
                if (
                    str(published.get("fingerprint") or "") != want["fingerprint"]
                    or int(published.get("port") or 0) != int(entry.get("port") or 0)
                    or int(published.get("pid") or 0) != os.getpid()
                ):
                    try:
                        deck_core.write_opencode_profile_proxy_state(
                            profile,
                            want["fingerprint"],
                            int(entry.get("port") or want["port"]),
                            want["route"],
                        )
                    except Exception:
                        pass
                continue
        try:
            srv, bound_port, _edge = zen_proxy.start_proxy_server(
                want["port"],
                egress=want["egress"],
            )
        except Exception as exc:
            append_log(
                deck_core.DECK_KEEPER_LOG,
                f"OpenCode profile {pid} proxy :{want['port']} bind skipped: {exc}",
            )
            continue
        state[pid] = {
            "server": srv,
            "fingerprint": want["fingerprint"],
            "port": int(bound_port),
            "route": want["route"],
        }
        try:
            deck_core.write_opencode_profile_proxy_state(
                want["profile"],
                want["fingerprint"],
                int(bound_port),
                want["route"],
            )
        except Exception:
            pass
        append_log(
            deck_core.DECK_KEEPER_LOG,
            f"OpenCode profile {pid} proxy listening on 127.0.0.1:{bound_port} -> {want['route']}",
        )


def _reconcile_app_profile_listeners(state: dict[str, dict]) -> None:
    """Keep one fixed-route proxy listener per generic app instance in sync.

    Each configured app profile with a non-primary route gets a dedicated
    local listener pinned to that route, so two instances of any app can run
    side by side through different exits without touching the shared primary
    proxy pool.
    """
    try:
        profiles = deck_app_profiles.get_app_profiles()
    except Exception as exc:
        append_log(deck_core.DECK_KEEPER_LOG, f"App profiles reload failed: {exc}")
        return
    cfg = deck_core.load_config()
    try:
        catalog = deck_app_profiles.app_route_catalog(cfg)
    except Exception as exc:
        append_log(deck_core.DECK_KEEPER_LOG, f"App route catalog failed: {exc}")
        return

    desired: dict[str, dict] = {}
    for profile in profiles:
        pid = str(profile.get("id") or "")
        if not pid:
            continue
        try:
            info = deck_app_profiles.app_profile_route_info(profile, cfg, catalog)
        except Exception as exc:
            append_log(deck_core.DECK_KEEPER_LOG, f"App profile {pid} route invalid: {exc}")
            continue
        if info.get("error") or not info.get("dedicated"):
            continue
        egress = info.get("egress")
        port = int(profile.get("port") or 0)
        if not egress or port <= 0:
            continue
        want = {
            "profile": profile,
            "port": port,
            "egress": egress,
            "fingerprint": deck_app_profiles.app_profile_fingerprint(profile),
            "route": str(info.get("label") or info.get("key") or "route"),
        }
        # A listener port already owned by one instance is never shared with a
        # second instance; skip rather than cross-wiring two apps.
        if any(item["port"] == port for item in desired.values()):
            append_log(
                deck_core.DECK_KEEPER_LOG,
                f"App profile {pid} skipped: listener port :{port} already assigned",
            )
            continue
        desired[pid] = want

    # Stop listeners whose profile was removed, switched back to the primary
    # route, or whose port/route changed.
    for pid in list(state.keys()):
        current = state.get(pid) or {}
        want = desired.get(pid)
        if want is None:
            _close_profile_listener(current)
            state.pop(pid, None)
            append_log(deck_core.DECK_KEEPER_LOG, f"App profile {pid} listener stopped")
            continue
        if (
            str(current.get("fingerprint") or "") != want["fingerprint"]
            or int(current.get("port") or 0) != want["port"]
            or (current.get("server") is None)
        ):
            _close_profile_listener(current)
            state.pop(pid, None)
            append_log(
                deck_core.DECK_KEEPER_LOG,
                f"App profile {pid} listener restarting on :{want['port']} -> {want['route']}",
            )

    for pid, want in desired.items():
        if pid in state:
            profile = want["profile"]
            entry = state[pid]
            if not deck_core.port_open(want["port"]):
                _close_profile_listener(entry)
                state.pop(pid, None)
                entry = None
            if entry is not None:
                published = deck_app_profiles.read_app_profile_proxy_state(profile)
                if (
                    str(published.get("fingerprint") or "") != want["fingerprint"]
                    or int(published.get("port") or 0) != int(entry.get("port") or 0)
                    or int(published.get("pid") or 0) != os.getpid()
                ):
                    try:
                        deck_app_profiles.write_app_profile_proxy_state(
                            profile,
                            want["fingerprint"],
                            int(entry.get("port") or want["port"]),
                            want["route"],
                        )
                    except Exception:
                        pass
                continue
        try:
            srv, bound_port, _edge = zen_proxy.start_proxy_server(
                want["port"],
                egress=want["egress"],
            )
        except Exception as exc:
            append_log(
                deck_core.DECK_KEEPER_LOG,
                f"App profile {pid} proxy :{want['port']} bind skipped: {exc}",
            )
            continue
        state[pid] = {
            "server": srv,
            "fingerprint": want["fingerprint"],
            "port": int(bound_port),
            "route": want["route"],
        }
        try:
            deck_app_profiles.write_app_profile_proxy_state(
                want["profile"],
                want["fingerprint"],
                int(bound_port),
                want["route"],
            )
        except Exception:
            pass
        append_log(
            deck_core.DECK_KEEPER_LOG,
            f"App profile {pid} proxy listening on 127.0.0.1:{bound_port} -> {want['route']}",
        )


def main() -> int:
    global _LOCK_HANDLE
    deck_core.ensure_deck_dirs()
    for _ in range(8):
        _LOCK_HANDLE = deck_core.acquire_deck_mutex(deck_core.DECK_KEEPER_MUTEX)
        if _LOCK_HANDLE is not None:
            break
        time.sleep(0.4)
    if _LOCK_HANDLE is None:
        append_log(deck_core.DECK_KEEPER_LOG, "another deck_keeper instance holds the lock; exiting")
        return 1

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    proxy_chain.EGRESS_CONFIG_FILE = deck_core.DECK_EGRESS_FILE
    zen_proxy.PROXY_LOG_FILE = deck_core.DECK_PROXY_LOG
    zen_relay.RELAY_LOG_FILE = deck_core.DECK_RELAY_LOG
    zen_relay.WALL_FILE = deck_core.DECK_DIR / "relay_wall.json"
    cfg = deck_core.load_config()
    deck_core.sync_strict_flag(cfg)
    if cfg.get("strict_proxy"):
        os.environ["OUC_STRICT_PROXY"] = "1"
    else:
        os.environ.pop("OUC_STRICT_PROXY", None)
    port = int(cfg.get("proxy_port", deck_core.DECK_PROXY_PORT))
    _reconcile_warp_scope()

    srv = None
    relay_srv = None
    profile_listeners: dict[str, dict] = {}
    app_profile_listeners: dict[str, dict] = {}
    if model_relay_wired() and not deck_core.port_open(RELAY_PORT):
        try:
            relay_srv, rport = zen_relay.start_relay_server(RELAY_PORT)
            append_log(deck_core.DECK_KEEPER_LOG, f"model relay listening on 127.0.0.1:{rport}")
        except Exception as exc:
            append_log(deck_core.DECK_KEEPER_LOG, f"model relay bind skipped: {exc}")

    try:
        srv, bound_port, edge = zen_proxy.start_proxy_server(port)
        append_log(deck_core.DECK_KEEPER_LOG, f"deck_keeper started: proxy listening on 127.0.0.1:{bound_port} (edge={edge})")
    except Exception as exc:
        append_log(deck_core.DECK_KEEPER_LOG, f"failed to bind proxy on 127.0.0.1:{port}: {exc}")

    _reconcile_opencode_profile_listeners(profile_listeners)
    _reconcile_app_profile_listeners(app_profile_listeners)

    backoff_idx = 0
    renew_anchor = 0.0
    while not _STOP:
        _write_heartbeat()
        try:
            if srv is None and not deck_core.port_open(port):
                srv, bound_port, edge = zen_proxy.start_proxy_server(port)
                append_log(deck_core.DECK_KEEPER_LOG, f"proxy rebound on 127.0.0.1:{bound_port}")
            if relay_srv is None and model_relay_wired() and not deck_core.port_open(RELAY_PORT):
                relay_srv, rport = zen_relay.start_relay_server(RELAY_PORT)
                append_log(deck_core.DECK_KEEPER_LOG, f"model relay listening on 127.0.0.1:{rport}")
            backoff_idx = _ensure_tunnel_health(backoff_idx)
            renew_anchor = _maybe_renew_ip(renew_anchor)
        except Exception as exc:
            append_log(deck_core.DECK_KEEPER_LOG, f"keeper tick error: {exc}")
        for _ in range(10):
            if _STOP:
                break
            try:
                _reconcile_opencode_profile_listeners(profile_listeners)
            except Exception as exc:
                append_log(deck_core.DECK_KEEPER_LOG, f"OpenCode profile reconcile error: {exc}")
            try:
                _reconcile_app_profile_listeners(app_profile_listeners)
            except Exception as exc:
                append_log(deck_core.DECK_KEEPER_LOG, f"App profile reconcile error: {exc}")
            time.sleep(1.0)

    for s in (srv, relay_srv):
        if s is not None:
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass
    for entry in list(profile_listeners.values()):
        _close_profile_listener(entry)
    profile_listeners.clear()
    for entry in list(app_profile_listeners.values()):
        _close_profile_listener(entry)
    app_profile_listeners.clear()
    append_log(deck_core.DECK_KEEPER_LOG, "deck_keeper stopped cleanly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
