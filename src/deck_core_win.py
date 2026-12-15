"""Core platform & tunnel adapter for TunnelDeck (Windows).

Mirrors ``deck_core`` on macOS: stable tunnel management (WARP, Tor, SSH -D,
Custom Proxy), per-application proxy launching, and host diagnostics.  The
cross-platform work is delegated to the shared TunnelDeck modules, so the
Windows build keeps the same behaviour as the rest of the product.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import ouc_firewall
import proxy_chain
import tor_manager
from ouc_common import (
    CREATE_NO_WINDOW,
    DEST_DIR,
    acquire_mutex,
    append_log,
    ensure_warp_mode,
    find_opencode_cli,
    find_opencode_desktop,
    find_warp_cli,
    get_warp_local_v6,
    is_mutex_held,
    release_mutex,
    run_hidden,
    run_warp,
    warp_mode,
    warp_status,
)

DECK_DIR = DEST_DIR / "tunneldeck"
DECK_LOGS_DIR = DECK_DIR / "logs"
DECK_LOCKS_DIR = DECK_DIR / "locks"
DECK_CONFIG_FILE = DECK_DIR / "config.json"
DECK_EGRESS_FILE = DECK_DIR / "egress_mode.json"
DECK_PROXY_INDEX_FILE = DECK_DIR / "custom_proxy_index.txt"
DECK_HEARTBEAT_FILE = DECK_DIR / "keeper_heartbeat.txt"
DECK_KEEPER_LOG = DECK_LOGS_DIR / "keeper.log"
DECK_PROXY_LOG = DECK_LOGS_DIR / "proxy.log"
DECK_RELAY_LOG = DECK_LOGS_DIR / "relay.log"
DECK_SSH_LOG = DECK_LOGS_DIR / "ssh_tunnel.log"
DECK_SSH_PID_FILE = DECK_DIR / "ssh_tunnel.pid"
DECK_WATCHDOG_LOG = DECK_LOGS_DIR / "watchdog.log"
DECK_APPS_CACHE = DECK_DIR / "apps_cache.json"
DECK_RENEW_FILE = DECK_DIR / "renew_state.json"
# Legacy state file kept so an in-place upgrade keeps its last-renewal time.
DECK_TOR_RENEW_FILE = DECK_DIR / "tor_renew_state.json"

DECK_PROXY_PORT = int(os.environ.get("TUNNELDECK_PORT", "41990"))
DECK_SSH_DEFAULT_PORT = 10880
DECK_KEEPER_MUTEX = "TunnelDeckKeeper"
DECK_RENEW_MUTEX = "TunnelDeckRenew"
DECK_CONFIG_MUTEX = "TunnelDeckConfig"

# Keep the TunnelDeck egress config isolated from the legacy TunnelDeck install.
proxy_chain.EGRESS_CONFIG_FILE = DECK_EGRESS_FILE
proxy_chain.PROXY_INDEX_FILE = DECK_PROXY_INDEX_FILE


def ensure_deck_dirs() -> None:
    for d in (DECK_DIR, DECK_LOGS_DIR, DECK_LOCKS_DIR):
        d.mkdir(parents=True, exist_ok=True)


def acquire_deck_mutex(name: str = DECK_KEEPER_MUTEX) -> int | None:
    """Acquire the named keeper mutex (Windows CreateMutexW)."""
    if not name.isalnum():
        raise ValueError("invalid mutex name")
    ensure_deck_dirs()
    return acquire_mutex(name)


def is_deck_mutex_held(name: str = DECK_KEEPER_MUTEX) -> bool:
    return is_mutex_held(name)


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def custom_proxy_reachable(raw_proxy: str) -> bool:
    entries = [x for x in re.split(r"[,;\s\n\r]+", (raw_proxy or "").strip()) if x]
    for item in entries:
        spec = proxy_chain._parse_proxy_entry(item)
        if spec and port_open(int(spec["port"]), str(spec["host"]), timeout=0.35):
            return True
    return False


# --------------------------------------------------------------------------- config


def _clamp_renew_minutes(value: Any, default: int = 15) -> int:
    """Keep the auto-renew interval sane even if config is hand-edited."""
    try:
        minutes = int(float(value))
    except (TypeError, ValueError):
        return default
    return max(1, min(1440, minutes))


def load_config() -> dict[str, Any]:
    ensure_deck_dirs()
    defaults: dict[str, Any] = {
        "proxy_port": DECK_PROXY_PORT,
        "ssh_target": "",
        "ssh_port": 22,
        "ssh_local_port": DECK_SSH_DEFAULT_PORT,
        "ssh_key": "",
        "auto_reconnect": True,
        "strict_proxy": False,
        "custom_proxy": "127.0.0.1:10808",
        "custom_type": "socks5",
        "auto_renew": True,
        "renew_minutes": 15,
        "tor_auto_renew": True,
        "tor_renew_minutes": 15,
        "tor_bridge_mode": "direct",
        "tor_bridge_lines": "",
        "xray_config_path": "",
        "singbox_config_path": "",
        "assigned_apps": [],
    }
    if DECK_CONFIG_FILE.is_file():
        try:
            raw = json.loads(DECK_CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                # Migrate the old Tor-only names once, then keep both views in
                # sync so older helpers and the macOS UI keep working.
                if "auto_renew" not in raw and "tor_auto_renew" in raw:
                    raw["auto_renew"] = bool(raw["tor_auto_renew"])
                if "renew_minutes" not in raw and "tor_renew_minutes" in raw:
                    raw["renew_minutes"] = _clamp_renew_minutes(raw.get("tor_renew_minutes", 15))
                defaults.update(raw)
        except Exception:
            pass
    defaults["tor_auto_renew"] = bool(defaults.get("auto_renew", True))
    defaults["renew_minutes"] = _clamp_renew_minutes(defaults.get("renew_minutes", 15))
    defaults["tor_renew_minutes"] = defaults["renew_minutes"]
    return defaults


def _atomic_write_text(path: Path, text: str) -> None:
    """Write a state file atomically so the GUI and keeper never read half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    for attempt in range(5):
        try:
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, path)
            return
        except OSError:
            if attempt >= 4:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            time.sleep(0.05 * (attempt + 1))


def save_config(updates: dict[str, Any]) -> dict[str, Any]:
    # Serialise the read-modify-write across processes so a GUI settings save and
    # a concurrent keeper/engine update cannot clobber each other.
    guard = None
    for _ in range(20):
        guard = acquire_mutex(DECK_CONFIG_MUTEX)
        if guard is not None:
            break
        time.sleep(0.05)
    try:
        cfg = load_config()
        cfg.update(updates)
        if "auto_renew" in updates:
            cfg["tor_auto_renew"] = bool(updates["auto_renew"])
        elif "tor_auto_renew" in updates:
            cfg["auto_renew"] = bool(updates["tor_auto_renew"])
        if "renew_minutes" in updates:
            cfg["renew_minutes"] = _clamp_renew_minutes(updates["renew_minutes"])
            cfg["tor_renew_minutes"] = cfg["renew_minutes"]
        elif "tor_renew_minutes" in updates:
            cfg["renew_minutes"] = _clamp_renew_minutes(updates["tor_renew_minutes"])
            cfg["tor_renew_minutes"] = cfg["renew_minutes"]
        ensure_deck_dirs()
        _atomic_write_text(DECK_CONFIG_FILE, json.dumps(cfg, indent=2))
        return cfg
    finally:
        release_mutex(guard)


def get_egress() -> dict[str, Any]:
    proxy_chain.EGRESS_CONFIG_FILE = DECK_EGRESS_FILE
    proxy_chain.PROXY_INDEX_FILE = DECK_PROXY_INDEX_FILE
    return proxy_chain.get_egress_config()


def sync_strict_flag(cfg: dict[str, Any] | None = None) -> None:
    """Mirror TunnelDeck's strict setting into the legacy lane flag.

    ``proxy_chain.strict_proxy()`` and the shared proxy server honour the
    legacy ``lane/strict_proxy.flag``. Without this mirror, an in-place upgrade
    could leave strict mode stuck on (or invisible to the GUI) even though the
    TunnelDeck setting says otherwise.
    """
    source = cfg if cfg is not None else load_config()
    flag = proxy_chain.LANE_DIR / "strict_proxy.flag"
    try:
        if bool(source.get("strict_proxy")):
            flag.parent.mkdir(parents=True, exist_ok=True)
            flag.write_text("1", encoding="utf-8")
        else:
            flag.unlink(missing_ok=True)
    except OSError:
        pass


def set_egress(mode: str, custom_proxy: str = "", warp_scope: str | None = None) -> tuple[bool, str, dict[str, Any]]:
    proxy_chain.EGRESS_CONFIG_FILE = DECK_EGRESS_FILE
    proxy_chain.PROXY_INDEX_FILE = DECK_PROXY_INDEX_FILE
    import deck_tunnels_win as deck_tunnels
    if mode not in ("warp", "tor", "ssh", "custom", "warp_userspace", "xray", "singbox", "i2p"):
        return False, f"Unsupported tunnel mode: {mode}", get_egress()

    app_cfg = load_config()
    previous_mode = str(app_cfg.get("active_tunnel") or "").strip().lower()
    previous = get_egress()
    effective_mode = "custom" if mode in ("ssh", "warp_userspace", "xray", "singbox", "i2p") else mode
    chosen_proxy = app_cfg.get("custom_proxy", "127.0.0.1:10808")
    chosen_type = app_cfg.get("custom_type", "socks5")

    if mode == "ssh":
        local_port = int(app_cfg.get("ssh_local_port", DECK_SSH_DEFAULT_PORT))
        chosen_proxy = f"socks5://127.0.0.1:{local_port}"
        chosen_type = "socks5"
    elif mode == "warp_userspace":
        chosen_proxy = f"socks5://127.0.0.1:{deck_tunnels.WARP_USERSPACE_PORT}"
        chosen_type = "socks5"
    elif mode == "xray":
        chosen_proxy = f"socks5://127.0.0.1:{deck_tunnels.XRAY_SOCKS_PORT}"
        chosen_type = "socks5"
    elif mode == "singbox":
        if not port_open(deck_tunnels.SINGBOX_PROFILE_PORT):
            return (
                False,
                f"sing-box profile is not running on 127.0.0.1:{deck_tunnels.SINGBOX_PROFILE_PORT}; start a profile first.",
                get_egress(),
            )
        chosen_proxy = f"socks5://127.0.0.1:{deck_tunnels.SINGBOX_PROFILE_PORT}"
        chosen_type = "socks5"
    elif mode == "i2p":
        chosen_proxy = f"http://127.0.0.1:{deck_tunnels.I2PD_HTTP_PORT}"
        chosen_type = "http"
    elif mode == "custom":
        raw = custom_proxy.strip() or str(app_cfg.get("custom_proxy", ""))
        entries = [x for x in re.split(r"[,;\s\n\r]+", raw) if x]
        parsed = [proxy_chain._parse_proxy_entry(x) for x in entries]
        specs = [s for s in parsed if s is not None]
        if not specs or len(specs) != len(entries):
            return False, "Invalid custom proxy format (example: socks5://127.0.0.1:1080 or http://host:port)", get_egress()
        chosen_proxy = raw
        chosen_type = specs[0].get("type", "socks5")
        save_config({"custom_proxy": chosen_proxy, "custom_type": chosen_type})
    # active_tunnel is committed only after the new route is actually applied.

    scope = warp_scope or get_egress().get("warp_scope") or proxy_chain.get_default_warp_scope()
    if mode == "warp" and scope == "isolated" and not find_warp_cli():
        return (
            False,
            "App-only (isolated) WARP scope needs the Cloudflare WARP client. "
            "Install WARP or choose the full-tunnel scope.",
            get_egress(),
        )
    egress = proxy_chain.set_egress_config(
        effective_mode,  # type: ignore[arg-type]
        custom_proxy=chosen_proxy,
        custom_type=chosen_type,
        warp_scope=scope,
    )
    if mode == "warp":
        wb = find_warp_cli()
        if wb:
            try:
                ensure_warp_mode(wb, scope)
            except Exception as exc:
                # The scope did not take effect. Put the last working route
                # back so apps that already point at the proxy keep working.
                proxy_chain.set_egress_config(
                    str(previous.get("mode", "warp")),
                    custom_proxy=str(previous.get("custom_proxy", "") or ""),
                    custom_type=str(previous.get("custom_type", "socks5") or "socks5"),
                    warp_scope=str(previous.get("warp_scope", "tun") or "tun"),
                )
                return False, f"WARP routing scope could not be applied: {exc}", get_egress()
    save_config({"active_tunnel": mode})
    if mode != previous_mode:
        # A mode switch starts a fresh renewal schedule. Without this, a stale
        # anchor from the previous mode can trigger an immediate rotation right
        # after the user selects a tunnel.
        interval = max(1, int(renew_interval_seconds() // 60))
        _save_renew_state(mode, time.time(), "armed", f"Auto IP renewal armed (every {interval}m)")
    egress["display_mode"] = mode
    return True, f"Tunnel mode set to {mode.upper()}", egress


def save_warp_scope(scope: str) -> tuple[bool, str]:
    """Persist the WARP scope without re-applying a non-WARP tunnel.

    Settings must stay saveable while Xray/sing-box/Tor is the active route and
    its engine is stopped; the scope is only applied when WARP is selected.
    """
    if scope not in ("tun", "isolated"):
        return False, f"Invalid WARP scope: {scope}"
    current = get_egress()
    proxy_chain.set_egress_config(
        str(current.get("mode", "warp")),  # type: ignore[arg-type]
        custom_proxy=str(current.get("custom_proxy", "") or ""),
        custom_type=str(current.get("custom_type", "socks5") or "socks5"),
        warp_scope=scope,
    )
    return True, f"WARP scope saved as {scope}"


def routing_scope_summary(mode: str, warp_scope: str) -> dict[str, str]:
    """Explain clearly whether routing is per-app or across the local PC."""
    fw_on = ouc_firewall.is_killswitch_installed()
    if fw_on:
        _, fw_detail = ouc_firewall.killswitch_status_detail()
        if "stale rule" in fw_detail.lower():
            return {
                "scope": "per-app only (stale firewall rule)",
                "detail": (
                    f"Per-app only: OpenCode (Relay :41988) and apps/CLI launched via TunnelDeck (:{DECK_PROXY_PORT}) "
                    f"use the {mode.upper()} tunnel IP; the rest of the PC stays direct. Note: the leak-guard rule "
                    f"targets an opencode-cli.exe that no longer exists, so it protects nothing "
                    f"(reinstall or remove the kill-switch)."
                ),
            }
        return {
            "scope": "per-app only (OpenCode CLI firewalled)",
            "detail": (
                "Per-app only: the Windows Firewall kill-switch blocks direct outbound traffic for the OpenCode CLI "
                f"only, so that app must use the TunnelDeck proxy :{DECK_PROXY_PORT}. Other apps and the rest of "
                "the PC keep their normal connection."
            ),
        }
    if mode == "warp" and warp_scope == "tun":
        return {
            "scope": "host-wide (WARP VPN) + per-app proxy",
            "detail": (
                "Host-wide (Entire Local PC): Cloudflare WARP in TUN mode routes all internet traffic of "
                "your PC through WARP and may conflict with other local/office VPNs; Launchers also pass "
                "proxy :41990."
            ),
        }
    return {
        "scope": "per-app only",
        "detail": (
            f"Per-app only: OpenCode (Relay :41988) and apps/CLI launched via TunnelDeck (:{DECK_PROXY_PORT}) "
            f"use the {mode.upper()} tunnel IP. Your PC (and any local/office VPN) keeps its normal connection."
        ),
    }


# --------------------------------------------------------------------------- Auto IP Renewal (all tunnels)


def auto_renew_enabled(cfg: dict[str, Any] | None = None) -> bool:
    source = cfg if cfg is not None else load_config()
    if "auto_renew" in source:
        return bool(source.get("auto_renew"))
    return bool(source.get("tor_auto_renew", True))


def renew_interval_seconds(cfg: dict[str, Any] | None = None) -> int:
    source = cfg if cfg is not None else load_config()
    minutes = source.get("renew_minutes", source.get("tor_renew_minutes", 15))
    return _clamp_renew_minutes(minutes) * 60


def renewal_support(mode: str, cfg: dict[str, Any] | None = None) -> tuple[bool, str]:
    """Tell the UI and keeper whether this tunnel can produce a fresh exit IP."""
    source = cfg if cfg is not None else load_config()
    mode = (mode or "warp").strip().lower()
    if mode == "warp":
        if not find_warp_cli():
            return False, "Cloudflare WARP client (warp-cli) not found; install WARP to rotate its IP."
        return True, "Rotates the Cloudflare WARP registration for a fresh /64 (brief reconnect)."
    if mode == "tor":
        return True, "Sends SIGNAL NEWNYM; existing Tor connections stay alive."
    if mode == "warp_userspace":
        import deck_tunnels_win as deck_tunnels
        if not deck_tunnels._find_bin("sing-box") or not deck_tunnels._find_bin("wgcf"):
            return False, "sing-box/wgcf not installed; install the WARP user-space engine first."
        return True, "Regenerates the wgcf key and restarts sing-box (brief proxy drop)."
    if mode == "xray":
        import deck_tunnels_win as deck_tunnels
        if not deck_tunnels._find_bin("xray"):
            return False, "xray not installed; install it to rotate this exit."
        if str(source.get("xray_config_path", "")).strip():
            return False, "A custom Xray config owns its own credentials; rotate them in that config."
        return True, "Regenerates the wgcf key and restarts Xray (brief proxy drop)."
    if mode == "singbox":
        return False, "A sing-box profile owns its own endpoint; rotate it at the provider or edit the profile."
    if mode == "custom":
        live = get_egress()
        raw = str(source.get("custom_proxy") or live.get("custom_proxy", ""))
        default_type = str(source.get("custom_type") or live.get("custom_type", "socks5"))
        specs = proxy_chain.parse_proxy_specs(raw, default_type)
        if len(specs) > 1 or any(str(s.get("type", "")).lower() == "relay" for s in specs):
            return True, "Switches to the next proxy node or a fresh relay block."
        return False, "Only one custom proxy is configured; add another node to rotate exits."
    if mode == "ssh":
        return False, "SSH -D uses the SSH server's public IP; rotation must happen on that server."
    if mode == "i2p":
        return False, "I2P has no exit IP to renew; destinations are addressed by I2P keys."
    return False, f"Auto IP renewal is not available for {mode.upper()}."


def _save_renew_state(
    mode: str,
    last_ts: float,
    status: str,
    message: str,
    control_port: int | None = None,
) -> None:
    ensure_deck_dirs()
    payload = {
        "mode": mode,
        "last_renew_ts": float(last_ts),
        "control_port": control_port,
        "status": status,
        "message": message,
        "updated_ts": time.time(),
    }
    try:
        _atomic_write_text(DECK_RENEW_FILE, json.dumps(payload, indent=2))
    except OSError:
        pass


def _save_tor_renew_state(last_ts: float, control_port: int | None, status: str, message: str) -> None:
    """Backward-compatible name used by older callers."""
    _save_renew_state("tor", last_ts, status, message, control_port=control_port)


def _read_renew_state() -> dict[str, Any]:
    for path in (DECK_RENEW_FILE, DECK_TOR_RENEW_FILE):
        if not path.is_file():
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(raw, dict):
            if not raw.get("mode") and path is DECK_TOR_RENEW_FILE:
                raw["mode"] = "tor"
            return raw
    return {}


def seamless_tor_renew() -> tuple[bool, str]:
    """Request a fresh Tor circuit via ControlPort SIGNAL NEWNYM without dropping open app connections.

    Tor applies SIGNAL NEWNYM only to subsequent streams/circuits while keeping
    existing open TCP connections alive until they complete. Never restarts the
    Tor daemon so connected apps never disconnect.
    """
    target = tor_manager.get_active_tor_target()
    if not target:
        return False, "Tor is not running; cannot renew circuit."

    for cport in (9051, 9151):
        if tor_manager.signal_tor_newnym(cport):
            now = time.time()
            msg = f"Tor circuit renewed via ControlPort {cport} (SIGNAL NEWNYM; open connections kept alive)"
            _save_tor_renew_state(now, cport, "ok", msg)
            return True, msg

    msg = "Tor ControlPort (9051/9151) unavailable; skipped daemon restart to keep connected apps online."
    return False, msg


def renew_ip_now(trigger: str = "manual") -> tuple[bool, str]:
    """Renew the active tunnel exit, serialised across GUI and keeper processes.

    A manual click can land while the keeper is mid-renewal. Instead of failing
    it, wait for the in-flight rotation to finish and report its result, so the
    UI never shows a spurious error right after the IP changed.
    """
    guard = acquire_mutex(DECK_RENEW_MUTEX)
    if guard is None and trigger == "manual":
        for _ in range(50):
            time.sleep(0.5)
            guard = acquire_mutex(DECK_RENEW_MUTEX)
            if guard is not None:
                break
        if guard is not None:
            try:
                state = get_renew_status()
                fresh = time.time() - float(state.get("last_renew_ts") or 0.0) < 180.0
                if state.get("last_status") == "ok" and fresh:
                    return True, str(state.get("last_message") or "IP renewed moments ago.")
                return _renew_ip_now_locked(trigger)
            finally:
                release_mutex(guard)
    if guard is None:
        return False, "Another IP renewal is already running; try again shortly."
    try:
        return _renew_ip_now_locked(trigger)
    finally:
        release_mutex(guard)


def _renew_ip_now_locked(trigger: str = "manual") -> tuple[bool, str]:
    """Renew the exit IP for whichever tunnel is active.

    ``trigger`` is ``manual`` (button) or ``auto`` (keeper scheduler). Tor manual
    renewal verifies that the exit actually changed; the automatic path uses the
    seamless ControlPort signal so it never waits on a probe.
    """
    cfg = load_config()
    egress = get_egress()
    mode = str(cfg.get("active_tunnel") or egress.get("mode", "warp")).strip().lower()
    supported, note = renewal_support(mode, cfg)
    if not supported:
        # Keep the last successful renewal state intact; an unsupported manual
        # attempt is reported to the caller and must not wipe the schedule.
        return False, note

    if mode == "tor":
        if trigger == "manual":
            ok, msg = tor_manager.rotate_tor_circuit()
            if ok:
                _save_renew_state("tor", time.time(), "ok", msg)
            return ok, msg
        return seamless_tor_renew()

    if mode == "custom":
        proxy_chain.EGRESS_CONFIG_FILE = DECK_EGRESS_FILE
        proxy_chain.PROXY_INDEX_FILE = DECK_PROXY_INDEX_FILE
        ok, msg = proxy_chain.rotate_custom_proxy()
    elif mode == "warp_userspace":
        import deck_tunnels_win as deck_tunnels
        ok, msg = deck_tunnels.start_warp_userspace(rotate_key=True, rotate_endpoint=True)
    elif mode == "xray":
        import deck_tunnels_win as deck_tunnels
        ok, msg = deck_tunnels.start_xray(str(cfg.get("xray_config_path", "")), rotate_key=True)
    elif mode == "warp":
        from ouc_common import get_egress_v6, hop_once

        wb = find_warp_cli()
        if not wb:
            ok, msg = False, "Cloudflare warp-cli not found."
        else:
            old_v6 = get_egress_v6(timeout=6.0) or (get_warp_local_v6() or "")
            new_v6 = hop_once(wb, max_reg_tries=3, previous=old_v6)
            if not new_v6:
                ok, msg = False, "WARP IP rotation failed or timed out."
            else:
                ok, msg = True, f"WARP IP updated: {old_v6 or '?'} -> {new_v6}"
    else:  # pragma: no cover - renewal_support already rejected the rest
        ok, msg = False, note

    if ok:
        _save_renew_state(mode, time.time(), "ok", msg)
    return ok, msg


def get_renew_status() -> dict[str, Any]:
    """Return auto-renew configuration, per-mode support, and countdown metadata."""
    cfg = load_config()
    enabled = auto_renew_enabled(cfg)
    minutes = max(1, int(renew_interval_seconds(cfg) // 60))
    interval_sec = minutes * 60
    active_mode = str(cfg.get("active_tunnel") or get_egress().get("mode", "warp")).strip().lower()
    supported, support_note = renewal_support(active_mode, cfg)

    raw = _read_renew_state()
    last_ts = float(raw.get("last_renew_ts", 0.0) or 0.0)
    last_msg = str(raw.get("message", "") or "")
    last_status = str(raw.get("status", "") or "")
    last_mode = str(raw.get("mode", "") or "")

    next_ts = (
        last_ts + interval_sec
        if (enabled and supported and last_mode == active_mode and last_ts > 0.0)
        else 0.0
    )
    rem = max(0, int(next_ts - time.time())) if next_ts > 0.0 else 0
    return {
        "auto_renew": enabled,
        "renew_minutes": minutes,
        "mode": active_mode,
        "supported": supported,
        "support_note": support_note,
        "last_mode": last_mode,
        "last_renew_ts": last_ts,
        "next_renew_ts": next_ts,
        "seconds_remaining": rem,
        "last_status": last_status,
        "last_message": last_msg,
    }


def get_tor_renew_status() -> dict[str, Any]:
    """Backward-compatible view of the general renewal status."""
    return get_renew_status()


# --------------------------------------------------------------------------- VPN / WARP


def global_secure_access_present() -> bool:
    for base in (Path(r"C:\Program Files\Global Secure Access Client"), Path(r"C:\Program Files (x86)\Global Secure Access Client")):
        if base.exists():
            return True
    try:
        import psutil
        for proc in psutil.process_iter(["name", "exe"]):
            text = ((proc.info.get("name") or "") + " " + (proc.info.get("exe") or "")).lower()
            if "globalsecureaccess" in text:
                return True
    except Exception:
        pass
    return False


def vpn_conflict_info() -> dict[str, Any]:
    wb = find_warp_cli()
    warp_conn = False
    w_mode = ""
    if wb:
        warp_conn, _, _ = warp_status(wb)
        w_mode = warp_mode(warp_bin=wb)
    gsa = global_secure_access_present()
    active_mode = str(load_config().get("active_tunnel") or get_egress().get("mode", "warp"))
    if warp_conn and w_mode == "warp" and (
        gsa or active_mode in ("tor", "ssh", "custom", "warp_userspace", "xray", "singbox", "i2p")
    ):
        why = ["your local PC network routes"]
        if gsa:
            why.append("Global Secure Access VPN")
        if active_mode == "tor":
            why.append("Tor IPv4 circuits")
        elif active_mode in ("ssh", "custom", "warp_userspace", "xray", "singbox", "i2p"):
            why.append(f"{active_mode.upper()} tunnel")
        return {
            "conflict": True,
            "gsa_present": gsa,
            "warp_mode": w_mode,
            "message": (
                f"WARP is connected in full-tunnel (TUN) mode, which takes over {', '.join(why)}. "
                "Switch WARP to Isolated (:40000) for per-app use, or disconnect WARP so your local PC and Tor work normally."
            ),
        }
    return {"conflict": False, "gsa_present": gsa, "warp_mode": w_mode, "message": ""}


def warp_action(action: str) -> tuple[bool, str]:
    wb = find_warp_cli()
    if not wb:
        return False, "Cloudflare warp-cli not found. Install Cloudflare WARP first."
    if action == "connect":
        scope = str(get_egress().get("warp_scope") or "tun")
        try:
            ensure_warp_mode(wb, scope)
        except Exception as exc:
            return False, f"WARP could not enter {scope} mode: {exc}"
        rc, out = run_warp(["connect"], warp_bin=wb, timeout=15.0)
        return rc == 0, out or (f"WARP connect requested ({scope})" if rc == 0 else "WARP connect failed")
    if action == "disconnect":
        rc, out = run_warp(["disconnect"], warp_bin=wb, timeout=15.0)
        return rc == 0, out or ("WARP disconnected" if rc == 0 else "WARP disconnect failed")
    ok, state, detail = warp_status(wb, force=True)
    return ok, f"{state}: {detail}"


def refresh_tunnel_ip() -> tuple[bool, str]:
    """Manually refresh the active tunnel exit IP/circuit (any supported mode)."""
    return renew_ip_now("manual")


def find_and_apply_clean_endpoint() -> tuple[bool, str]:
    import clean_endpoint

    best = clean_endpoint.find_best_endpoint()
    if not best:
        return False, "No reachable Cloudflare WireGuard endpoint found."
    ep, ms = best
    ok, msg = clean_endpoint.set_custom_endpoint(ep)
    if ok:
        return True, f"Applied fastest endpoint {ep} ({ms} ms)"
    return False, msg


# --------------------------------------------------------------------------- SSH -D


def ssh_tunnel_running() -> tuple[bool, int | None]:
    if not DECK_SSH_PID_FILE.is_file():
        return False, None
    try:
        pid = int(DECK_SSH_PID_FILE.read_text(encoding="utf-8").strip())
        import psutil

        proc = psutil.Process(pid)
        if proc.is_running() and "ssh" in proc.name().lower():
            return True, pid
    except Exception:
        pass
    return False, None


def start_ssh_tunnel(
    target: str,
    ssh_port: int = 22,
    local_port: int = DECK_SSH_DEFAULT_PORT,
    identity_file: str = "",
) -> tuple[bool, str]:
    target = target.strip()
    if not target or any(ch in target for ch in (" ", ";", "&", "|", "`", "$")):
        return False, "Enter a valid SSH target such as user@host."
    ssh_bin = shutil.which("ssh") or str(Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe")
    if not Path(ssh_bin).is_file():
        return False, "OpenSSH client (ssh.exe) not found. Install the Windows OpenSSH Client feature."

    key_path = ""
    if identity_file.strip():
        raw_key = identity_file.strip().strip('"').strip("'")
        key_path = os.path.expandvars(os.path.expanduser(raw_key))
        if not Path(key_path).is_file():
            return False, f"SSH identity key not found: {key_path}"

    stop_ssh_tunnel()
    ensure_deck_dirs()
    save_config({
        "ssh_target": target,
        "ssh_port": int(ssh_port),
        "ssh_local_port": int(local_port),
        "ssh_key": identity_file.strip(),
    })

    cmd = [
        ssh_bin,
        "-N",
        "-T",
        "-o", "BatchMode=yes",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-p", str(int(ssh_port)),
        "-D", f"127.0.0.1:{int(local_port)}",
    ]
    if identity_file.strip():
        cmd.extend(["-i", key_path])
    cmd.append(target)

    try:
        log_fh = DECK_SSH_LOG.open("a", encoding="utf-8")
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=log_fh,
                stderr=log_fh,
                stdin=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
                close_fds=True,
            )
        finally:
            log_fh.close()
        DECK_SSH_PID_FILE.write_text(str(proc.pid), encoding="utf-8")
    except Exception as exc:
        return False, f"Failed to start SSH tunnel: {exc}"

    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if port_open(int(local_port)):
            append_log(DECK_SSH_LOG, f"SSH -D active on 127.0.0.1:{local_port} -> {target}")
            return True, f"SSH SOCKS5 tunnel active on 127.0.0.1:{local_port}"
        if proc.poll() is not None:
            break
        time.sleep(0.25)

    stop_ssh_tunnel()
    return False, "SSH tunnel failed to bind SOCKS5 port (check key auth, host, and SSH log)."


def stop_ssh_tunnel() -> tuple[bool, str]:
    running, pid = ssh_tunnel_running()
    if running and pid:
        try:
            import psutil

            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        except Exception:
            pass
    DECK_SSH_PID_FILE.unlink(missing_ok=True)
    return True, "SSH tunnel stopped."


# --------------------------------------------------------------------------- app inventory


_SKIP_NAME = re.compile(
    r"(?i)(uninstall|readme|help|documentation|manual|website|release notes|license|"
    r"changelog|update|repair|delete|setup|cmd|command prompt|windows powershell|"
    r"system information|task scheduler|registry editor|control panel|^run$|"
    r"administrative tools|accessibility|system tools|windows kits|visual studio tools|"
    r"developer command prompt|developer powershell)"
)


def _ps_json(script: str, timeout: float = 40.0) -> Any:
    import base64

    b64 = base64.b64encode(script.encode("utf-16-le")).decode()
    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", b64],
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    out = (res.stdout or "").strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


_SHORTCUT_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$dirs=@("$env:APPDATA\Microsoft\Windows\Start Menu\Programs","$env:ProgramData\Microsoft\Windows\Start Menu\Programs")
$sh=New-Object -ComObject WScript.Shell
$seen=@{}
$list=@()
foreach($d in $dirs){
  Get-ChildItem -LiteralPath $d -Recurse -Filter *.lnk -File | ForEach-Object {
    $s=$sh.CreateShortcut($_.FullName)
    $t=$s.TargetPath
    if($t -and $t -match '(?i)\.exe$'){
      $k=$t.ToLower()
      if(-not $seen.ContainsKey($k)){
        $seen[$k]=1
        $list += [pscustomobject]@{name=$_.BaseName; path=$t; args=$s.Arguments}
      }
    }
  }
}
$list | ConvertTo-Json -Depth 3 -Compress
"""

_CHROMIUM_EXES = {
    "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe",
    "code.exe", "code - insiders.exe", "cursor.exe", "opencode.exe",
    "discord.exe", "slack.exe", "notion.exe", "obsidian.exe", "postman.exe",
    "spotify.exe", "whatsapp.exe", "teams.exe", "ms-teams.exe", "wastorm.exe",
}


def _is_chromium(exe: str) -> bool:
    p = Path(exe)
    if p.name.lower() in _CHROMIUM_EXES:
        return True
    try:
        d = p.parent
        if (d / "chrome_elf.dll").is_file():
            return True
        if (d / "resources" / "app.asar").is_file():
            return True
        if (d / "content_resources.pak").is_file() or (d / "icudtl.dat").is_file():
            return True
    except OSError:
        pass
    return False


_APPS_CACHE: dict[str, Any] = {"ts": 0.0, "apps": []}


def _shortcut_apps(force: bool = False) -> list[dict[str, Any]]:
    now = time.time()
    if not force and _APPS_CACHE["apps"] and now - float(_APPS_CACHE["ts"]) < 60.0:
        return list(_APPS_CACHE["apps"])
    data = _ps_json(_SHORTCUT_PS)
    if isinstance(data, dict):
        data = [data]
    apps: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in data or []:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "").strip()
        name = str(item.get("name") or Path(path).stem)
        if not path or not Path(path).is_file() or _SKIP_NAME.search(name):
            continue
        key = path.lower()
        if key in seen:
            continue
        seen.add(key)
        apps.append({
            "name": name,
            "path": path,
            "args": str(item.get("args") or ""),
            "chromium_flags": _is_chromium(path),
        })
    apps.sort(key=lambda a: a["name"].lower())
    _APPS_CACHE.update({"ts": now, "apps": apps})
    return apps


def list_installed_apps(force: bool = False) -> list[dict[str, Any]]:
    return _shortcut_apps(force=force)


def _installed_map(force: bool = False) -> dict[str, dict[str, Any]]:
    return {str(a["path"]).lower(): a for a in _shortcut_apps(force=force)}


def _split_args(raw: str) -> list[str]:
    raw = (raw or "").strip()
    if not raw:
        return []
    try:
        parts = shlex.split(raw, posix=False)
    except ValueError:
        parts = raw.split()
    return [p[1:-1] if len(p) >= 2 and p[0] == p[-1] == '"' else p for p in parts]


def _proxy_env(port: int) -> dict[str, str]:
    proxy_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
        env[key] = proxy_url
    for key in ("NO_PROXY", "no_proxy"):
        env[key] = "127.0.0.1,localhost,::1"
    return env


LEGACY_SERVICE_PROXY_PORTS = (41987, 41988, 41989)


def sync_opencode_service_proxy(port: int | None = None) -> bool:
    """Migrate OpenCode Desktop's service.json proxy to this TunnelDeck proxy.

    The previous TunnelDeck installer wired ``service.json`` env proxies to its
    own relay (127.0.0.1:41987). OpenCode's CLI service reads that file when the
    desktop app spawns ``opencode-cli serve``, so a stale port keeps the model
    traffic pointed at a dead relay even though the TunnelDeck proxy is healthy.
    Only loopback values on a known legacy port are rewritten.
    """
    import json as _json
    from urllib.parse import urlsplit

    target_port = int(port or load_config().get("proxy_port", DECK_PROXY_PORT))
    target = f"http://127.0.0.1:{target_port}"
    path = Path.home() / ".config" / "opencode" / "service.json"
    try:
        data = _json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(data, dict) or not isinstance(data.get("env"), dict):
        return False
    env = data["env"]
    changed = False
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy"):
        raw = str(env.get(key, "") or "")
        if not raw:
            continue
        try:
            parts = urlsplit(raw if "://" in raw else f"http://{raw}")
            host = (parts.hostname or "").lower()
            old_port = parts.port
        except Exception:
            continue
        if host in ("127.0.0.1", "localhost", "::1") and old_port in LEGACY_SERVICE_PROXY_PORTS and old_port != target_port:
            env[key] = target
            changed = True
    if not changed:
        return False
    for key in ("NO_PROXY", "no_proxy"):
        env.setdefault(key, "127.0.0.1,localhost,::1")
    try:
        _atomic_write_text(path, _json.dumps(data, indent=2))
    except Exception:
        return False
    return True


def wire_opencode_service_proxy(port: int | None = None) -> tuple[bool, str]:
    """Point OpenCode's persistent background service at the current proxy.

    The desktop process can be relaunched with Chromium's ``--proxy-server``,
    but OpenCode's CLI service is a separate long-running process and may keep
    its old direct or legacy-proxy environment. Write the service environment
    explicitly before restarting that service. Other service settings,
    credentials, and unrelated environment variables are preserved.
    """
    from ouc_common import SERVICE_FILE

    target_port = int(port or load_config().get("proxy_port", DECK_PROXY_PORT))
    proxy_url = f"http://127.0.0.1:{target_port}"
    try:
        data: dict[str, Any] = {}
        if SERVICE_FILE.is_file():
            raw = json.loads(SERVICE_FILE.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return False, "OpenCode service.json must contain a JSON object."
            data = raw
        env = data.get("env")
        if env is None:
            env = {}
        if not isinstance(env, dict):
            return False, "OpenCode service.json has an invalid env object."
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            env[key] = proxy_url
        for key in ("NO_PROXY", "no_proxy"):
            env[key] = "127.0.0.1,localhost,::1"
        data["env"] = env
        _atomic_write_text(SERVICE_FILE, json.dumps(data, indent=2))
    except (OSError, ValueError, TypeError) as exc:
        return False, f"Could not wire OpenCode service.json to {proxy_url}: {exc}"
    return True, f"OpenCode service wired to {proxy_url}."


def launch_app_through_proxy(app_path: str, proxy_port: int | None = None, extra_args: str = "") -> tuple[bool, str]:
    """Launch a Windows executable with proxy env vars and Chromium proxy flags."""
    exe = Path(app_path).expanduser()
    if not exe.is_file() or exe.suffix.lower() != ".exe":
        return False, "Select a valid .exe application."

    port = int(proxy_port or load_config().get("proxy_port", DECK_PROXY_PORT))
    proxy_url = f"http://127.0.0.1:{port}"
    sync_opencode_service_proxy(port)
    known = _installed_map().get(str(exe).lower(), {})
    args = _split_args(str(known.get("args") or "")) + _split_args(extra_args)
    is_chromium = _is_chromium(str(exe))
    if is_chromium:
        args.append(f"--proxy-server={proxy_url}")

    running_before = _matching_app_processes(exe) if is_chromium else []
    try:
        subprocess.Popen(
            [str(exe), *args],
            cwd=str(exe.parent),
            env=_proxy_env(port),
            creationflags=CREATE_NO_WINDOW,
            close_fds=True,
        )
    except Exception as exc:
        return False, str(exc)

    if is_chromium and running_before:
        return True, f"Launched {exe.name} (already running; use Relaunch via Proxy so --proxy-server={proxy_url} applies)"
    mode_note = f"--proxy-server + env proxy" if is_chromium else "env HTTP(S)_PROXY"
    return True, f"Launched {exe.name} with {mode_note} -> {proxy_url}"


def _matching_app_processes(exe: Path) -> list[Any]:
    import psutil

    target = str(exe.resolve()).lower()
    matched: list[Any] = []
    for proc in psutil.process_iter(["pid", "exe"]):
        try:
            pex = str(proc.info.get("exe") or "").lower()
            if pex and pex == target:
                matched.append(proc)
        except Exception:
            continue
    return matched


def stop_app(app_path: str) -> tuple[bool, str]:
    exe = Path(app_path).expanduser()
    if exe.suffix.lower() != ".exe":
        return False, "Select a valid .exe application."
    if exe.name.lower() in ("tunneldeck.exe", "python.exe", "pythonw.exe"):
        return False, "Refusing to terminate TunnelDeck itself."

    procs = _matching_app_processes(exe)
    if not procs:
        return True, f"{exe.name} is not currently running."

    for proc in procs:
        try:
            proc.terminate()
        except Exception:
            pass
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and _matching_app_processes(exe):
        time.sleep(0.2)
    for proc in _matching_app_processes(exe):
        try:
            proc.kill()
        except Exception:
            pass
    still = _matching_app_processes(exe)
    if still:
        return False, f"Stopped most processes of {exe.name}, {len(still)} still exiting."
    return True, f"Stopped {exe.name} ({len(procs)} process(es))."


def relaunch_app_through_proxy(app_path: str, proxy_port: int | None = None, extra_args: str = "") -> tuple[bool, str]:
    ok_stop, stop_msg = stop_app(app_path)
    if not ok_stop:
        return False, stop_msg
    return launch_app_through_proxy(app_path, proxy_port=proxy_port, extra_args=extra_args)


def assign_app(app_path: str, extra_args: str = "") -> tuple[bool, str, list[dict[str, Any]]]:
    exe = Path(app_path).expanduser()
    if not exe.is_file() or exe.suffix.lower() != ".exe":
        return False, "Select a valid .exe application to assign.", list_running_apps_and_proxy_stats()["assigned_apps"]
    name = _installed_map().get(str(exe).lower(), {}).get("name") or exe.stem
    norm_path = str(exe)
    cfg = load_config()
    items = [dict(x) for x in (cfg.get("assigned_apps") or []) if isinstance(x, dict) and x.get("path")]
    entry = {
        "path": norm_path,
        "name": name,
        "bundle_id": "",
        "extra_args": extra_args.strip(),
    }
    replaced = False
    for idx, cur in enumerate(items):
        if str(cur.get("path")).lower() == norm_path.lower():
            items[idx] = entry
            replaced = True
            break
    if not replaced:
        items.append(entry)
    save_config({"assigned_apps": items})
    verb = "Updated" if replaced else "Assigned"
    return True, f"{verb} {name} in Assigned Apps ({len(items)} total).", list_running_apps_and_proxy_stats()["assigned_apps"]


def unassign_app(app_path: str) -> tuple[bool, str, list[dict[str, Any]]]:
    norm_path = str(Path(app_path).expanduser()).lower()
    cfg = load_config()
    items = [dict(x) for x in (cfg.get("assigned_apps") or []) if isinstance(x, dict) and x.get("path")]
    filtered = [x for x in items if str(x.get("path")).lower() != norm_path]
    save_config({"assigned_apps": filtered})
    removed = len(items) - len(filtered)
    msg = f"Removed {Path(app_path).name} from Assigned Apps." if removed else "App was not in Assigned Apps."
    return True, msg, list_running_apps_and_proxy_stats()["assigned_apps"]


def launch_assigned_apps(relaunch: bool = False) -> tuple[bool, str, list[dict[str, Any]]]:
    cfg = load_config()
    items = [dict(x) for x in (cfg.get("assigned_apps") or []) if isinstance(x, dict) and x.get("path")]
    if not items:
        return False, "No apps assigned yet. Select an app and click Assign App first.", []
    results: list[dict[str, Any]] = []
    ok_count = 0
    for item in items:
        path = str(item.get("path", ""))
        args = str(item.get("extra_args", ""))
        fn = relaunch_app_through_proxy if relaunch else launch_app_through_proxy
        ok, msg = fn(path, extra_args=args)
        if ok:
            ok_count += 1
        results.append({"path": path, "name": item.get("name") or Path(path).stem, "ok": ok, "message": msg})
    verb = "Relaunched" if relaunch else "Launched"
    return ok_count > 0, f"{verb} {ok_count}/{len(items)} assigned app(s) via proxy.", results


def _count_log_lines(path: Path) -> int:
    if not path.is_file():
        return 0
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def _own_exe() -> str:
    return str(Path(sys.executable).resolve()).lower()


def list_running_apps_and_proxy_stats() -> dict[str, Any]:
    """Inspect running user apps, OpenCode CLI processes, and live proxy activity."""
    import psutil
    from ouc_common import RELAY_PORT, model_relay_wired

    cfg = load_config()
    port = int(cfg.get("proxy_port", DECK_PROXY_PORT))
    proxy_url = f"http://127.0.0.1:{port}"
    assigned_raw = [dict(x) for x in (cfg.get("assigned_apps") or []) if isinstance(x, dict) and x.get("path")]
    assigned_by_path = {str(x["path"]).lower(): x for x in assigned_raw}
    installed = _installed_map()
    me = psutil.Process().username().lower()
    own = _own_exe()
    local_programs = str(Path(os.environ.get("LOCALAPPDATA", "")) / "Programs").lower()

    now = time.time()
    groups: dict[str, dict[str, Any]] = {}
    active_proxy_sockets = 0

    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "cpu_percent", "memory_info", "create_time", "username"]):
        try:
            info = proc.info
            pid = int(info["pid"])
            exe = str(info.get("exe") or "")
            pname = str(info.get("name") or "")
            if not exe or exe.lower() == own or pid in (os.getpid(),):
                continue
            uname = str(info.get("username") or "").lower()
            if uname and me and uname != me:
                continue
            if "tunneldeck" in pname.lower():
                continue
            cmd_joined = " ".join(info.get("cmdline") or [])
            is_opencode = "opencode" in pname.lower()
            is_known = exe.lower() in installed
            is_proxied = f"--proxy-server={proxy_url}" in cmd_joined or f"--proxy-server=127.0.0.1:{port}" in cmd_joined
            in_programs = exe.lower().startswith(local_programs) and exe.lower().endswith(".exe")
            if not (is_opencode or is_known or is_proxied or in_programs):
                continue

            key = exe.lower()
            grp = groups.get(key)
            if grp is None:
                name = installed.get(key, {}).get("name") or Path(pname or exe).stem
                is_cli = is_opencode and ("opencode-cli" in pname.lower() or not in_programs)
                if is_cli and not pname.lower().endswith(".exe"):
                    name = f"{pname} (CLI)"
                grp = {
                    "key": key,
                    "name": name,
                    "path": exe,
                    "is_cli": bool(is_cli),
                    "chromium_flags": _is_chromium(exe),
                    "assigned": key in assigned_by_path,
                    "pids": [],
                    "cpu_percent": 0.0,
                    "memory_mb": 0.0,
                    "earliest_start": now,
                    "proxied": False,
                    "proxy_source": "",
                    "active_connections": 0,
                }
                groups[key] = grp

            grp["pids"].append(pid)
            grp["cpu_percent"] += float(info.get("cpu_percent") or 0.0)
            mem = info.get("memory_info")
            if mem is not None:
                grp["memory_mb"] += float(mem.rss) / (1024 * 1024)
            ctime = float(info.get("create_time") or now)
            if ctime < grp["earliest_start"]:
                grp["earliest_start"] = ctime

            if is_proxied:
                grp["proxied"] = True
                grp["proxy_source"] = f"Proxy :{port} (--proxy-server)"
            elif not grp["proxied"]:
                try:
                    penv = proc.environ()
                except Exception:
                    penv = {}
                p_http = str(penv.get("HTTP_PROXY") or penv.get("http_proxy") or "")
                p_https = str(penv.get("HTTPS_PROXY") or penv.get("https_proxy") or "")
                if f"127.0.0.1:{port}" in p_http or f"127.0.0.1:{port}" in p_https:
                    grp["proxied"] = True
                    grp["proxy_source"] = f"Proxy :{port} (env)"

            try:
                conns = proc.net_connections(kind="inet")
                grp["active_connections"] += sum(1 for c in conns if getattr(c, "status", "") == "ESTABLISHED")
                for c in conns:
                    raddr = getattr(c, "raddr", None)
                    laddr = getattr(c, "laddr", None)
                    if (raddr and getattr(raddr, "port", None) in (port, RELAY_PORT)) or (
                        laddr and getattr(laddr, "port", None) in (port, RELAY_PORT) and getattr(c, "status", "") == "ESTABLISHED"
                    ):
                        active_proxy_sockets += 1
            except Exception:
                pass
        except Exception:
            continue

    relay_wired = model_relay_wired()
    running_list: list[dict[str, Any]] = []
    for grp in groups.values():
        if grp["is_cli"] and not grp["proxied"] and relay_wired:
            grp["proxy_source"] = f"Model Relay :{RELAY_PORT} only"
        elif not grp["proxy_source"]:
            grp["proxy_source"] = "Direct (no proxy)"
        grp["proc_count"] = len(grp["pids"])
        grp["cpu_percent"] = round(grp["cpu_percent"], 1)
        grp["memory_mb"] = round(grp["memory_mb"], 1)
        grp["uptime_sec"] = max(0, int(now - grp["earliest_start"]))
        grp.pop("earliest_start", None)
        running_list.append(grp)

    running_list.sort(key=lambda r: (not r["proxied"], not r["assigned"], -r["memory_mb"], r["name"].lower()))

    running_by_path = {r["path"].lower(): r for r in running_list}
    assigned_enriched: list[dict[str, Any]] = []
    for item in assigned_raw:
        apath = str(item["path"])
        pobj = Path(apath)
        run = running_by_path.get(apath.lower())
        assigned_enriched.append({
            "path": apath,
            "name": str(item.get("name") or pobj.stem),
            "bundle_id": str(item.get("bundle_id") or ""),
            "extra_args": str(item.get("extra_args") or ""),
            "exists": pobj.is_file(),
            "chromium_flags": _is_chromium(apath),
            "running": run is not None,
            "pids": run["pids"] if run else [],
            "proc_count": run["proc_count"] if run else 0,
            "proxied": run["proxied"] if run else False,
            "proxy_source": run["proxy_source"] if run else "Stopped",
            "cpu_percent": run["cpu_percent"] if run else 0.0,
            "memory_mb": run["memory_mb"] if run else 0.0,
            "uptime_sec": run["uptime_sec"] if run else 0,
            "active_connections": run["active_connections"] if run else 0,
        })

    recent_proxy_events: list[str] = []
    if DECK_PROXY_LOG.is_file():
        try:
            recent_proxy_events = DECK_PROXY_LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-5:]
        except OSError:
            pass

    return {
        "assigned_apps": assigned_enriched,
        "running_apps": running_list,
        "proxy_stats": {
            "proxy_port": port,
            "relay_port": RELAY_PORT,
            "proxy_listening": port_open(port),
            "relay_listening": port_open(RELAY_PORT),
            "proxied_app_count": sum(1 for r in running_list if r["proxied"]),
            "running_app_count": len(running_list),
            "assigned_count": len(assigned_enriched),
            "active_proxy_sockets": active_proxy_sockets,
            "total_proxy_events": _count_log_lines(DECK_PROXY_LOG),
            "total_relay_requests": _count_log_lines(DECK_RELAY_LOG),
            "recent_proxy_events": recent_proxy_events,
        },
    }


# --------------------------------------------------------------------------- egress & CLI


def _http_ip(proxy_url: str | None, timeout: float = 8.0) -> str:
    try:
        import requests

        session = requests.Session()
        session.trust_env = False
        proxies = {"http": proxy_url, "https": proxy_url} if proxy_url else None
        res = session.get("https://api64.ipify.org", proxies=proxies, timeout=timeout)
        if res.ok:
            ip = (res.text or "").strip().splitlines()[0].strip()
            if ip and len(ip) <= 64:
                return ip
    except Exception:
        pass
    return ""


def compare_egress_ips(timeout: float = 8.0) -> dict[str, Any]:
    cfg = load_config()
    port = int(cfg.get("proxy_port", DECK_PROXY_PORT))
    mode = str(cfg.get("active_tunnel") or get_egress().get("mode", "warp")).upper()
    listening = port_open(port)
    direct_ip = _http_ip(None, timeout=timeout)
    proxy_ip = _http_ip(f"http://127.0.0.1:{port}", timeout=max(timeout, 12.0)) if listening else ""
    different = bool(direct_ip and proxy_ip and direct_ip != proxy_ip)
    proxy_status_label = f"Proxy :{port}"
    if proxy_ip and direct_ip:
        note = "Isolated (different IP)" if different else "Same IP as PC (check active tunnel)"
        msg = f"PC Direct: {direct_ip}  |  {proxy_status_label} ({mode}): {proxy_ip}  ({note})"
    elif proxy_ip:
        msg = f"{proxy_status_label} ({mode}): {proxy_ip}  |  PC Direct: unavailable"
    elif direct_ip:
        fail_reason = f"listening, upstream {mode} tunnel timed out" if listening else "offline (not listening)"
        msg = f"PC Direct: {direct_ip}  |  {proxy_status_label}: {fail_reason}"
    else:
        msg = "Could not resolve direct or proxy egress IP"
    return {
        # A direct connection is not a successful tunnel check. In particular,
        # reporting ok=True here made the Windows dashboard show a green
        # diagnostic when the proxy was listening but its selected tunnel had
        # timed out.
        "ok": bool(proxy_ip),
        "direct_ip": direct_ip,
        "proxy_ip": proxy_ip,
        "proxy_listening": listening,
        "mode": mode.lower(),
        "different": different,
        "proxy_port": port,
        "message": msg,
    }


def launch_cli_through_proxy(command: str, workdir: str = "~", proxy_port: int | None = None) -> tuple[bool, str]:
    """Open a Command Prompt running a CLI command with the TunnelDeck proxy exported."""
    cmd_text = command.strip()
    if not cmd_text:
        return False, "Enter a CLI command (e.g. opencode, curl https://api.ipify.org)."
    raw_wd = (workdir or "~").strip()
    if raw_wd in ("~", ""):
        wd = Path.home()
    else:
        wd = Path(os.path.expandvars(raw_wd)).expanduser()
    if not wd.is_dir():
        return False, "Working directory is not a folder."

    port = int(proxy_port or load_config().get("proxy_port", DECK_PROXY_PORT))
    proxy_url = f"http://127.0.0.1:{port}"
    ensure_deck_dirs()
    script = DECK_DIR / "launch_cli.cmd"
    script.write_text(
        "@echo off\r\n"
        f'cd /d "{wd}"\r\n'
        f'set "HTTP_PROXY={proxy_url}"\r\n'
        f'set "HTTPS_PROXY={proxy_url}"\r\n'
        f'set "http_proxy={proxy_url}"\r\n'
        f'set "https_proxy={proxy_url}"\r\n'
        'set "NO_PROXY=127.0.0.1,localhost,::1"\r\n'
        f"{cmd_text}\r\n",
        encoding="utf-8",
    )
    try:
        subprocess.Popen(
            ["cmd.exe", "/k", str(script)],
            cwd=str(wd),
            creationflags=subprocess.CREATE_NEW_CONSOLE,
            close_fds=True,
        )
    except Exception as exc:
        return False, str(exc)
    return True, f"Opened Command Prompt running command via {proxy_url}"
