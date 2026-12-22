"""Core platform & tunnel adapter for TunnelDeck (macOS).

Provides stable tunnel management (WARP, Tor, SSH -D SOCKS5, Custom Proxy),
per-application proxy launching, and host/network diagnostics without
circumventing provider rate limits or quotas.
"""

from __future__ import annotations

import json
import os
import plistlib
import shlex
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from ouc_common import (
    acquire_mutex,
    append_log,
    ensure_warp_mode,
    find_opencode_cli,
    find_opencode_desktop,
    find_warp_cli,
    get_warp_local_v6,
    is_mutex_held,
    release_mutex,
    run_warp,
    warp_mode,
    warp_status,
)
import ouc_firewall
import proxy_chain
import tor_manager

DECK_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "tunneldeck"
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
DECK_RENEW_FILE = DECK_DIR / "renew_state.json"
# Legacy state file kept so an in-place upgrade keeps its last-renewal time.
DECK_TOR_RENEW_FILE = DECK_DIR / "tor_renew_state.json"
DECK_WATCHDOG_LOG = DECK_LOGS_DIR / "watchdog.log"

DECK_PROXY_PORT = int(os.environ.get("TUNNELDECK_PORT", "41990"))
DECK_SSH_DEFAULT_PORT = 10880
DECK_KEEPER_MUTEX = "TunnelDeckKeeper"
DECK_RENEW_MUTEX = "TunnelDeckRenew"
DECK_CONFIG_MUTEX = "TunnelDeckConfig"

# Isolate proxy_chain egress config from the legacy TunnelDeck install.
proxy_chain.EGRESS_CONFIG_FILE = DECK_EGRESS_FILE
proxy_chain.PROXY_INDEX_FILE = DECK_PROXY_INDEX_FILE


def ensure_deck_dirs() -> None:
    for d in (DECK_DIR, DECK_LOGS_DIR, DECK_LOCKS_DIR):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)


def acquire_deck_mutex(name: str = DECK_KEEPER_MUTEX) -> int | None:
    """Acquire an exclusive flock mutex inside TunnelDeck's own lock dir."""
    ensure_deck_dirs()
    import errno
    import fcntl
    if not name.isalnum():
        raise ValueError("invalid mutex name")
    fd = os.open(DECK_LOCKS_DIR / f"{name}.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if exc.errno in (errno.EACCES, errno.EAGAIN):
            return None
        raise
    return fd


def is_deck_mutex_held(name: str = DECK_KEEPER_MUTEX) -> bool:
    fd = acquire_deck_mutex(name)
    if fd is None:
        return True
    os.close(fd)
    return False


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def custom_proxy_reachable(raw_proxy: str) -> bool:
    import re
    entries = [x for x in re.split(r"[,;\s\n\r]+", (raw_proxy or "").strip()) if x]
    for item in entries:
        spec = proxy_chain._parse_proxy_entry(item)
        if spec and port_open(int(spec["port"]), str(spec["host"]), timeout=0.35):
            return True
    return False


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
        "xray_config_path": "",
        "singbox_config_path": "",
        "tor_bridge_mode": "direct",
        "tor_bridge_lines": "",
        "assigned_apps": [],
    }
    if DECK_CONFIG_FILE.is_file():
        try:
            raw = json.loads(DECK_CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                # Migrate the old Tor-only names once, then keep both views in
                # sync so older helpers and dashboards keep working.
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
    cfg = proxy_chain.get_egress_config()
    if not DECK_EGRESS_FILE.is_file() and sys.platform == "darwin":
        # macOS WARP 2026+ defaults to full tunnel ('tun')
        cfg["warp_scope"] = "tun"
    return cfg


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
    import deck_tunnels
    proxy_chain.EGRESS_CONFIG_FILE = DECK_EGRESS_FILE
    proxy_chain.PROXY_INDEX_FILE = DECK_PROXY_INDEX_FILE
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
        import re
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

    scope = warp_scope or get_egress().get("warp_scope") or ("tun" if sys.platform == "darwin" else "isolated")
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
                    warp_scope=str(previous.get("warp_scope", "isolated") or "isolated"),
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
    """Explain clearly whether the current configuration routes per-app or across the local Mac/PC."""
    fw_on = ouc_firewall.is_killswitch_installed()
    if fw_on:
        _, fw_detail = ouc_firewall.killswitch_status_detail()
        if "anchor file on disk" in fw_detail.lower():
            return {
                "scope": "per-app only (stale pf anchor)",
                "detail": (
                    f"Per-app only: OpenCode (Relay :41988) and apps/CLI via :{DECK_PROXY_PORT} use {mode.upper()}; "
                    "your local Mac/PC stays direct. Note: an old pfctl anchor file exists on disk (click Remove Kill-Switch to clear)."
                ),
            }
        return {
            "scope": "host-wide",
            "detail": (
                "Host-wide (Entire Local Mac/PC): pfctl Firewall Kill-Switch restricts outbound TCP 80/443 "
                "across your entire local Mac/PC. Remove Kill-Switch if you only want per-app routing."
            ),
        }
    if mode == "warp" and warp_scope == "tun":
        return {
            "scope": "host-wide (WARP VPN) + per-app proxy",
            "detail": (
                "Host-wide (Entire Local Mac/PC): Cloudflare WARP in TUN mode routes all internet traffic of your local Mac/PC "
                "through WARP and may conflict with other local/office VPNs; Launchers also pass proxy :41990."
            ),
        }
    return {
        "scope": "per-app only",
        "detail": (
            f"Per-app only: OpenCode (Relay :41988) and apps/CLI launched via TunnelDeck (:{DECK_PROXY_PORT}) use the "
            f"{mode.upper()} tunnel IP. Your local Mac/PC (and any local/office VPN) keeps its normal connection."
        ),
    }


# --------------------------------------------------------------------------- WARP


def global_secure_access_present() -> bool:
    """Return True when Microsoft Global Secure Access client or tunnel process is present."""
    if Path("/Applications/GlobalSecureAccessClient").exists():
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
    """Detect conflicts between WARP (TUN), local Mac/PC routing, active VPNs, and Tor/IPv4 egress."""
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
        why = ["your local Mac/PC network routes"]
        if gsa:
            why.append("Global Secure Access VPN")
        if active_mode == "tor":
            why.append("Tor IPv4 circuits")
        elif active_mode in ("ssh", "custom", "warp_userspace", "xray", "singbox", "i2p"):
            why.append(f"{active_mode.upper()} tunnel")
        target_str = ", ".join(why)
        return {
            "conflict": True,
            "gsa_present": gsa,
            "warp_mode": w_mode,
            "message": (
                f"WARP is connected in full-tunnel (TUN) mode, which takes over {target_str}. "
                "Switch WARP to Isolated (:40000) for per-app use, or disconnect WARP so your local Mac/PC and Tor work normally."
            ),
        }
    return {"conflict": False, "gsa_present": gsa, "warp_mode": w_mode, "message": ""}


def warp_action(action: str) -> tuple[bool, str]:
    wb = find_warp_cli()
    if not wb:
        return False, "Cloudflare warp-cli not found. Install Cloudflare WARP first."
    if action == "connect":
        scope = str(get_egress().get("warp_scope") or ("tun" if sys.platform == "darwin" else "isolated"))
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
    """Benchmark Cloudflare WireGuard endpoints and apply the fastest reachable one."""
    import clean_endpoint
    best = clean_endpoint.find_best_endpoint()
    if not best:
        return False, "No reachable Cloudflare WireGuard endpoint found."
    ep, ms = best
    ok, msg = clean_endpoint.set_custom_endpoint(ep)
    if ok:
        return True, f"Applied fastest endpoint {ep} ({ms} ms)"
    return False, msg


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
        import deck_tunnels
        if not deck_tunnels._find_bin("sing-box") or not deck_tunnels._find_bin("wgcf"):
            return False, "sing-box/wgcf not installed; install the WARP user-space engine first."
        return True, "Regenerates the wgcf key and restarts sing-box (brief proxy drop)."
    if mode == "xray":
        import deck_tunnels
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
        import deck_tunnels
        ok, msg = deck_tunnels.start_warp_userspace(rotate_key=True, rotate_endpoint=True)
    elif mode == "xray":
        import deck_tunnels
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


# --------------------------------------------------------------------------- SSH Dynamic Tunnel (-D)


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
    ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
    if not Path(ssh_bin).is_file():
        return False, "OpenSSH client (/usr/bin/ssh) not found."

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
                start_new_session=True,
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
            psutil.Process(pid).terminate()
        except Exception:
            pass
    DECK_SSH_PID_FILE.unlink(missing_ok=True)
    return True, "SSH tunnel stopped."


# --------------------------------------------------------------------------- Per-App & CLI Launcher


def _bundle_info(entry: Path) -> tuple[str, str, bool]:
    """Return (display_name, bundle_id, is_chromium_or_electron) for a .app bundle."""
    name = entry.stem
    bundle_id = ""
    plist_path = entry / "Contents" / "Info.plist"
    try:
        pl = plistlib.loads(plist_path.read_bytes())
        name = str(pl.get("CFBundleDisplayName") or pl.get("CFBundleName") or name)
        bundle_id = str(pl.get("CFBundleIdentifier") or "")
    except Exception:
        pass
    is_electron = (
        (entry / "Contents" / "Resources" / "app.asar").is_file()
        or (entry / "Contents" / "Frameworks" / "Electron Framework.framework").is_dir()
        or (entry / "Contents" / "Frameworks" / "Google Chrome Framework.framework").is_dir()
    )
    return name, bundle_id, is_electron


def _bundle_root_from_exe(exe_path: str) -> str:
    """Extract the top-level /Applications/*.app or ~/Applications/*.app root from an executable path."""
    if not exe_path:
        return ""
    marker = ".app/"
    idx = exe_path.find(marker)
    if idx == -1:
        return ""
    app_root = exe_path[: idx + 4]
    if app_root.startswith("/Applications/") or app_root.startswith(str(Path.home() / "Applications") + "/"):
        return app_root
    return ""


def _matching_app_processes(target: Path) -> list[Any]:
    """Return user-owned psutil.Process handles whose executable resides inside target .app."""
    import psutil

    resolved_prefix = str(target.resolve()).lower().rstrip("/") + "/"
    raw_prefix = str(target.expanduser()).lower().rstrip("/") + "/"
    uid = os.getuid()
    matched: list[Any] = []
    for proc in psutil.process_iter(["pid", "exe", "uids"]):
        try:
            uids = proc.info.get("uids")
            if uids is not None and uids.real != uid:
                continue
            exe = (proc.info.get("exe") or "").lower()
            if exe.startswith(resolved_prefix) or exe.startswith(raw_prefix):
                matched.append(proc)
        except Exception:
            continue
    return matched


def list_installed_apps() -> list[dict[str, Any]]:
    """Return installed macOS .app bundles from /Applications and ~/Applications."""
    apps: list[dict[str, Any]] = []
    seen: set[str] = set()
    for base in (Path("/Applications"), Path.home() / "Applications"):
        if not base.is_dir():
            continue
        for entry in sorted(base.iterdir(), key=lambda p: p.name.lower()):
            if entry.suffix.lower() != ".app" or not entry.is_dir():
                continue
            plist_path = entry / "Contents" / "Info.plist"
            if not plist_path.is_file():
                continue
            resolved = str(entry)
            if resolved in seen:
                continue
            seen.add(resolved)
            name, bundle_id, is_electron = _bundle_info(entry)
            apps.append({
                "name": name,
                "path": resolved,
                "bundle_id": bundle_id,
                "chromium_flags": is_electron,
            })
    return apps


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
    """Point OpenCode Desktop's background service at the current proxy.

    ``launch_app_through_proxy`` passes ``--proxy-server`` to the Electron app,
    but OpenCode 2.5 runs its model traffic in a separate long-lived
    ``opencode-cli serve`` process that only reads proxy settings from
    ``~/.config/opencode/service.json``. Leaving that file without proxy keys
    keeps model calls direct no matter how the app was launched. Existing
    credentials and unrelated keys are preserved.
    """
    import json as _json
    from ouc_common import SERVICE_FILE

    target_port = int(port or load_config().get("proxy_port", DECK_PROXY_PORT))
    proxy_url = f"http://127.0.0.1:{target_port}"
    try:
        data: dict[str, Any] = {}
        if SERVICE_FILE.is_file():
            raw = _json.loads(SERVICE_FILE.read_text(encoding="utf-8"))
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
        _atomic_write_text(SERVICE_FILE, _json.dumps(data, indent=2))
    except (OSError, ValueError, TypeError) as exc:
        return False, f"Could not wire OpenCode service.json to {proxy_url}: {exc}"
    return True, f"OpenCode service wired to {proxy_url}."


def launch_app_through_proxy(app_path: str, proxy_port: int | None = None, extra_args: str = "") -> tuple[bool, str]:
    """Launch a specific macOS .app with LaunchServices --env and Chromium proxy flags."""
    target = Path(app_path).expanduser()
    if not target.is_dir() or target.suffix.lower() != ".app":
        return False, "Select a valid .app bundle."
    if not (target / "Contents" / "Info.plist").is_file():
        return False, f"Invalid .app bundle: {target}"

    port = int(proxy_port or load_config().get("proxy_port", DECK_PROXY_PORT))
    proxy_url = f"http://127.0.0.1:{port}"
    _name, _bid, is_electron = _bundle_info(target)
    if "opencode" in f"{_name} {_bid} {target.name}".lower():
        # OpenCode 2.5 runs model traffic in a separate service process, so the
        # service file has to carry the proxy as well as the app flags.
        wire_opencode_service_proxy(port)
    else:
        sync_opencode_service_proxy(port)
    env_pairs = [
        f"HTTP_PROXY={proxy_url}",
        f"HTTPS_PROXY={proxy_url}",
        f"http_proxy={proxy_url}",
        f"https_proxy={proxy_url}",
        "NO_PROXY=127.0.0.1,localhost,::1",
        "no_proxy=127.0.0.1,localhost,::1",
    ]
    env = os.environ.copy()
    for pair in env_pairs:
        k, v = pair.split("=", 1)
        env[k] = v

    cmd = ["/usr/bin/open"]
    for pair in env_pairs:
        cmd.extend(["--env", pair])
    cmd.extend(["-n", "-a", str(target)])

    args_list: list[str] = []
    if is_electron:
        args_list.append(f"--proxy-server={proxy_url}")
    if extra_args.strip():
        args_list.extend(shlex.split(extra_args.strip()))
    if args_list:
        cmd.append("--args")
        cmd.extend(args_list)

    already_running = bool(_matching_app_processes(target))

    try:
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=20, check=False)
        if res.returncode != 0:
            return False, (res.stderr or res.stdout).strip() or f"open exited {res.returncode}"
        if is_electron and already_running:
            return True, f"Opened {target.name} (already running; use Relaunch via Proxy so --proxy-server={proxy_url} applies)"
        mode_note = "with --proxy-server + --env proxy" if is_electron else "with --env HTTP(S)_PROXY"
        return True, f"Launched {target.name} {mode_note} -> {proxy_url}"
    except Exception as exc:
        return False, str(exc)


def stop_app(app_path: str) -> tuple[bool, str]:
    """Terminate user-owned processes belonging to the given .app bundle."""
    target = Path(app_path).expanduser()
    if target.suffix.lower() != ".app":
        return False, "Select a valid .app bundle."
    if target.name.lower() == "tunneldeck.app":
        return False, "Refusing to terminate TunnelDeck itself."

    procs = _matching_app_processes(target)
    if not procs:
        return True, f"{target.name} is not currently running."

    name, bundle_id, _ = _bundle_info(target) if (target / "Contents" / "Info.plist").is_file() else (target.stem, "", False)
    if bundle_id or name:
        try:
            subprocess.run(
                ["/usr/bin/osascript", "-e", f'tell application "{name}" to quit'],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
        except Exception:
            pass

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and _matching_app_processes(target):
        time.sleep(0.2)

    remaining = _matching_app_processes(target)
    for proc in remaining:
        try:
            proc.terminate()
        except Exception:
            pass
    if remaining:
        time.sleep(0.6)
        for proc in _matching_app_processes(target):
            try:
                proc.kill()
            except Exception:
                pass
    still = _matching_app_processes(target)
    if still:
        return False, f"Stopped most processes of {target.name}, {len(still)} still exiting."
    return True, f"Stopped {target.name} ({len(procs)} process(es))."


def relaunch_app_through_proxy(app_path: str, proxy_port: int | None = None, extra_args: str = "") -> tuple[bool, str]:
    """Stop any running instance of a .app and launch it fresh through TunnelDeck."""
    ok_stop, stop_msg = stop_app(app_path)
    if not ok_stop:
        return False, stop_msg
    return launch_app_through_proxy(app_path, proxy_port=proxy_port, extra_args=extra_args)


def assign_app(app_path: str, extra_args: str = "") -> tuple[bool, str, list[dict[str, Any]]]:
    """Add or update an application in the persistent assigned_apps list."""
    target = Path(app_path).expanduser()
    if not target.is_dir() or target.suffix.lower() != ".app" or not (target / "Contents" / "Info.plist").is_file():
        return False, "Select a valid .app bundle to assign.", list_running_apps_and_proxy_stats()["assigned_apps"]
    name, bundle_id, _is_electron = _bundle_info(target)
    norm_path = str(target)
    cfg = load_config()
    items = [dict(x) for x in (cfg.get("assigned_apps") or []) if isinstance(x, dict) and x.get("path")]
    entry = {
        "path": norm_path,
        "name": name,
        "bundle_id": bundle_id,
        "extra_args": extra_args.strip(),
    }
    replaced = False
    for idx, cur in enumerate(items):
        if str(cur.get("path")) == norm_path:
            items[idx] = entry
            replaced = True
            break
    if not replaced:
        items.append(entry)
    save_config({"assigned_apps": items})
    verb = "Updated" if replaced else "Assigned"
    return True, f"{verb} {name} in Assigned Apps ({len(items)} total).", list_running_apps_and_proxy_stats()["assigned_apps"]


def unassign_app(app_path: str) -> tuple[bool, str, list[dict[str, Any]]]:
    """Remove an application from the persistent assigned_apps list."""
    norm_path = str(Path(app_path).expanduser())
    cfg = load_config()
    items = [dict(x) for x in (cfg.get("assigned_apps") or []) if isinstance(x, dict) and x.get("path")]
    filtered = [x for x in items if str(x.get("path")) != norm_path]
    save_config({"assigned_apps": filtered})
    removed = len(items) - len(filtered)
    msg = f"Removed {Path(norm_path).name} from Assigned Apps." if removed else "App was not in Assigned Apps."
    return True, msg, list_running_apps_and_proxy_stats()["assigned_apps"]


def launch_assigned_apps(relaunch: bool = False) -> tuple[bool, str, list[dict[str, Any]]]:
    """Launch (or relaunch) every app in assigned_apps through TunnelDeck."""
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


def list_running_apps_and_proxy_stats() -> dict[str, Any]:
    """Inspect user-owned running .app bundles, OpenCode CLI processes, and live proxy activity."""
    import psutil
    from ouc_common import RELAY_PORT, model_relay_wired

    cfg = load_config()
    port = int(cfg.get("proxy_port", DECK_PROXY_PORT))
    proxy_url = f"http://127.0.0.1:{port}"
    assigned_raw = [dict(x) for x in (cfg.get("assigned_apps") or []) if isinstance(x, dict) and x.get("path")]
    assigned_by_path = {str(x["path"]): x for x in assigned_raw}

    uid = os.getuid()
    now = time.time()
    groups: dict[str, dict[str, Any]] = {}
    active_proxy_sockets = 0

    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "cpu_percent", "memory_info", "create_time", "uids"]):
        try:
            uids = proc.info.get("uids")
            if uids is not None and uids.real != uid:
                continue
            pid = int(proc.info["pid"])
            pname = str(proc.info.get("name") or "")
            exe = str(proc.info.get("exe") or "")
            cmdline = proc.info.get("cmdline") or []
            cmd_joined = " ".join(cmdline)
            app_root = _bundle_root_from_exe(exe)
            is_opencode_cli = (not app_root) and (pname in ("opencode", "opencode-cli") or exe.endswith("/opencode"))
            if not app_root and not is_opencode_cli:
                continue

            key = app_root if app_root else f"cli:{exe or pname}"
            grp = groups.get(key)
            if grp is None:
                if app_root:
                    bname, _bid, is_elec = _bundle_info(Path(app_root))
                else:
                    bname, is_elec = f"{pname} (CLI)", False
                grp = {
                    "key": key,
                    "name": bname,
                    "path": app_root or exe,
                    "is_cli": is_opencode_cli,
                    "chromium_flags": is_elec,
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
            grp["cpu_percent"] += float(proc.info.get("cpu_percent") or 0.0)
            mem = proc.info.get("memory_info")
            if mem is not None:
                grp["memory_mb"] += float(mem.rss) / (1024 * 1024)
            ctime = float(proc.info.get("create_time") or now)
            if ctime < grp["earliest_start"]:
                grp["earliest_start"] = ctime

            if f"--proxy-server={proxy_url}" in cmd_joined or f"--proxy-server=127.0.0.1:{port}" in cmd_joined:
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
                est = [c for c in conns if getattr(c, "status", "") == "ESTABLISHED"]
                grp["active_connections"] += len(est)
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

    running_by_path = {r["path"]: r for r in running_list}
    assigned_enriched: list[dict[str, Any]] = []
    for item in assigned_raw:
        apath = str(item["path"])
        pobj = Path(apath)
        run = running_by_path.get(apath)
        _, _, is_elec = _bundle_info(pobj) if (pobj / "Contents" / "Info.plist").is_file() else ("", "", False)
        assigned_enriched.append({
            "path": apath,
            "name": str(item.get("name") or pobj.stem),
            "bundle_id": str(item.get("bundle_id") or ""),
            "extra_args": str(item.get("extra_args") or ""),
            "exists": pobj.is_dir(),
            "chromium_flags": is_elec,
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


def _curl_ip(proxy_url: str | None = None, timeout: float = 8.0) -> str:
    curl = shutil.which("curl") or "/usr/bin/curl"
    if not Path(curl).is_file():
        return ""
    env = os.environ.copy()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(k, None)
    cmd = [curl, "-sS", "--max-time", str(timeout)]
    if proxy_url:
        cmd.extend(["-x", proxy_url])
    else:
        cmd.extend(["--noproxy", "*"])
    cmd.append("https://api64.ipify.org")
    try:
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout + 2.0, check=False)
        if res.returncode == 0:
            ip = res.stdout.strip().splitlines()[0].strip()
            if ip and len(ip) <= 64:
                return ip
    except Exception:
        pass
    return ""


def compare_egress_ips(timeout: float = 8.0) -> dict[str, Any]:
    """Compare direct laptop egress IP against TunnelDeck proxy (:41990) egress IP concurrently."""
    from concurrent.futures import ThreadPoolExecutor

    cfg = load_config()
    port = int(cfg.get("proxy_port", DECK_PROXY_PORT))
    mode = str(cfg.get("active_tunnel") or get_egress().get("mode", "warp")).upper()
    listening = port_open(port)
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_direct = pool.submit(_curl_ip, None, timeout)
        f_proxy = pool.submit(_curl_ip, f"http://127.0.0.1:{port}", max(timeout, 12.0)) if listening else None
        direct_ip = f_direct.result()
        proxy_ip = f_proxy.result() if f_proxy is not None else ""
    different = bool(direct_ip and proxy_ip and direct_ip != proxy_ip)
    proxy_status_label = f"Proxy :{port}"
    if proxy_ip and direct_ip:
        note = "Isolated (different IP)" if different else "Same IP as laptop (check active tunnel)"
        msg = f"Laptop Direct: {direct_ip}  |  {proxy_status_label} ({mode}): {proxy_ip}  ({note})"
    elif proxy_ip:
        msg = f"{proxy_status_label} ({mode}): {proxy_ip}  |  Laptop Direct: unavailable"
    elif direct_ip:
        fail_reason = f"listening, upstream {mode} tunnel timed out" if listening else "offline (not listening)"
        msg = f"Laptop Direct: {direct_ip}  |  {proxy_status_label}: {fail_reason}"
    else:
        msg = "Could not resolve direct or proxy egress IP"
    return {
        "ok": bool(proxy_ip or direct_ip),
        "direct_ip": direct_ip,
        "proxy_ip": proxy_ip,
        "proxy_listening": listening,
        "mode": mode.lower(),
        "different": different,
        "proxy_port": port,
        "message": msg,
    }


def launch_cli_through_proxy(command: str, workdir: str = "~", proxy_port: int | None = None) -> tuple[bool, str]:
    """Open Terminal running any CLI command with HTTP_PROXY/HTTPS_PROXY set to TunnelDeck."""
    cmd_text = command.strip()
    if not cmd_text:
        return False, "Enter a CLI command (e.g. opencode, curl https://api.ipify.org, claude)."
    try:
        wd = Path(workdir or "~").expanduser().resolve(strict=True)
        if not wd.is_dir():
            return False, "Working directory is not a folder."
    except Exception as exc:
        return False, f"Invalid working directory: {exc}"

    port = int(proxy_port or load_config().get("proxy_port", DECK_PROXY_PORT))
    proxy_url = f"http://127.0.0.1:{port}"
    shell_line = (
        f"cd {shlex.quote(str(wd))} && "
        f"export HTTP_PROXY={shlex.quote(proxy_url)} HTTPS_PROXY={shlex.quote(proxy_url)} "
        f"http_proxy={shlex.quote(proxy_url)} https_proxy={shlex.quote(proxy_url)} "
        f"NO_PROXY=127.0.0.1,localhost,::1 && {cmd_text}"
    )
    apple_script = (
        'on run argv\n'
        '    tell application "Terminal"\n'
        '        activate\n'
        '        do script (item 1 of argv)\n'
        '    end tell\n'
        'end run'
    )
    try:
        res = subprocess.run(
            ["/usr/bin/osascript", "-e", apple_script, shell_line],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if res.returncode != 0:
            return False, (res.stderr or res.stdout).strip() or f"osascript exited {res.returncode}"
        return True, f"Opened Terminal running command via {proxy_url}"
    except Exception as exc:
        return False, str(exc)
