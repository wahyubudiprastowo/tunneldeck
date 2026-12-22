"""Per-app multi-instance proxy profiles for TunnelDeck (Windows).

Every configured profile belongs to an installed Windows app, reserves a local
listener hosted by the Keeper, and pins that listener to a route chosen from
TunnelDeck's existing tunnel options (primary tunnel, WARP user-space, Xray,
sing-box, Tor, I2P, SSH -D, or a custom proxy URL). Launching the profile gives
the app an isolated data tree and a dedicated local proxy route, so two
instances of the same app can run side by side through different exits.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import proxy_chain

APP_PROFILE_PORT_BASE = 42200
APP_PROFILE_SERVICE_PORT_BASE = 43300
APP_PROFILE_ROUTE_KEYS = (
    "primary",
    "warp_userspace",
    "xray",
    "singbox",
    "tor",
    "i2p",
    "ssh",
    "custom",
)


def _core():
    import deck_core_win

    return deck_core_win


def _profiles_root() -> Path:
    core = _core()
    return core.DECK_DIR / "app_profiles"


def _is_opencode_path(app_path: str) -> bool:
    core = _core()
    try:
        p = Path(str(app_path))
        return bool(core._is_opencode_desktop_proc(p.name, str(p)))
    except Exception:
        return False


def _is_chromium_path(app_path: str) -> bool:
    core = _core()
    try:
        return bool(core._is_chromium(str(app_path)))
    except Exception:
        return False


def _app_display_name(app_path: str) -> str:
    core = _core()
    exe = Path(str(app_path))
    known = core._installed_map().get(str(exe).lower())
    if known and known.get("name"):
        return str(known["name"])
    if _is_opencode_path(str(exe)):
        return "OpenCode Desktop"
    return exe.stem or exe.name


# --------------------------------------------------------------------------- route catalog


def app_route_catalog(cfg: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Return selectable routes with a live availability check for engines."""
    core = _core()
    import deck_tunnels_win as deck_tunnels
    import tor_manager

    config = cfg if cfg is not None else core.load_config()
    main_port = int(config.get("proxy_port", core.DECK_PROXY_PORT))
    ssh_port = int(config.get("ssh_local_port", core.DECK_SSH_DEFAULT_PORT))
    try:
        egress = core.get_egress()
    except Exception:
        egress = {}
    active_mode = str(config.get("active_tunnel") or egress.get("mode", "warp")).lower()
    tor_port = int(getattr(tor_manager, "TOR_DEFAULT_SOCKS_PORT", 9050))
    definitions = [
        {
            "key": "primary",
            "label": f"Primary TunnelDeck :{main_port}",
            "proxy": "",
            "port": main_port,
            "kind": "primary",
            "detail": f"Active tunnel: {active_mode.upper()}",
            "available": core.port_open(main_port),
        },
        {
            "key": "warp_userspace",
            "label": f"WARP User-Space :{deck_tunnels.WARP_USERSPACE_PORT}",
            "proxy": f"socks5://127.0.0.1:{deck_tunnels.WARP_USERSPACE_PORT}",
            "port": int(deck_tunnels.WARP_USERSPACE_PORT),
            "kind": "engine",
            "detail": "Cloudflare WARP user-space SOCKS5",
            "available": core.port_open(int(deck_tunnels.WARP_USERSPACE_PORT)),
        },
        {
            "key": "xray",
            "label": f"Xray :{deck_tunnels.XRAY_SOCKS_PORT}",
            "proxy": f"socks5://127.0.0.1:{deck_tunnels.XRAY_SOCKS_PORT}",
            "port": int(deck_tunnels.XRAY_SOCKS_PORT),
            "kind": "engine",
            "detail": "Xray local SOCKS5",
            "available": core.port_open(int(deck_tunnels.XRAY_SOCKS_PORT)),
        },
        {
            "key": "singbox",
            "label": f"sing-box :{deck_tunnels.SINGBOX_PROFILE_PORT}",
            "proxy": f"socks5://127.0.0.1:{deck_tunnels.SINGBOX_PROFILE_PORT}",
            "port": int(deck_tunnels.SINGBOX_PROFILE_PORT),
            "kind": "engine",
            "detail": "sing-box profile local SOCKS5",
            "available": core.port_open(int(deck_tunnels.SINGBOX_PROFILE_PORT)),
        },
        {
            "key": "tor",
            "label": f"Tor :{tor_port}",
            "proxy": f"socks5://127.0.0.1:{tor_port}",
            "port": tor_port,
            "kind": "engine",
            "detail": "Portable Tor local SOCKS5",
            "available": core.port_open(tor_port),
        },
        {
            "key": "i2p",
            "label": f"I2P :{deck_tunnels.I2PD_HTTP_PORT}",
            "proxy": f"http://127.0.0.1:{deck_tunnels.I2PD_HTTP_PORT}",
            "port": int(deck_tunnels.I2PD_HTTP_PORT),
            "kind": "engine",
            "detail": "I2P local HTTP proxy",
            "available": core.port_open(int(deck_tunnels.I2PD_HTTP_PORT)),
        },
        {
            "key": "ssh",
            "label": f"SSH -D :{ssh_port}",
            "proxy": f"socks5://127.0.0.1:{ssh_port}",
            "port": ssh_port,
            "kind": "engine",
            "detail": "SSH dynamic SOCKS5 tunnel",
            "available": core.port_open(ssh_port),
        },
        {
            "key": "custom",
            "label": "Custom proxy URL…",
            "proxy": "",
            "port": 0,
            "kind": "custom",
            "detail": "Any socks5:// or http:// proxy URL",
            "available": True,
        },
    ]
    return definitions


def _infer_route_key(raw_proxy: str) -> str:
    raw = (raw_proxy or "").strip()
    if not raw:
        return "primary"
    low = raw.lower()
    for route in app_route_catalog():
        if route.get("kind") == "engine" and str(route.get("proxy") or "").lower() == low:
            return str(route["key"])
    return "custom"


def resolve_app_route(
    route_key: str,
    proxy: str = "",
) -> tuple[bool, str, str, str]:
    """Validate a route selection.

    Returns ``(ok, error, route_key, stored_proxy)``. Built-in routes store no
    proxy URL (the actual URL is resolved from the current engine config);
    custom routes store the validated proxy URL.
    """
    core = _core()
    key = str(route_key or "").strip().lower()
    raw = str(proxy or "").strip()
    if key and "://" in key and not raw:
        raw = key
        key = "custom"
    if not key:
        key = _infer_route_key(raw)
    if key not in APP_PROFILE_ROUTE_KEYS:
        return False, f"Unknown route option: {route_key}", key, raw
    if key == "custom":
        if not raw:
            return False, "Enter a proxy URL for the custom route (socks5://host:port or http://host:port).", key, raw
        ok, _entries, err = core._validate_profile_proxy(raw)
        if not ok:
            return False, err, key, raw
        return True, "", "custom", raw
    return True, "", key, ""


# --------------------------------------------------------------------------- config storage


def _reserved_listener_ports(core) -> set[int]:
    cfg = core.load_config()
    main_port = int(cfg.get("proxy_port", core.DECK_PROXY_PORT))
    reserved = {main_port, core.DECK_PROXY_PORT, 41987, 41988, 28894}
    try:
        for legacy in core.get_opencode_profiles():
            port = int(legacy.get("port") or 0)
            if port:
                reserved.add(port)
    except Exception:
        pass
    # Legacy isolated OpenCode service ports occupy 43100+, while generic
    # service ports start at 43300. Keep both bands away from app listeners.
    reserved.update(range(43100, 43300))
    return reserved


def get_app_profiles() -> list[dict[str, Any]]:
    """Return configured per-app instances, allocating stable listener ports."""
    core = _core()
    cfg = core.load_config()
    raw = cfg.get("app_profiles")
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    if isinstance(raw, list):
        for idx, entry in enumerate(raw):
            if not isinstance(entry, dict):
                continue
            app_path = str(entry.get("app_path") or "").strip()
            if not app_path:
                continue
            pid = core._slug_profile_id(entry.get("id"), f"app-{idx + 1}")
            if pid in seen_ids:
                pid = f"{pid}-{idx + 1}"
            seen_ids.add(pid)
            route_key = str(entry.get("route") or "").strip().lower()
            stored_proxy = str(entry.get("proxy") or "").strip()
            if route_key not in APP_PROFILE_ROUTE_KEYS:
                route_key = _infer_route_key(stored_proxy)
            if route_key != "custom":
                stored_proxy = ""
            app_name = str(entry.get("app_name") or "").strip() or _app_display_name(app_path)
            name = str(entry.get("name") or "").strip()[:60] or app_name
            items.append({
                "id": pid,
                "app_path": app_path,
                "app_name": app_name,
                "name": name,
                "route": route_key,
                "proxy": stored_proxy,
                "port": core._coerce_profile_port(entry.get("port")) or 0,
            })

    reserved = _reserved_listener_ports(core)
    used: set[int] = set()
    for item in items:
        port = int(item.get("port") or 0)
        if port and port not in used and port not in reserved:
            used.add(port)
        else:
            item["port"] = 0
    for item in items:
        if int(item.get("port") or 0):
            continue
        candidate = APP_PROFILE_PORT_BASE
        while candidate in used or candidate in reserved:
            candidate += 1
        if candidate <= 65535:
            item["port"] = candidate
            used.add(candidate)
        else:
            item["port"] = 0
    return items


def _save_app_profiles(profiles: list[dict[str, Any]]) -> None:
    core = _core()
    clean = [
        {
            "id": str(p["id"]),
            "app_path": str(p["app_path"]),
            "app_name": str(p.get("app_name") or Path(str(p["app_path"])).stem),
            "name": str(p.get("name") or p.get("app_name") or p["id"]),
            "route": str(p.get("route") or "primary"),
            "proxy": str(p.get("proxy") or "").strip() if p.get("route") == "custom" else "",
            "port": int(p.get("port") or 0),
        }
        for p in profiles
    ]
    core.save_config({"app_profiles": clean})


def get_app_profile(profile_id: str) -> dict[str, Any] | None:
    wanted = str(profile_id or "").strip().lower()
    for profile in get_app_profiles():
        if profile["id"] == wanted:
            return profile
    return None


# --------------------------------------------------------------------------- profile paths & routes


def app_profile_dir(profile: dict[str, Any]) -> Path:
    return _profiles_root() / str(profile["id"])


def app_profile_instance_file(profile: dict[str, Any]) -> Path:
    return app_profile_dir(profile) / "instance.json"


def app_profile_proxy_state_file(profile: dict[str, Any]) -> Path:
    return app_profile_dir(profile) / "proxy_state.json"


def app_profile_service_file(profile: dict[str, Any]) -> Path:
    return app_profile_dir(profile) / "config" / "opencode" / "service.json"


def app_profile_route_info(
    profile: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    catalog: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Resolve one profile's route into listener and egress details."""
    core = _core()
    config = cfg if cfg is not None else core.load_config()
    main_port = int(config.get("proxy_port", core.DECK_PROXY_PORT))
    key = str(profile.get("route") or "").strip().lower()
    raw = str(profile.get("proxy") or "").strip()
    if key not in APP_PROFILE_ROUTE_KEYS:
        key = _infer_route_key(raw)
    listener_port = int(profile.get("port") or 0)
    info: dict[str, Any] = {
        "key": key,
        "label": "",
        "proxy": "",
        "port": listener_port,
        "dedicated": False,
        "proxy_url": "",
        "available": True,
        "upstream_up": True,
        "error": "",
        "egress": None,
    }
    if key == "primary":
        info.update({
            "label": f"Primary TunnelDeck :{main_port}",
            "port": main_port,
            "proxy_url": f"http://127.0.0.1:{main_port}",
            "upstream_up": core.port_open(main_port),
            "available": core.port_open(main_port),
        })
        return info

    info["dedicated"] = True
    if listener_port <= 0:
        info["error"] = "No local listener port allocated for this profile."
        info["available"] = False
        info["upstream_up"] = False
        return info
    info["proxy_url"] = f"http://127.0.0.1:{listener_port}"

    if key == "custom":
        info["label"] = "Custom proxy"
        if not raw:
            info["error"] = "Custom route needs a proxy URL."
            info["available"] = False
            info["upstream_up"] = False
            return info
        ok, entries, err = core._validate_profile_proxy(raw)
        if not ok:
            info["error"] = err
            info["available"] = False
            info["upstream_up"] = False
            return info
        first = proxy_chain._parse_proxy_entry(entries[0])
        assert first is not None
        info["label"] = f"Custom -> {raw}"
        info["proxy"] = raw
        info["egress"] = {
            "mode": "custom",
            "warp_scope": "isolated",
            "custom_proxy": raw,
            "custom_type": str(first.get("type") or "socks5"),
        }
        try:
            info["upstream_up"] = bool(core.custom_proxy_reachable(raw))
        except Exception:
            info["upstream_up"] = False
        info["available"] = True
        return info

    routes = catalog if catalog is not None else app_route_catalog(config)
    match = next((r for r in routes if str(r.get("key")) == key), None)
    if match is None or not match.get("proxy"):
        info["label"] = key
        info["error"] = f"Route option '{key}' is not available."
        info["available"] = False
        info["upstream_up"] = False
        return info
    proxy_raw = str(match["proxy"])
    first = proxy_chain._parse_proxy_entry(proxy_raw)
    if first is None:
        info["label"] = str(match.get("label") or key)
        info["error"] = f"Route '{key}' has an invalid proxy URL."
        info["available"] = False
        info["upstream_up"] = False
        return info
    info["label"] = str(match.get("label") or key)
    info["proxy"] = proxy_raw
    info["available"] = bool(match.get("available"))
    info["upstream_up"] = bool(match.get("available"))
    info["egress"] = {
        "mode": "custom",
        "warp_scope": "isolated",
        "custom_proxy": proxy_raw,
        "custom_type": str(first.get("type") or "socks5"),
    }
    return info


def app_profile_fingerprint(profile: dict[str, Any]) -> str:
    try:
        info = app_profile_route_info(profile)
        egress = info.get("egress")
        effective = {
            "key": info.get("key"),
            "label": info.get("label"),
            "proxy": info.get("proxy"),
            "port": info.get("port"),
            "egress": egress,
        }
    except Exception:
        effective = {"invalid": True}
    return json.dumps(
        {
            "id": str(profile.get("id") or ""),
            "app": str(profile.get("app_path") or ""),
            "port": int(profile.get("port") or 0),
            "route": profile.get("route"),
            "proxy": profile.get("proxy"),
            "effective": effective,
        },
        sort_keys=True,
    )


def app_profile_service_port(profile: dict[str, Any]) -> int | None:
    """Pick a stable OpenCode background-service port for an isolated profile."""
    core = _core()
    if not _is_opencode_path(str(profile.get("app_path") or "")):
        return None
    profiles = get_app_profiles()
    cfg = core.load_config()
    reserved = {
        int(cfg.get("proxy_port", core.DECK_PROXY_PORT)),
        core.DECK_PROXY_PORT,
        41987,
        41988,
        28894,
    }
    reserved.update(range(43100, 43300))
    for item in profiles:
        reserved.add(int(item.get("port") or 0))
    other_ports: set[int] = set()
    for item in profiles:
        if str(item.get("id")) == str(profile.get("id")):
            continue
        path = app_profile_service_file(item)
        try:
            if path.is_file():
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and raw.get("port") is not None:
                    other_ports.add(int(raw["port"]))
        except Exception:
            pass
    path = app_profile_service_file(profile)
    existing = 0
    try:
        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("port") is not None:
                existing = int(raw["port"])
    except Exception:
        existing = 0
    if (
        existing
        and 1 <= existing <= 65535
        and existing not in reserved
        and existing not in other_ports
    ):
        return existing
    candidate = APP_PROFILE_SERVICE_PORT_BASE
    while candidate <= 65535 and (candidate in reserved or candidate in other_ports):
        candidate += 1
    return candidate if candidate <= 65535 else None


def app_profile_env(
    profile: dict[str, Any],
    proxy_url: str | None = None,
) -> dict[str, str]:
    """Build an isolated environment for one app instance."""
    env = os.environ.copy()
    root = app_profile_dir(profile)
    is_opencode = _is_opencode_path(str(profile.get("app_path") or ""))
    appdata = root / "appdata"
    config = root / "config"
    data = root / "data"
    state = root / "state"
    folders = [appdata, config, data, state]
    if not is_opencode:
        folders.append(root / "localappdata")
        folders.append(root / "user-data")
    for folder in folders:
        folder.mkdir(parents=True, exist_ok=True)
    env["APPDATA"] = str(appdata)
    if not is_opencode:
        env["LOCALAPPDATA"] = str(root / "localappdata")
    env["XDG_CONFIG_HOME"] = str(config)
    env["XDG_DATA_HOME"] = str(data)
    env["XDG_STATE_HOME"] = str(state)
    env["TUNNELDECK_APP_PROFILE"] = str(profile.get("id") or "")
    if proxy_url:
        for key in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ):
            env[key] = proxy_url
        for key in ("NO_PROXY", "no_proxy"):
            env[key] = "127.0.0.1,localhost,::1"
    return env


def read_app_profile_proxy_state(profile: dict[str, Any]) -> dict[str, Any]:
    path = app_profile_proxy_state_file(profile)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def write_app_profile_proxy_state(
    profile: dict[str, Any],
    fingerprint: str,
    port: int,
    route: str,
) -> None:
    core = _core()
    data = {
        "pid": os.getpid(),
        "port": int(port),
        "route": route,
        "fingerprint": fingerprint,
        "updated": time.time(),
    }
    try:
        core._atomic_write_text(
            app_profile_proxy_state_file(profile),
            json.dumps(data, indent=2),
        )
    except OSError:
        pass


# --------------------------------------------------------------------------- process ownership


def _app_profile_pids(
    profile: dict[str, Any],
    app_path: str | None = None,
) -> list[int]:
    """Return processes belonging to one app profile.

    Chromium/Electron and OpenCode processes carry
    ``--tunneldeck-profile=<id>``; every launch also records its root PID in
    ``instance.json``. Processes owned by another profile are protected so
    Stop/Relaunch never touches a sibling instance.
    """
    try:
        import psutil
    except Exception:
        return []
    core = _core()
    target_id = str(profile.get("id") or "")
    target_raw = str(app_path or profile.get("app_path") or "")
    try:
        target_exe = str(Path(target_raw).resolve()).lower()
    except OSError:
        target_exe = str(Path(target_raw)).lower()
    rows: list[dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            info = proc.info or {}
            pid = int(info.get("pid") or getattr(proc, "pid", 0) or 0)
            if not pid:
                continue
            pexe = str(info.get("exe") or "")
            if pexe:
                try:
                    resolved = str(Path(pexe).resolve()).lower()
                except OSError:
                    resolved = pexe.lower()
                if resolved != target_exe:
                    continue
            cmd = list(info.get("cmdline") or [])
            marker = core._opencode_profile_marker(cmd)
            if not marker and pexe:
                # Win32 apps that do not accept Chromium flags still inherit
                # TUNNELDECK_APP_PROFILE in their environment. Read it only for
                # processes belonging to the target executable.
                try:
                    env_marker = str(
                        proc.environ().get("TUNNELDECK_APP_PROFILE") or ""
                    ).strip().lower()
                    if env_marker:
                        marker = env_marker
                except Exception:
                    pass
        except Exception:
            continue
        rows.append({"pid": pid, "marker": marker})
    if not rows:
        return []
    known = {row["pid"] for row in rows}

    def children(root_pids: set[int]) -> set[int]:
        found: set[int] = set()
        for root in root_pids:
            try:
                for child in psutil.Process(root).children(recursive=True):
                    found.add(int(child.pid))
            except Exception:
                continue
        return found

    others = [p for p in get_app_profiles() if str(p.get("id")) != target_id]
    other_ids = {str(p.get("id")) for p in others}
    protected_roots: set[int] = {
        row["pid"] for row in rows if row["marker"] in other_ids
    }
    for other in others:
        try:
            inst = json.loads(
                app_profile_instance_file(other).read_text(encoding="utf-8")
            )
            pid = int(inst.get("pid") or 0)
            if pid in known:
                protected_roots.add(pid)
        except Exception:
            pass
    protected = protected_roots | (known & children(protected_roots))

    tracked_root = 0
    try:
        inst = json.loads(
            app_profile_instance_file(profile).read_text(encoding="utf-8")
        )
        pid = int(inst.get("pid") or 0)
        if pid in known:
            tracked_root = pid
    except Exception:
        pass
    tracked_tree: set[int] = set()
    if tracked_root:
        tracked_tree = {tracked_root} | (known & children({tracked_root}))

    matched: set[int] = set()
    marker_roots: set[int] = set()
    for row in rows:
        pid = row["pid"]
        marker = row["marker"]
        if marker == target_id:
            matched.add(pid)
            marker_roots.add(pid)
        elif pid in tracked_tree:
            matched.add(pid)
        elif marker:
            # Another profile owns this process.
            continue
        # Unmarked processes belong to the normal/primary app launch.
    matched |= known & children(marker_roots | tracked_tree)
    matched -= protected
    return sorted(pid for pid in matched if pid in known)


def protected_app_profile_processes(app_path: str) -> set[int]:
    """Return process trees owned by app profiles for ``app_path``.

    Generic App Launcher actions (Launch/Stop/Relaunch via Proxy) operate on
    the normal app launch and must leave isolated profile instances alone.
    """
    core = _core()
    try:
        target = str(Path(app_path).resolve()).lower()
    except OSError:
        target = str(Path(app_path)).lower()
    protected: set[int] = set()
    try:
        profiles = get_app_profiles()
    except Exception:
        return protected
    for profile in profiles:
        try:
            same = str(Path(profile["app_path"]).resolve()).lower() == target
        except OSError:
            same = str(profile["app_path"]).lower() == target
        if not same:
            continue
        roots = _app_profile_pids(profile, app_path)
        if roots:
            protected.update(core._opencode_profile_process_tree(roots))
    return protected


def _terminate_app_profile_processes(
    profile: dict[str, Any],
    app_path: str | None = None,
) -> tuple[int, str]:
    core = _core()
    root_pids = _app_profile_pids(profile, app_path)
    name = str(profile.get("name") or profile.get("id") or "App")
    if not root_pids:
        return 0, f"{name} is not currently running."
    try:
        import psutil
    except Exception:
        return 0, "psutil is unavailable; cannot stop the app instance."
    pids = core._opencode_profile_process_tree(root_pids)
    for pid in reversed(pids):
        try:
            psutil.Process(pid).terminate()
        except Exception:
            pass
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and _app_profile_pids(profile, app_path):
        time.sleep(0.2)
    remaining_roots = _app_profile_pids(profile, app_path)
    remaining = (
        core._opencode_profile_process_tree(remaining_roots)
        if remaining_roots
        else []
    )
    for pid in remaining:
        try:
            psutil.Process(pid).kill()
        except Exception:
            pass
    if remaining:
        time.sleep(0.3)
    if _app_profile_pids(profile, app_path):
        return len(root_pids), f"Stopped some processes of {name}, some are still exiting."
    return len(root_pids), f"Stopped {name} ({len(pids)} process(es))."


def _stop_opencode_service_for_profile(
    profile: dict[str, Any],
    env: dict[str, str] | None = None,
) -> str:
    """Stop the private OpenCode CLI service for one generic app profile."""
    service_file = app_profile_service_file(profile)
    if not service_file.is_file():
        return ""
    from ouc_common import (
        find_opencode_cli,
        find_opencode_desktop_cli,
        opencode_command,
        run_hidden,
    )

    try:
        cli_path = find_opencode_desktop_cli(env=env) or find_opencode_cli()
    except TypeError:
        cli_path = find_opencode_cli()
    if not cli_path:
        return " OpenCode CLI service was not found; desktop proxy will still be applied."
    try:
        result = run_hidden(
            opencode_command(cli_path, ["service", "stop"]),
            timeout=15.0,
            env=env,
        )
    except Exception as exc:
        return f" OpenCode service stop failed: {exc}"
    if result.returncode == 0:
        return " OpenCode background service stopped."
    detail = (result.stderr or result.stdout or "").strip()
    return " OpenCode service stop was not confirmed" + (f": {detail}" if detail else ".")


# --------------------------------------------------------------------------- readiness & status


def wait_app_profile_proxy(
    profile: dict[str, Any],
    timeout: float = 6.0,
) -> tuple[bool, str]:
    """Wait until this profile's selected route/listener is ready to launch."""
    core = _core()
    info = app_profile_route_info(profile)
    if info.get("error"):
        return False, str(info["error"])
    port = int(info.get("port") or 0)
    if not info.get("dedicated"):
        if core.port_open(port):
            return True, ""
        return (
            False,
            f"TunnelDeck proxy :{port} is offline. Start the Keeper and confirm "
            f"the selected tunnel is running before launching {profile['name']}.",
        )
    if info.get("key") != "custom" and not info.get("upstream_up"):
        return (
            False,
            f"{info['label']} is not running. Start that tunnel option in "
            "Tunnels & Proxy, then try again.",
        )
    fingerprint = app_profile_fingerprint(profile)
    deadline = time.monotonic() + max(0.1, float(timeout))
    state = read_app_profile_proxy_state(profile)
    while True:
        latest = read_app_profile_proxy_state(profile)
        if latest:
            state = latest
        if (
            str(state.get("fingerprint") or "") == fingerprint
            and core.port_open(port)
        ):
            return True, ""
        if time.monotonic() >= deadline:
            break
        time.sleep(0.25)
    if core.port_open(port):
        return (
            False,
            f"Profile proxy :{port} is still switching to the selected route. "
            "Wait a moment and try again (or restart the Keeper).",
        )
    return (
        False,
        f"Profile proxy :{port} is offline. The Keeper hosts this listener; "
        "start or restart the Keeper and try again.",
    )


def list_app_profiles_status() -> list[dict[str, Any]]:
    core = _core()
    cfg = core.load_config()
    catalog = app_route_catalog(cfg)
    status: list[dict[str, Any]] = []
    for profile in get_app_profiles():
        is_opencode = _is_opencode_path(str(profile.get("app_path") or ""))
        is_chromium = _is_chromium_path(str(profile.get("app_path") or ""))
        try:
            info = app_profile_route_info(profile, cfg, catalog)
        except Exception as exc:
            info = {
                "key": profile.get("route") or "",
                "label": f"Invalid route: {exc}",
                "proxy": "",
                "port": int(profile.get("port") or 0),
                "dedicated": bool(profile.get("route") != "primary"),
                "proxy_url": "",
                "available": False,
                "upstream_up": False,
                "error": str(exc),
                "egress": None,
            }
        error = str(info.get("error") or "")
        dedicated = bool(info.get("dedicated"))
        port = int(info.get("port") or 0)
        listener_up = False if error or not port else core.port_open(port)
        fingerprint = app_profile_fingerprint(profile)
        state = read_app_profile_proxy_state(profile) if dedicated else {}
        pending = bool(
            dedicated
            and not error
            and state
            and str(state.get("fingerprint") or "") != fingerprint
        )
        pids = _app_profile_pids(profile)
        service_port: int | None = None
        if is_opencode:
            try:
                service_port = app_profile_service_port(profile)
            except Exception:
                service_port = None
        status.append({
            "id": profile["id"],
            "app_path": profile["app_path"],
            "app_name": profile["app_name"],
            "name": profile["name"],
            "route": str(info.get("key") or profile.get("route") or ""),
            "route_label": str(info.get("label") or ""),
            "proxy": str(info.get("proxy") or ""),
            "proxy_url": str(info.get("proxy_url") or ""),
            "port": port,
            "dedicated": dedicated,
            "listener_up": listener_up,
            "listener_pending": pending,
            "upstream_up": bool(info.get("upstream_up")),
            "available": bool(info.get("available")),
            "error": error,
            "isolated": True,
            "profile_dir": str(app_profile_dir(profile)),
            "service_file": str(app_profile_service_file(profile)) if is_opencode else "",
            "service_port": service_port,
            "running": bool(pids),
            "pids": pids,
            "is_opencode": is_opencode,
            "chromium": is_chromium,
            "multi_instance": bool(is_opencode or is_chromium),
            "isolation": (
                "opencode-profile"
                if is_opencode
                else ("chromium-user-data" if is_chromium else "env-only")
            ),
        })
    return status


# --------------------------------------------------------------------------- profile CRUD


def add_app_profile(
    app_path: str = "",
    name: str = "",
    route: str = "primary",
    proxy: str = "",
) -> tuple[bool, str, list[dict[str, Any]]]:
    core = _core()
    raw_path = str(app_path or "").strip()
    if not raw_path:
        return False, "Select an installed app first.", get_app_profiles()
    exe = Path(raw_path).expanduser()
    if not exe.is_file():
        return False, f"Application file not found: {exe}", get_app_profiles()
    if exe.suffix.lower() != ".exe":
        return False, "Select a Windows .exe application.", get_app_profiles()
    ok, err, route_key, stored_proxy = resolve_app_route(route, proxy)
    if not ok:
        return False, err, get_app_profiles()
    profiles = get_app_profiles()
    app_name = _app_display_name(str(exe))
    same_app = sum(
        1 for p in profiles
        if str(p.get("app_path") or "").lower() == str(exe).lower()
    )
    label = (name or "").strip()[:60] or f"{app_name} #{same_app + 1}"
    existing_ids = {str(p["id"]) for p in profiles}
    idx = 1
    while f"app-{idx}" in existing_ids:
        idx += 1
    reserved = _reserved_listener_ports(core) | {
        int(p.get("port") or 0) for p in profiles
    }
    candidate = APP_PROFILE_PORT_BASE
    while candidate in reserved and candidate <= 65535:
        candidate += 1
    if candidate > 65535:
        return False, "No free local port available for another app listener.", profiles
    profile = {
        "id": f"app-{idx}",
        "app_path": str(exe),
        "app_name": app_name,
        "name": label,
        "route": route_key,
        "proxy": stored_proxy,
        "port": candidate,
    }
    profiles.append(profile)
    _save_app_profiles(profiles)
    info = app_profile_route_info(profile)
    if info.get("dedicated"):
        route_note = f"route {info['label']}"
        if info.get("proxy"):
            route_note += f" -> {info['proxy']}"
        route_note += f" on dedicated listener :{candidate}"
    else:
        route_note = f"via {info['label']}"
    if info.get("key") != "custom" and not info.get("available"):
        route_note += " (currently offline; start that tunnel before launching)"
    return (
        True,
        f"Added {profile['name']} for {app_name} ({route_note}).",
        get_app_profiles(),
    )


def update_app_profile(
    profile_id: str,
    name: str | None = None,
    route: str | None = None,
    proxy: str | None = None,
) -> tuple[bool, str, list[dict[str, Any]]]:
    profiles = get_app_profiles()
    wanted = str(profile_id or "").strip().lower()
    found = next((p for p in profiles if p["id"] == wanted), None)
    if found is None:
        return False, f"App instance '{profile_id}' was not found.", profiles
    changes: list[str] = []
    if route is not None or proxy is not None:
        candidate_route = route if route is not None else ""
        candidate_proxy = proxy if proxy is not None else ""
        ok, err, route_key, stored_proxy = resolve_app_route(
            candidate_route, candidate_proxy
        )
        if not ok:
            return False, err, profiles
        if route_key != found["route"] or stored_proxy != found["proxy"]:
            found["route"] = route_key
            found["proxy"] = stored_proxy
            changes.append(f"route -> {route_key}")
    if name is not None and str(name).strip():
        new_name = str(name).strip()[:60]
        if new_name != found["name"]:
            found["name"] = new_name
            changes.append("name")
    if not changes:
        return True, f"{found['name']} unchanged.", profiles
    _save_app_profiles(profiles)
    return True, f"Updated {found['name']} ({', '.join(changes)}).", get_app_profiles()


def remove_app_profile(
    profile_id: str,
) -> tuple[bool, str, list[dict[str, Any]]]:
    profiles = get_app_profiles()
    wanted = str(profile_id or "").strip().lower()
    profile = next((p for p in profiles if p["id"] == wanted), None)
    if profile is None:
        return False, f"App instance '{profile_id}' was not found.", profiles
    try:
        stop_app_profile(wanted)
    except Exception:
        pass
    remaining = [p for p in profiles if p["id"] != wanted]
    _save_app_profiles(remaining)
    return (
        True,
        f"Removed {profile['name']} (profile files kept in {app_profile_dir(profile)}).",
        get_app_profiles(),
    )


# --------------------------------------------------------------------------- launch / stop


def launch_app_profile(
    profile_id: str,
    relaunch: bool = False,
) -> tuple[bool, str]:
    core = _core()
    profile = get_app_profile(profile_id)
    if profile is None:
        return False, f"App instance '{profile_id}' was not found."
    app_path = Path(profile["app_path"]).expanduser()
    if not app_path.is_file() or app_path.suffix.lower() != ".exe":
        return False, f"Application file not found: {app_path}"
    info = app_profile_route_info(profile)
    if info.get("error"):
        return False, str(info["error"])
    ready, wait_msg = wait_app_profile_proxy(
        profile, timeout=6.0 if info.get("dedicated") else 0.0
    )
    if not ready:
        return False, wait_msg

    existing = _app_profile_pids(profile, str(app_path))
    if existing and not relaunch:
        pid_note = ", ".join(str(p) for p in existing[:4])
        return (
            True,
            f"{profile['name']} is already running (PID {pid_note}). "
            f"Use Relaunch to apply {info['proxy_url']}.",
        )

    proxy_url = str(info["proxy_url"])
    env = app_profile_env(profile, proxy_url)
    root = app_profile_dir(profile)
    is_opencode = _is_opencode_path(str(app_path))
    is_chromium = _is_chromium_path(str(app_path))
    service_note = ""
    stop_note = ""
    if is_opencode:
        service_note = _stop_opencode_service_for_profile(profile, env)
    if relaunch and existing:
        _count, stop_note = _terminate_app_profile_processes(profile, str(app_path))

    args: list[str] = []
    if is_opencode:
        service_port = app_profile_service_port(profile)
        if service_port is None:
            return False, "No free local port available for the OpenCode background service."
        service_file = app_profile_service_file(profile)
        wired, wire_msg = core.wire_opencode_service_proxy(
            int(info["port"]),
            env=env,
            service_file=service_file,
            service_port=service_port,
        )
        if not wired:
            return False, wire_msg
        service_note += f" {wire_msg}"
        args = [
            f"--proxy-server={proxy_url}",
            f"--tunneldeck-profile={profile['id']}",
        ]
    else:
        known = core._installed_map().get(str(app_path).lower(), {})
        args = core._split_args(str(known.get("args") or ""))
        if is_chromium:
            user_data = root / "user-data"
            user_data.mkdir(parents=True, exist_ok=True)
            args.extend([
                f"--proxy-server={proxy_url}",
                f"--user-data-dir={user_data}",
                f"--tunneldeck-profile={profile['id']}",
            ])

    try:
        proc = subprocess.Popen(
            [str(app_path), *args],
            cwd=str(app_path.parent),
            env=env,
            creationflags=core.CREATE_NO_WINDOW,
            close_fds=True,
        )
    except Exception as exc:
        return False, str(exc)

    pid = getattr(proc, "pid", None)
    try:
        core._atomic_write_text(
            app_profile_instance_file(profile),
            json.dumps(
                {
                    "pid": pid if isinstance(pid, int) else 0,
                    "app_path": str(app_path),
                    "proxy_url": proxy_url,
                    "route": info.get("key"),
                    "port": int(info.get("port") or 0),
                    "started": time.time(),
                },
                indent=2,
            ),
        )
    except Exception:
        pass

    if is_opencode:
        isolation_note = f"Isolated profile: {root}."
    elif is_chromium:
        isolation_note = f"Isolated Chromium/Electron profile: {root}."
    else:
        isolation_note = (
            f"Isolated env: {root} (this app may still share a single-instance lock)."
        )
    message = (
        f"Launched {profile['name']} [{profile['app_name']}] via {proxy_url} "
        f"({info['label']}). {isolation_note} {service_note}"
    )
    if stop_note:
        message += f" {stop_note}"
    return True, " ".join(message.split())


def relaunch_app_profile(profile_id: str) -> tuple[bool, str]:
    return launch_app_profile(profile_id, relaunch=True)


def stop_app_profile(profile_id: str) -> tuple[bool, str]:
    core = _core()
    profile = get_app_profile(profile_id)
    if profile is None:
        return False, f"App instance '{profile_id}' was not found."
    env: dict[str, str] | None = None
    service_note = ""
    if _is_opencode_path(str(profile.get("app_path") or "")):
        try:
            info = app_profile_route_info(profile)
            env = app_profile_env(profile, info.get("proxy_url") or None)
        except Exception:
            env = app_profile_env(profile)
        service_note = _stop_opencode_service_for_profile(profile, env)
    _count, stop_note = _terminate_app_profile_processes(
        profile, str(profile.get("app_path") or "")
    )
    try:
        app_profile_instance_file(profile).unlink(missing_ok=True)
    except OSError:
        pass
    return True, f"{stop_note}{service_note}"
