"""User-space tunnel engine managers for TunnelDeck (Windows).

Manages non-TUN user-space proxy engines (sing-box + wgcf WARP, xray, i2pd, and
Tor pluggable transport bridges via obfs4proxy / snowflake-client) so selected
apps can route through isolated local SOCKS5/HTTP ports without creating a system
TUN VPN interface or disturbing local PC / Global Secure Access routing.

Binaries are looked up in ``%LOCALAPPDATA%\\tunneldeck\\bin`` first, then on
PATH and in the usual Windows install locations.
"""

from __future__ import annotations

import configparser
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from ouc_common import append_log

ENGINE_BASE = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "tunneldeck"
BIN_DIR = ENGINE_BASE / "bin"
WGCF_DIR = ENGINE_BASE / "wgcf"
XRAY_DIR = ENGINE_BASE / "xray"
SINGBOX_DIR = ENGINE_BASE / "singbox"
I2PD_DIR = ENGINE_BASE / "i2pd"
ENGINE_LOG = ENGINE_BASE / "logs" / "engines.log"

WARP_USERSPACE_PORT = 40080
XRAY_SOCKS_PORT = 40081
SINGBOX_PROFILE_PORT = 40082
I2PD_HTTP_PORT = 4444
I2PD_SOCKS_PORT = 4447

WARP_ENDPOINTS = (
    ("162.159.192.1", 2408),
    ("162.159.193.1", 2408),
    ("188.114.96.1", 2408),
    ("162.159.195.1", 2408),
    ("162.159.192.1", 4500),
)

DEFAULT_SNOWFLAKE_BRIDGE = (
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 "
    "fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 "
    "url=https://1098762253.rsc.cdn77.org/ "
    "fronts=www.cdn77.com,www.phpmyadmin.net "
    "ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,"
    "stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,"
    "stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,"
    "stun:stun.uls.de:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 "
    "utls-imitate=hellorandomizedalpn"
)


def _find_bin(name: str) -> str:
    exe = name if name.lower().endswith(".exe") else f"{name}.exe"
    tor_pt = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "opencode-unlimited" / "tor" / "tor" / "pluggable_transports"
    aliases = {
        "obfs4proxy": ("lyrebird.exe", "obfs4proxy.exe"),
        "snowflake-client": ("snowflake-client.exe",),
    }
    lookup = (name, exe, *aliases.get(name, ()))
    for probe in lookup:
        cand = BIN_DIR / probe
        if cand.is_file():
            return str(cand)
        cand = tor_pt / probe
        if cand.is_file():
            return str(cand)
    for probe in (name, exe):
        hit = shutil.which(probe)
        if hit and Path(hit).is_file():
            return hit
    roots = (
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs",
        Path(os.environ.get("USERPROFILE", "")) / "scoop" / "shims",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WinGet" / "Links",
        Path(r"C:\Program Files"),
        Path(r"C:\Program Files (x86)"),
    )
    for base in roots:
        if not str(base) or not base.is_dir():
            continue
        for probe in lookup:
            for cand in (base / probe, base / name / probe):
                if cand.is_file():
                    return str(cand)
    return ""


def _port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def warp_egress_ok(port: int, timeout: float = 12.0) -> tuple[bool, str]:
    """Check that the WARP hop behind ``port`` really carries traffic.

    A WireGuard daemon can keep its SOCKS listener open while its handshake is
    dead (rotated key, unreachable endpoint). Checking the port alone then calls
    the tunnel healthy even though every request through it stalls forever.
    """
    curl = _find_bin("curl")
    if not curl:
        return True, "curl not found; skipped the WARP egress probe"
    flags = 0
    if sys.platform == "win32":
        flags = subprocess.CREATE_NO_WINDOW
    try:
        res = subprocess.run(
            [
                curl,
                "-fsS",
                "--max-time",
                f"{timeout:g}",
                "-x",
                f"socks5h://127.0.0.1:{int(port)}",
                "https://1.1.1.1/cdn-cgi/trace",
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 5.0,
            check=False,
            creationflags=flags,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"WARP egress probe failed: {exc}"
    if res.returncode == 0 and "warp=on" in (res.stdout or ""):
        return True, "WARP egress OK"
    detail = ((res.stderr or res.stdout or "").strip().splitlines() or [""])[-1]
    return False, f"WARP egress probe failed ({detail or 'no response'})"


def _pid_running(pid_file: Path, needle: str) -> tuple[bool, int | None]:
    if not pid_file.is_file():
        return False, None
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        import psutil
        proc = psutil.Process(pid)
        if proc.is_running() and needle.lower() in proc.name().lower():
            return True, pid
    except Exception:
        pass
    return False, None


def _stop_pid(pid_file: Path, needle: str) -> tuple[bool, str]:
    up, pid = _pid_running(pid_file, needle)
    if up and pid:
        try:
            import psutil
            proc = psutil.Process(pid)
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                import psutil
                psutil.Process(pid).kill()
            except Exception:
                pass
    pid_file.unlink(missing_ok=True)
    return True, f"Stopped {needle}."


def _resolve_config_path(raw: str) -> Path:
    """Accept quoted, ~-relative, and %VAR%/$VAR config paths from the UI."""
    text = raw.strip().strip('"').strip("'")
    return Path(os.path.expandvars(os.path.expanduser(text)))


def _read_json_config(path: Path, label: str) -> tuple[bool, str, Any]:
    """Read JSON with BOM tolerance (Notepad writes UTF-8 BOM on Windows)."""
    try:
        return True, "", json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return False, f"Invalid {label} JSON: {exc}", None


def _xray_check(binary: str, cfg_path: Path) -> tuple[bool, str]:
    """Validate an Xray config before replacing a working daemon."""
    try:
        proc = subprocess.run(
            [binary, "run", "-test", "-c", str(cfg_path)],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
    except Exception as exc:
        return False, f"Could not validate Xray config: {exc}"
    if proc.returncode == 0:
        return True, ""
    detail = (proc.stderr or proc.stdout or "").strip().splitlines()
    tail = detail[-1] if detail else f"exit code {proc.returncode}"
    return False, f"Xray rejected the config: {tail}"


def _start_daemon(
    cmd: list[str],
    pid_file: Path,
    listen_port: int,
    label: str,
    cwd: Path | None = None,
    wait_seconds: float = 6.0,
) -> tuple[bool, str]:
    ENGINE_BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    ENGINE_LOG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    log_fh = ENGINE_LOG.open("a", encoding="utf-8")
    flags = 0
    if sys.platform == "win32":
        flags = subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            stdout=log_fh,
            stderr=log_fh,
            stdin=subprocess.DEVNULL,
            creationflags=flags,
            close_fds=True,
        )
        pid_file.write_text(str(proc.pid), encoding="utf-8")
    except Exception as exc:
        return False, f"Failed to start {label}: {exc}"
    finally:
        try:
            log_fh.close()
        except Exception:
            pass

    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if _port_open(listen_port):
            # A listener can already belong to an orphaned/foreign process, so
            # give the daemon we just spawned a moment to prove it survives.
            time.sleep(0.3)
            if proc.poll() is not None:
                break
            append_log(ENGINE_LOG, f"{label} started (PID {proc.pid}) on 127.0.0.1:{listen_port}")
            return True, f"{label} active on 127.0.0.1:{listen_port}"
        if proc.poll() is not None:
            break
        time.sleep(0.2)

    if proc.poll() is not None:
        pid_file.unlink(missing_ok=True)
        return False, f"{label} exited with code {proc.returncode}; inspect Engines log."
    # The daemon is alive but never opened its listener (for example a bad
    # route or a stuck start). Do not leave a half-started process behind for
    # the keeper to collide with on the next retry.
    try:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()
    except Exception:
        pass
    pid_file.unlink(missing_ok=True)
    return False, f"{label} did not open 127.0.0.1:{listen_port} within {wait_seconds:.0f}s."


# --------------------------------------------------------------------------- wgcf + sing-box (WARP user-space)


def ensure_wgcf_profile(force_new: bool = False) -> tuple[bool, str, Path]:
    """Ensure a Cloudflare WARP WireGuard profile exists via wgcf."""
    WGCF_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    acct = WGCF_DIR / "wgcf-account.toml"
    prof = WGCF_DIR / "wgcf-profile.conf"
    wgcf_bin = _find_bin("wgcf")

    if force_new and not wgcf_bin:
        return False, "wgcf not found. Put wgcf.exe in %LOCALAPPDATA%\\tunneldeck\\bin or on PATH.", prof
    backup: dict[Path, bytes] = {}
    if force_new:
        # Keep the previous identity so a failed registration never leaves the
        # machine without a working WARP profile.
        for path in (acct, prof):
            if path.is_file():
                try:
                    backup[path] = path.read_bytes()
                except OSError:
                    pass
        acct.unlink(missing_ok=True)
        prof.unlink(missing_ok=True)

    def _restore_previous() -> None:
        for path, data in backup.items():
            try:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.write_bytes(data)
            except OSError:
                pass

    if prof.is_file():
        return True, f"Using profile {prof}", prof
    if not wgcf_bin:
        return False, "wgcf not found. Put wgcf.exe in %LOCALAPPDATA%\\tunneldeck\\bin or on PATH.", prof

    if not acct.is_file():
        try:
            res = subprocess.run(
                [wgcf_bin, "register", "--accept-tos"],
                cwd=str(WGCF_DIR),
                capture_output=True,
                text=True,
                timeout=25,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            if force_new:
                _restore_previous()
            return False, f"wgcf register failed: {exc}", prof
        if res.returncode != 0 or not acct.is_file():
            if force_new:
                _restore_previous()
            return False, (res.stderr or res.stdout).strip() or "wgcf register failed", prof

    try:
        gen = subprocess.run(
            [wgcf_bin, "generate"],
            cwd=str(WGCF_DIR),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        if force_new:
            _restore_previous()
        return False, f"wgcf generate failed: {exc}", prof
    if gen.returncode != 0 or not prof.is_file():
        if force_new:
            _restore_previous()
        return False, (gen.stderr or gen.stdout).strip() or "wgcf generate failed", prof
    return True, f"Generated new wgcf profile at {prof}", prof


def _parse_wgcf_profile(prof: Path) -> dict[str, Any]:
    cp = configparser.ConfigParser()
    cp.read_string(prof.read_text(encoding="utf-8"))
    return {
        "private_key": cp["Interface"]["PrivateKey"].strip(),
        "addresses": [a.strip() for a in cp["Interface"]["Address"].split(",") if a.strip()],
        "mtu": int(cp["Interface"].get("MTU", "1280")),
        "public_key": cp["Peer"]["PublicKey"].strip(),
    }


def _next_warp_endpoint() -> tuple[str, int]:
    idx_file = WGCF_DIR / "endpoint_idx.txt"
    idx = 0
    if idx_file.is_file():
        try:
            idx = int(idx_file.read_text(encoding="utf-8").strip())
        except Exception:
            idx = 0
    return WARP_ENDPOINTS[idx % len(WARP_ENDPOINTS)]


def advance_warp_endpoint() -> tuple[str, int]:
    idx_file = WGCF_DIR / "endpoint_idx.txt"
    idx = 0
    if idx_file.is_file():
        try:
            idx = int(idx_file.read_text(encoding="utf-8").strip())
        except Exception:
            idx = 0
    next_idx = (idx + 1) % len(WARP_ENDPOINTS)
    WGCF_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    idx_file.write_text(str(next_idx), encoding="utf-8")
    return WARP_ENDPOINTS[next_idx]


def build_singbox_warp_config(port: int = WARP_USERSPACE_PORT, endpoint: tuple[str, int] | None = None) -> tuple[bool, str, Path]:
    ok, msg, prof = ensure_wgcf_profile(force_new=False)
    cfg_path = WGCF_DIR / "singbox-warp.json"
    if not ok:
        return False, msg, cfg_path
    wg = _parse_wgcf_profile(prof)
    ep_host, ep_port = endpoint or _next_warp_endpoint()
    cfg = {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                # UDP/53 through WireGuard is dropped on some WARP networks and
                # then every hostname lookup times out. DoH uses TCP/443 over
                # the same tunnel, which also bypasses GSA/corporate DNS.
                {"tag": "warp-dns", "type": "https", "server": "1.1.1.1", "detour": "warp-wg"}
            ]
        },
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": int(port)}
        ],
        "endpoints": [
            {
                "type": "wireguard",
                "tag": "warp-wg",
                "system": False,
                "mtu": wg["mtu"],
                "address": wg["addresses"],
                "private_key": wg["private_key"],
                "peers": [
                    {
                        "address": ep_host,
                        "port": int(ep_port),
                        "public_key": wg["public_key"],
                        "allowed_ips": ["0.0.0.0/0", "::/0"],
                    }
                ],
            }
        ],
        "route": {
            "final": "warp-wg",
            "default_domain_resolver": "warp-dns",
        },
    }
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return True, f"Configured sing-box WARP user-space ({ep_host}:{ep_port})", cfg_path


def _start_warp_userspace_once(rotate_key: bool, rotate_endpoint: bool) -> tuple[bool, str]:
    sb_bin = _find_bin("sing-box")
    if not sb_bin:
        return False, "sing-box not found. Put sing-box.exe in %LOCALAPPDATA%\\tunneldeck\\bin or on PATH."
    pid_file = WGCF_DIR / "singbox.pid"
    if rotate_key:
        ok_p, msg_p, _ = ensure_wgcf_profile(force_new=True)
        if not ok_p:
            return False, msg_p
    ep = advance_warp_endpoint() if rotate_endpoint else _next_warp_endpoint()
    ok, msg, cfg_path = build_singbox_warp_config(WARP_USERSPACE_PORT, endpoint=ep)
    if not ok:
        return False, msg
    _stop_pid(pid_file, "sing-box")
    return _start_daemon([sb_bin, "run", "-c", str(cfg_path)], pid_file, WARP_USERSPACE_PORT, "sing-box WARP")


def start_warp_userspace(rotate_key: bool = False, rotate_endpoint: bool = False) -> tuple[bool, str]:
    ok, msg = _start_warp_userspace_once(rotate_key, rotate_endpoint)
    if not ok:
        return ok, msg
    ok_p, msg_p = warp_egress_ok(WARP_USERSPACE_PORT)
    if ok_p:
        return True, msg
    # The listener came up but the handshake is dead. Rotating the key and the
    # endpoint is the only recovery for this state; a plain restart reuses the
    # same stale session and fails again.
    append_log(ENGINE_LOG, f"WARP userspace {msg_p}; rotating key and endpoint")
    ok2, msg2 = _start_warp_userspace_once(True, True)
    if not ok2:
        return False, f"{msg}; retry failed: {msg2}"
    ok_p2, msg_p2 = warp_egress_ok(WARP_USERSPACE_PORT)
    if ok_p2:
        return True, msg2
    return False, f"WARP userspace started but {msg_p2}"


def stop_warp_userspace() -> tuple[bool, str]:
    return _stop_pid(WGCF_DIR / "singbox.pid", "sing-box")


# --------------------------------------------------------------------------- xray


def build_xray_default_config(port: int = XRAY_SOCKS_PORT) -> tuple[bool, str, Path]:
    XRAY_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    cfg_path = XRAY_DIR / "xray.json"
    ok, msg, prof = ensure_wgcf_profile(force_new=False)
    if not ok:
        return False, msg, cfg_path
    wg = _parse_wgcf_profile(prof)
    ep_host, ep_port = _next_warp_endpoint()
    cfg = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["1.1.1.1"], "queryStrategy": "UseIPv4"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": int(port),
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [
            {
                "tag": "warp-wg",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": wg["private_key"],
                    "address": wg["addresses"],
                    "peers": [
                        {
                            "publicKey": wg["public_key"],
                            "endpoint": f"{ep_host}:{ep_port}",
                            "allowedIPs": ["0.0.0.0/0", "::/0"],
                        }
                    ],
                    "mtu": wg["mtu"],
                    "domainStrategy": "ForceIPv4",
                },
            }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "port": "53", "network": "udp,tcp", "outboundTag": "warp-wg"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "warp-wg"},
            ],
        },
    }
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return True, f"Configured Xray SOCKS5 on 127.0.0.1:{port}", cfg_path


def start_xray(custom_config_path: str = "", rotate_key: bool = False, _retry: bool = True) -> tuple[bool, str]:
    xray_bin = _find_bin("xray")
    if not xray_bin:
        return False, "xray not found. Put xray.exe in %LOCALAPPDATA%\\tunneldeck\\bin or on PATH."
    pid_file = XRAY_DIR / "xray.pid"
    cfg_arg = custom_config_path.strip()
    if cfg_arg and rotate_key:
        return False, "A custom Xray config owns its own credentials; rotate them in that config."
    if cfg_arg:
        cfg_path = _resolve_config_path(cfg_arg)
        if not cfg_path.is_file():
            return False, f"Xray config file not found: {cfg_path}"
        ok_json, msg_json, raw = _read_json_config(cfg_path, "Xray")
        if not ok_json:
            return False, msg_json
        inbs = raw.get("inbounds")
        if not isinstance(inbs, list) or not inbs:
            return False, "Xray config has no inbound to route apps through."
        socks_inb = None
        for inb in inbs:
            if isinstance(inb, dict) and str(inb.get("protocol", "")).lower() == "socks":
                socks_inb = inb
                break
        if socks_inb is None:
            return False, (
                'Xray config needs a SOCKS inbound ("protocol": "socks") '
                "for TunnelDeck to route apps through."
            )
        # TunnelDeck always dials 127.0.0.1:40081, so run a patched copy that
        # pins the SOCKS inbound there. The user's file is never modified.
        listen_port = XRAY_SOCKS_PORT
        socks_inb["listen"] = "127.0.0.1"
        socks_inb["port"] = XRAY_SOCKS_PORT
        socks_inb.pop("portRange", None)
        try:
            XRAY_DIR.mkdir(parents=True, exist_ok=True)
            patched = XRAY_DIR / "config.custom.json"
            patched.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        except OSError as exc:
            return False, f"Could not write the patched Xray config: {exc}"
        cfg_path = patched
    else:
        if rotate_key:
            ok_p, msg_p, _ = ensure_wgcf_profile(force_new=True)
            if not ok_p:
                return False, msg_p
        ok, msg, cfg_path = build_xray_default_config(XRAY_SOCKS_PORT)
        if not ok:
            return False, msg
        listen_port = XRAY_SOCKS_PORT

    ok_check, msg_check = _xray_check(xray_bin, cfg_path)
    if not ok_check:
        return False, msg_check

    _stop_pid(pid_file, "xray")
    ok_run, msg_run = _start_daemon([xray_bin, "run", "-c", str(cfg_path)], pid_file, listen_port, "Xray")
    if not ok_run or cfg_arg or rotate_key or not _retry:
        return ok_run, msg_run
    ok_p, msg_p = warp_egress_ok(XRAY_SOCKS_PORT)
    if ok_p:
        return ok_run, msg_run
    # The SOCKS listener is open but the WireGuard session behind it is dead;
    # restarting the same key reproduces the stall, so rotate first.
    append_log(ENGINE_LOG, f"Xray {msg_p}; rotating the WARP key")
    ok_retry, msg_retry = start_xray("", rotate_key=True, _retry=False)
    if not ok_retry:
        return ok_retry, msg_retry
    ok_p2, msg_p2 = warp_egress_ok(XRAY_SOCKS_PORT)
    if ok_p2:
        return True, msg_retry
    return False, f"Xray started but {msg_p2}"


def stop_xray() -> tuple[bool, str]:
    return _stop_pid(XRAY_DIR / "xray.pid", "xray")


# --------------------------------------------------------------------------- sing-box profile


def prepare_singbox_profile(
    raw: Any, port: int = SINGBOX_PROFILE_PORT
) -> tuple[bool, str, dict[str, Any]]:
    """Return a user-space sing-box config with one local mixed inbound.

    Accepts a full sing-box config, one bare outbound object, or one bare
    WireGuard endpoint object (the shapes most providers publish for a single
    endpoint). The input is never modified: the returned config is a deep copy
    with a mixed/SOCKS inbound on ``port`` and a default route to the first real
    proxy outbound or endpoint.
    """
    if not isinstance(raw, dict):
        return False, "sing-box profile must be a JSON object.", {}
    try:
        cfg = json.loads(json.dumps(raw))
    except (TypeError, ValueError) as exc:
        return False, f"sing-box profile is not valid JSON: {exc}", {}

    bare = (
        "outbounds" not in cfg
        and "endpoints" not in cfg
        and "inbounds" not in cfg
        and "route" not in cfg
    )
    if bare and ("server" in cfg or "server_port" in cfg):
        # A bare outbound object, e.g. {"type":"hysteria2",...}.
        cfg = {"outbounds": [cfg]}
    elif bare and ("peers" in cfg or "private_key" in cfg):
        # A bare WireGuard endpoint object (sing-box 1.11+ uses endpoints).
        cfg = {"endpoints": [cfg]}

    outbounds = cfg.get("outbounds")
    endpoints = cfg.get("endpoints")
    if outbounds is not None and not isinstance(outbounds, list):
        return False, "sing-box profile has an invalid outbounds block.", {}
    if endpoints is not None and not isinstance(endpoints, list):
        return False, "sing-box profile has an invalid endpoints block.", {}
    outbounds = outbounds or []
    endpoints = endpoints or []
    if not outbounds and not endpoints:
        return (
            False,
            "sing-box profile has no outbounds or endpoints; paste the provider config or one outbound object.",
            {},
        )
    if not all(isinstance(o, dict) for o in outbounds):
        return False, "sing-box profile has an invalid outbound entry.", {}
    if not all(isinstance(o, dict) for o in endpoints):
        return False, "sing-box profile has an invalid endpoint entry.", {}
    for endpoint in endpoints:
        if str(endpoint.get("type", "")).strip().lower() == "wireguard":
            # App-scoped TunnelDeck must never bring up a system WireGuard interface.
            endpoint["system"] = False

    candidates = [*outbounds, *endpoints]
    default = None
    for outbound in candidates:
        kind = str(outbound.get("type", "")).strip().lower()
        if kind in ("direct", "block", "dns"):
            continue
        if not outbound.get("tag"):
            outbound["tag"] = "proxy"
        default = outbound
        break
    if default is None:
        return False, "sing-box profile has no proxy outbound or endpoint (only direct/block).", {}
    default_tag = str(default.get("tag") or "proxy")
    default_is_first_outbound = bool(outbounds) and outbounds[0] is default
    if not default_is_first_outbound and any(o is default for o in outbounds):
        outbounds.remove(default)
        outbounds.insert(0, default)
        default_is_first_outbound = True

    if not isinstance(cfg.get("log"), dict):
        cfg["log"] = {"level": "warn"}
    elif not cfg["log"].get("level"):
        cfg["log"]["level"] = "warn"

    # TUN inbounds need admin rights and capture the whole PC; TunnelDeck is app-scoped,
    # so always replace the inbound side with one local mixed proxy.
    cfg["inbounds"] = [
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": int(port),
        }
    ]

    dns = cfg.get("dns")
    if isinstance(dns, dict):
        servers = dns.get("servers")
        if isinstance(servers, list):
            for server in servers:
                if isinstance(server, dict) and not server.get("detour"):
                    server["detour"] = default_tag

    tags = {str(o.get("tag")) for o in candidates if o.get("tag")}
    route = cfg.get("route")
    if isinstance(route, dict):
        rules = route.get("rules")
        if isinstance(rules, list):
            # Inbound-scoped rules (usually "tun-in") can never match the new
            # mixed inbound; keep domain/IP rules intact.
            route["rules"] = [
                rule for rule in rules if not (isinstance(rule, dict) and "inbound" in rule)
            ]
        final = route.get("final")
        if (
            not default_is_first_outbound
            or not final
            or str(final) in ("direct", "block")
            or str(final) not in tags
        ):
            route["final"] = default_tag
    elif not default_is_first_outbound:
        # Endpoint-only profiles (WireGuard) need an explicit final route.
        cfg["route"] = {"final": default_tag}

    return True, f"Prepared sing-box profile on 127.0.0.1:{port}", cfg


def _singbox_check(binary: str, cfg_path: Path) -> tuple[bool, str]:
    """Validate a generated profile before starting the daemon."""
    try:
        proc = subprocess.run(
            [binary, "check", "-c", str(cfg_path)],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
    except Exception as exc:
        return False, f"Could not validate sing-box profile: {exc}"
    if proc.returncode == 0:
        return True, ""
    detail = (proc.stderr or proc.stdout or "").strip().splitlines()
    tail = detail[-1] if detail else f"exit code {proc.returncode}"
    return False, f"sing-box rejected the profile: {tail}"


def _is_builtin_warp_profile(path: Path) -> bool:
    """True when the path is TunnelDeck's own generated WARP profile."""
    try:
        return path.resolve() == (WGCF_DIR / "singbox-warp.json").resolve()
    except OSError:
        return False


def start_singbox_profile(custom_config_path: str = "", rotate_key: bool = False, _retry: bool = True) -> tuple[bool, str]:
    """Run a user-supplied sing-box profile behind the fixed local mixed port."""
    sb_bin = _find_bin("sing-box")
    if not sb_bin:
        return False, "sing-box not found. Put sing-box.exe in %LOCALAPPDATA%\\tunneldeck\\bin or on PATH."
    if rotate_key:
        return False, "A sing-box profile owns its own credentials; rotate them at the provider."
    cfg_arg = custom_config_path.strip()
    if not cfg_arg:
        return False, "Set a sing-box profile path first (full JSON config or one outbound object)."
    cfg_path = _resolve_config_path(cfg_arg)
    if _is_builtin_warp_profile(cfg_path):
        # Xray renewals rotate the shared wgcf key/address. This profile is a
        # snapshot, so after a rotation it carries a dead key and every
        # connection through :40082 times out. Rebuild it from the live wgcf
        # registration before starting; a failure keeps the existing file.
        build_singbox_warp_config(port=SINGBOX_PROFILE_PORT)
    if not cfg_path.is_file():
        return False, f"sing-box profile not found: {cfg_path}"
    ok_json, msg_json, raw = _read_json_config(cfg_path, "sing-box")
    if not ok_json:
        return False, msg_json

    ok, msg, profile = prepare_singbox_profile(raw, SINGBOX_PROFILE_PORT)
    if not ok:
        return False, msg

    active_cfg = SINGBOX_DIR / "profile.json"
    pending_cfg = SINGBOX_DIR / "profile.pending.json"
    try:
        SINGBOX_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Validate a staged copy first so a bad edit cannot replace the profile
        # the keeper would restart after a reboot or crash.
        pending_cfg.write_text(json.dumps(profile, indent=2), encoding="utf-8")
    except OSError as exc:
        return False, f"Could not write the sing-box profile: {exc}"
    ok_check, msg_check = _singbox_check(sb_bin, pending_cfg)
    if not ok_check:
        pending_cfg.unlink(missing_ok=True)
        return False, msg_check
    try:
        os.replace(pending_cfg, active_cfg)
    except OSError as exc:
        pending_cfg.unlink(missing_ok=True)
        return False, f"Could not activate the sing-box profile: {exc}"

    pid_file = SINGBOX_DIR / "singbox.pid"
    _stop_pid(pid_file, "sing-box")
    # Give the old listener a moment to close so a quick reload does not
    # mistake our own shutting-down daemon for a port conflict.
    deadline = time.monotonic() + 2.0
    while _port_open(SINGBOX_PROFILE_PORT) and time.monotonic() < deadline:
        time.sleep(0.1)
    if _port_open(SINGBOX_PROFILE_PORT):
        return False, f"Port {SINGBOX_PROFILE_PORT} is already in use by another process."
    ok_run, msg_run = _start_daemon(
        [sb_bin, "run", "-c", str(active_cfg)],
        pid_file,
        SINGBOX_PROFILE_PORT,
        "sing-box profile",
    )
    if not ok_run or not _is_builtin_warp_profile(cfg_path) or rotate_key or not _retry:
        return ok_run, msg_run
    ok_p, msg_p = warp_egress_ok(SINGBOX_PROFILE_PORT)
    if ok_p:
        return ok_run, msg_run
    # The listener came up but the session behind it is dead. Rebuilding the
    # profile reuses the same stale key, so rotate the registration too.
    append_log(ENGINE_LOG, f"sing-box profile {msg_p}; rotating the WARP key")
    ensure_wgcf_profile(force_new=True)
    advance_warp_endpoint()
    ok_retry, msg_retry = start_singbox_profile(str(cfg_path), _retry=False)
    if not ok_retry:
        return ok_retry, msg_retry
    ok_p2, msg_p2 = warp_egress_ok(SINGBOX_PROFILE_PORT)
    if ok_p2:
        return True, msg_retry
    return False, f"sing-box profile started but {msg_p2}"


def stop_singbox_profile() -> tuple[bool, str]:
    return _stop_pid(SINGBOX_DIR / "singbox.pid", "sing-box")


# --------------------------------------------------------------------------- i2pd


def start_i2pd() -> tuple[bool, str]:
    i2p_bin = _find_bin("i2pd")
    if not i2p_bin:
        return False, "i2pd not found. Put i2pd.exe in %LOCALAPPDATA%\\tunneldeck\\bin or on PATH."
    I2PD_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    pid_file = I2PD_DIR / "i2pd.pid"
    _stop_pid(pid_file, "i2pd")
    cmd = [
        i2p_bin,
        f"--datadir={I2PD_DIR}",
        "--http.enabled=false",
        "--httpproxy.enabled=true",
        "--httpproxy.address=127.0.0.1",
        f"--httpproxy.port={I2PD_HTTP_PORT}",
        "--socksproxy.enabled=true",
        "--socksproxy.address=127.0.0.1",
        f"--socksproxy.port={I2PD_SOCKS_PORT}",
        "--sam.enabled=false",
        "--loglevel=error",
    ]
    return _start_daemon(cmd, pid_file, I2PD_HTTP_PORT, "i2pd", wait_seconds=8.0)


def stop_i2pd() -> tuple[bool, str]:
    return _stop_pid(I2PD_DIR / "i2pd.pid", "i2pd")


# --------------------------------------------------------------------------- Tor Bridges (obfs4proxy / snowflake)


def configure_tor_bridge(mode: str, custom_bridge: str = "") -> tuple[bool, str]:
    """Enable/disable Tor pluggable transport bridges (direct, snowflake, obfs4) cleanly."""
    import tor_manager

    mode = (mode or "direct").strip().lower()
    if mode not in ("direct", "snowflake", "obfs4"):
        return False, f"Unsupported Tor bridge mode: {mode}"

    tor_exe = tor_manager.find_tor_exe()
    if not tor_exe:
        return False, "Tor binary not found."

    if mode == "snowflake" and not _find_bin("snowflake-client"):
        return False, "snowflake-client not found. Put snowflake-client.exe in %LOCALAPPDATA%\\tunneldeck\\bin or on PATH."
    if mode == "obfs4":
        if not _find_bin("obfs4proxy"):
            return False, "obfs4proxy not found. Put obfs4proxy.exe in %LOCALAPPDATA%\\tunneldeck\\bin or on PATH."
        if not custom_bridge.strip():
            return False, "Paste at least one obfs4 bridge line (e.g. from bridges.torproject.org)."

    tor_manager.TOR_DATA_DIR.mkdir(parents=True, exist_ok=True)
    tor_manager.TOR_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    ENGINE_BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    bridge_torrc = ENGINE_BASE / "tor_bridge.torrc"
    mode_file = ENGINE_BASE / "tor_bridge_mode.txt"

    def _restore_direct() -> None:
        """Put Tor back on a direct connection after a failed bridge start."""
        try:
            bridge_torrc.unlink(missing_ok=True)
            mode_file.write_text("direct\n", encoding="utf-8")
        except OSError:
            pass
        tor_manager.stop_portable_tor()
        time.sleep(0.5)
        tor_manager.start_portable_tor()

    if mode == "direct":
        bridge_torrc.unlink(missing_ok=True)
        mode_file.write_text("direct\n", encoding="utf-8")
        tor_manager.stop_portable_tor()
        time.sleep(0.5)
        ok, msg = tor_manager.start_portable_tor()
        return ok, f"Tor switched to direct mode: {msg}"

    lines = [
        f"SocksPort 127.0.0.1:{tor_manager.TOR_DEFAULT_SOCKS_PORT}",
        "ControlPort 127.0.0.1:9051",
        "CookieAuthentication 0",
        f'DataDirectory "{tor_manager.TOR_DATA_DIR}"',
        f'Log notice file "{tor_manager.TOR_LOG_FILE}"',
    ]
    if mode == "snowflake":
        sf_bin = _find_bin("snowflake-client")
        lines.extend([
            "UseBridges 1",
            f'ClientTransportPlugin snowflake exec "{sf_bin}"',
            f"Bridge {DEFAULT_SNOWFLAKE_BRIDGE}",
        ])
    elif mode == "obfs4":
        obfs_bin = _find_bin("obfs4proxy")
        lines.extend([
            "UseBridges 1",
            f'ClientTransportPlugin obfs4 exec "{obfs_bin}"',
        ])
        for raw_line in custom_bridge.splitlines():
            clean = raw_line.strip()
            if not clean:
                continue
            if not clean.lower().startswith("bridge "):
                clean = f"Bridge {clean}"
            lines.append(clean)

    bridge_torrc.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ver = subprocess.run(
        [tor_exe, "-f", str(bridge_torrc), "--verify-config"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if ver.returncode != 0:
        bridge_torrc.unlink(missing_ok=True)
        return False, f"Invalid Tor bridge config: {(ver.stderr or ver.stdout).strip()}"

    tor_manager.stop_portable_tor()
    time.sleep(0.5)
    try:
        flags = subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS if sys.platform == "win32" else 0
        proc = subprocess.Popen(
            [tor_exe, "-f", str(bridge_torrc)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            creationflags=flags,
            close_fds=True,
        )
        tor_manager.TOR_PID_FILE.write_text(str(proc.pid), encoding="utf-8")
    except Exception as exc:
        _restore_direct()
        return False, f"Failed to start Tor bridge daemon: {exc}"

    for _ in range(30):
        if tor_manager.test_socks5_alive(tor_manager.TOR_DEFAULT_SOCKS_PORT):
            mode_file.write_text(f"{mode}\n", encoding="utf-8")
            return True, f"Tor active in '{mode}' bridge mode on 127.0.0.1:{tor_manager.TOR_DEFAULT_SOCKS_PORT}"
        if proc.poll() is not None:
            _restore_direct()
            return False, f"Tor bridge exited with code {proc.returncode}; inspect tor.log."
        time.sleep(1.0)
    _restore_direct()
    return False, f"Tor '{mode}' bridge started (PID {proc.pid}) but SOCKS port {tor_manager.TOR_DEFAULT_SOCKS_PORT} did not answer in 30s."


def _current_tor_bridge_mode() -> str:
    mode_file = ENGINE_BASE / "tor_bridge_mode.txt"
    if mode_file.is_file():
        try:
            val = mode_file.read_text(encoding="utf-8").strip().lower()
            if val in ("direct", "snowflake", "obfs4"):
                return val
        except OSError:
            pass
    return "direct"


def status_snapshot(xray_config_path: str = "", singbox_config_path: str = "") -> dict[str, Any]:
    """Return install/running/port status for all user-space tunnel engines."""
    sb_bin = _find_bin("sing-box")
    wgcf_bin = _find_bin("wgcf")
    xray_bin = _find_bin("xray")
    i2p_bin = _find_bin("i2pd")
    obfs_bin = _find_bin("obfs4proxy")
    sf_bin = _find_bin("snowflake-client")

    sb_up, sb_pid = _pid_running(WGCF_DIR / "singbox.pid", "sing-box")
    sbp_up, sbp_pid = _pid_running(SINGBOX_DIR / "singbox.pid", "sing-box")
    xr_up, xr_pid = _pid_running(XRAY_DIR / "xray.pid", "xray")
    i2p_up, i2p_pid = _pid_running(I2PD_DIR / "i2pd.pid", "i2pd")

    return {
        "warp_userspace": {
            "installed": bool(sb_bin and wgcf_bin),
            "singbox_bin": sb_bin,
            "wgcf_bin": wgcf_bin,
            "profile_ready": (WGCF_DIR / "wgcf-profile.conf").is_file(),
            "running": sb_up or _port_open(WARP_USERSPACE_PORT),
            "pid": sb_pid,
            "port": WARP_USERSPACE_PORT,
            "endpoint": "%s:%s" % _next_warp_endpoint(),
        },
        "xray": {
            "installed": bool(xray_bin),
            "bin": xray_bin,
            "running": xr_up or _port_open(XRAY_SOCKS_PORT),
            "pid": xr_pid,
            "port": XRAY_SOCKS_PORT,
            "config_path": xray_config_path,
        },
        "singbox": {
            "installed": bool(sb_bin),
            "bin": sb_bin,
            "running": sbp_up or _port_open(SINGBOX_PROFILE_PORT),
            "pid": sbp_pid,
            "port": SINGBOX_PROFILE_PORT,
            "config_path": singbox_config_path,
        },
        "i2p": {
            "installed": bool(i2p_bin),
            "bin": i2p_bin,
            "running": i2p_up or _port_open(I2PD_HTTP_PORT),
            "pid": i2p_pid,
            "http_port": I2PD_HTTP_PORT,
            "socks_port": I2PD_SOCKS_PORT,
        },
        "tor_bridges": {
            "mode": _current_tor_bridge_mode(),
            "obfs4_installed": bool(obfs_bin),
            "snowflake_installed": bool(sf_bin),
            "obfs4_bin": obfs_bin,
            "snowflake_bin": sf_bin,
        },
    }
