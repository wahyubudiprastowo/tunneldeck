"""Portable Tor manager and SOCKS5 client for TunnelDeck."""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

from ouc_common import (
    CREATE_NO_WINDOW,
    DEST_DIR,
    ensure_dirs,
    run_hidden,
)

TOR_DIR = DEST_DIR / "tor"
TOR_DATA_DIR = TOR_DIR / "data"
TOR_PID_FILE = TOR_DIR / "tor.pid"
TOR_LOG_FILE = DEST_DIR / "logs" / "tor.log"
TOR_DEFAULT_SOCKS_PORT = 9050
TOR_BROWSER_SOCKS_PORT = 9150
# A new circuit can land back on the exit that just answered with the limit, so
# a rotation asks for a fresh one a few times before it settles.
TOR_ROTATE_TRIES = 3

DETACHED_PROCESS = 0x00000008


def is_port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.8) -> bool:
    """Check whether a local TCP port is answering."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.error):
        return False


def test_socks5_alive(port: int, host: str = "127.0.0.1", timeout: float = 1.2) -> bool:
    """Verify that a given port responds to a standard SOCKS5 handshake."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(b"\x05\x01\x00")
            resp = s.recv(2)
            return len(resp) == 2 and resp[0] == 5 and resp[1] == 0
    except Exception:
        return False


def find_tor_exe() -> Path | None:
    """Locate portable or installed tor binary across system and portable paths."""
    if sys.platform == "win32":
        candidates = [
            TOR_DIR / "tor" / "tor.exe",
            TOR_DIR / "Tor" / "tor.exe",
            TOR_DIR / "tor.exe",
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
            Path.home() / "Desktop" / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
            Path.home() / "OneDrive" / "Desktop" / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
            Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
        ]
        target_name = "tor.exe"
    else:
        candidates = [
            TOR_DIR / "tor" / "tor",
            TOR_DIR / "Tor" / "tor",
            TOR_DIR / "tor",
            Path("/opt/homebrew/bin/tor"),
            Path("/usr/local/bin/tor"),
            Path("/Applications/Tor Browser.app/Contents/MacOS/Tor/tor"),
            Path.home() / "Applications" / "Tor Browser.app" / "Contents" / "MacOS" / "Tor" / "tor",
        ]
        target_name = "tor"
    for c in candidates:
        if c.is_file():
            return c

    # System PATH lookup
    system_tor = shutil.which("tor.exe") or shutil.which("tor")
    if system_tor and os.path.isfile(system_tor):
        return Path(system_tor)

    # Recursive search if unzipped in custom subfolder
    if TOR_DIR.is_dir():
        for p in TOR_DIR.rglob(target_name):
            if p.is_file():
                return p
    return None


def get_active_tor_target() -> tuple[str, int] | None:
    """Return (host, port) of the first live Tor SOCKS service (portable, Tor Browser, or daemon)."""
    # Prefer Tor Browser if user already has it running
    for p in (TOR_BROWSER_SOCKS_PORT, TOR_DEFAULT_SOCKS_PORT):
        if test_socks5_alive(p):
            return ("127.0.0.1", p)
    return None


def tor_ready(retries: int = 3, delay: float = 0.4) -> tuple[str, int] | None:
    """Return a live Tor SOCKS target, tolerating a briefly busy daemon.

    A full SOCKS5 handshake can time out while the machine is loaded even
    though Tor is healthy. Restarting it in that moment drops every app
    connection, so an open listener also counts as ready and the handshake is
    retried instead of tearing the daemon down.
    """
    tries = max(1, retries)
    for attempt in range(tries):
        target = get_active_tor_target()
        if target:
            return target
        for port in (TOR_BROWSER_SOCKS_PORT, TOR_DEFAULT_SOCKS_PORT):
            if is_port_open(port):
                return ("127.0.0.1", port)
        if attempt + 1 < tries:
            time.sleep(delay)
    return None



def _tor_bundle_platform() -> str:
    if sys.platform == "darwin":
        arch = platform.machine().lower()
        return "macos-aarch64" if arch in ("arm64", "aarch64") else "macos-x86_64"
    if sys.platform.startswith("linux"):
        return "linux-x86_64"
    return "windows-x86_64"


def fetch_tor_bundle_url() -> list[str]:
    """Get list of mirror download URLs for Tor Expert Bundle."""
    urls = []
    plat = _tor_bundle_platform()
    api_url = "https://aus1.torproject.org/torbrowser/update_3/release/downloads.json"
    req = urllib.request.Request(api_url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            version = data.get("version")
            if version:
                urls.append(f"https://dist.torproject.org/torbrowser/{version}/tor-expert-bundle-{plat}-{version}.tar.gz")
                urls.append(f"https://archive.org/download/tor-expert-bundle-{version}/tor-expert-bundle-{plat}-{version}.tar.gz")
    except Exception:
        pass

    urls.extend([
        f"https://archive.org/download/tor-expert-bundle-14.0.7/tor-expert-bundle-{plat}-14.0.7.tar.gz",
        f"https://tor.calyxinstitute.org/dist/torbrowser/14.0.7/tor-expert-bundle-{plat}-14.0.7.tar.gz",
        f"https://tor.eff.org/dist/torbrowser/14.0.7/tor-expert-bundle-{plat}-14.0.7.tar.gz",
        f"https://dist.torproject.org/torbrowser/14.0.7/tor-expert-bundle-{plat}-14.0.7.tar.gz",
    ])
    return urls


def download_and_extract_tor() -> tuple[bool, str]:
    """Download portable Tor Expert Bundle with multi-mirror support and extract."""
    ensure_dirs()
    TOR_DIR.mkdir(parents=True, exist_ok=True)
    TOR_DATA_DIR.mkdir(parents=True, exist_ok=True)

    existing_exe = find_tor_exe()
    if existing_exe:
        return True, f"Tor already installed at {existing_exe}"

    if sys.platform == "darwin":
        brew = shutil.which("brew") or (
            "/opt/homebrew/bin/brew" if Path("/opt/homebrew/bin/brew").is_file() else
            "/usr/local/bin/brew" if Path("/usr/local/bin/brew").is_file() else ""
        )
        if brew:
            brew_env = os.environ.copy()
            brew_env["HOMEBREW_NO_AUTO_UPDATE"] = "1"
            brew_env["HOMEBREW_ASK"] = "0"
            try:
                res = subprocess.run(
                    [brew, "install", "tor"],
                    capture_output=True,
                    text=True,
                    timeout=180.0,
                    env=brew_env,
                )
            except Exception:
                res = None
            if res and res.returncode == 0:
                exe = find_tor_exe()
                if exe:
                    return True, f"Tor installed via Homebrew at {exe}"

    bundle_urls = fetch_tor_bundle_url()
    tar_path = TOR_DIR / "tor-expert-bundle.tar.gz"

    downloaded = False
    last_err = ""
    for url in bundle_urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=60) as src, open(tar_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
            if tar_path.is_file() and tar_path.stat().st_size > 1024 * 1024:
                downloaded = True
                break
        except Exception as exc:
            last_err = str(exc)
            continue

    if not downloaded:
        return False, f"Tor download failed across all mirrors: {last_err or 'Network timeout'}"

    # Extract using system tar.exe or python tarfile fallback
    extracted = False
    tar_exe = shutil.which("tar.exe") or shutil.which("tar")
    if tar_exe:
        res = run_hidden([tar_exe, "-xf", str(tar_path), "-C", str(TOR_DIR)], timeout=30.0)
        if res.returncode == 0:
            extracted = True

    if not extracted:
        try:
            with tarfile.open(tar_path, "r:gz") as t:
                t.extractall(TOR_DIR)
            extracted = True
        except Exception as exc:
            return False, f"Failed to extract Tor archive: {exc}"

    try:
        tar_path.unlink(missing_ok=True)
    except Exception:
        pass

    exe = find_tor_exe()
    if exe and exe.is_file():
        return True, f"Tor portable installed successfully at {exe}"
    return False, "Tor archive extracted but tor.exe was not found."


def is_portable_tor_running() -> bool:
    """Check if our managed portable tor.exe process is alive."""
    if not TOR_PID_FILE.is_file():
        return False
    try:
        pid = int(TOR_PID_FILE.read_text(encoding="utf-8").strip())
        import psutil
        proc = psutil.Process(pid)
        return proc.is_running() and "tor" in proc.name().lower()
    except Exception:
        return False


def _portable_tor_processes() -> list:
    """Return psutil handles for TunnelDeck's own portable Tor processes.

    PID files go stale when TunnelDeck is killed or upgraded, and a leftover
    ``tor.exe`` then keeps the DataDirectory busy while the SOCKS port is
    still bootstrapping. Sweeping the command line for our DataDirectory is
    specific enough to leave a user's Tor Browser or system daemon alone.
    """
    try:
        import psutil
    except Exception:
        return []
    data_dir = str(TOR_DATA_DIR)
    tor_dir = str(TOR_DIR)
    found: dict[int, object] = {}
    try:
        iterator = psutil.process_iter(["pid", "name", "exe", "cmdline"])
    except Exception:
        return []
    for proc in iterator:
        try:
            info = proc.info
            if not info:
                continue
            if "tor" not in str(info.get("name") or "").lower():
                continue
            cmd = " ".join(str(part) for part in (info.get("cmdline") or []))
            exe = str(info.get("exe") or "")
            in_portable_dir = bool(tor_dir) and (
                exe == tor_dir or exe.startswith(tor_dir + os.sep)
            )
            if data_dir in cmd or in_portable_dir:
                found[proc.pid] = proc
        except Exception:
            continue
    return list(found.values())


def start_portable_tor() -> tuple[bool, str]:
    """Start the portable Tor process in the background."""
    ready = tor_ready(retries=2)
    if ready:
        return True, f"Tor SOCKS already running on {ready[0]}:{ready[1]}"

    # A portable tor.exe that is still bootstrapping must not be killed: the
    # restart would reset the whole bootstrap and can loop on a slow network.
    if is_portable_tor_running():
        for _ in range(25):
            if test_socks5_alive(TOR_DEFAULT_SOCKS_PORT):
                return True, f"Portable Tor started on 127.0.0.1:{TOR_DEFAULT_SOCKS_PORT}"
            time.sleep(1.0)

    # A previous TunnelDeck instance can leave a bootstrapping tor.exe behind without
    # a live SOCKS port. Clear only TunnelDeck's portable process before spawning a
    # second one so the new router does not fail on a busy DataDirectory.
    stop_portable_tor()

    exe = find_tor_exe()
    if not exe:
        ok, msg = download_and_extract_tor()
        if not ok:
            return False, msg
        exe = find_tor_exe()
        if not exe:
            return False, "Tor executable missing after install."

    TOR_DATA_DIR.mkdir(parents=True, exist_ok=True)
    TOR_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    args = [
        str(exe),
        "--SocksPort",
        f"127.0.0.1:{TOR_DEFAULT_SOCKS_PORT}",
        "--ControlPort",
        "127.0.0.1:9051",
        "--CookieAuthentication",
        "0",
        "--DataDirectory",
        str(TOR_DATA_DIR),
        "--Log",
        f"notice file {TOR_LOG_FILE}",
    ]

    try:
        if sys.platform != "win32" and not os.access(exe, os.X_OK):
            os.chmod(exe, 0o755)
        popen_kwargs: dict = {"close_fds": True}
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = CREATE_NO_WINDOW | DETACHED_PROCESS
        else:
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(args, **popen_kwargs)
        TOR_PID_FILE.write_text(str(proc.pid), encoding="utf-8")
    except Exception as exc:
        return False, f"Failed to spawn tor: {exc}"

    # Wait for SOCKS port to open (up to 25s for first bootstrap)
    for _ in range(25):
        if test_socks5_alive(TOR_DEFAULT_SOCKS_PORT):
            return True, f"Portable Tor started on 127.0.0.1:{TOR_DEFAULT_SOCKS_PORT}"
        time.sleep(1.0)

    # A tor.exe that never opens :9050 (blocked network, bad bridges) must not
    # be left running: the mode switch failed, so nothing in the UI can stop
    # it, and it would hold the DataDirectory against the next attempt.
    try:
        proc.kill()
    except Exception:
        pass
    TOR_PID_FILE.unlink(missing_ok=True)
    return False, f"Tor process started (PID {proc.pid}) but SOCKS port 9050 did not respond in time."


def stop_portable_tor() -> tuple[bool, str]:
    """Terminate every portable Tor process owned by TunnelDeck.

    The PID file is preferred, but a stale or missing file must not leave an
    orphan running: the process sweep also catches Tor processes started by an
    earlier TunnelDeck build. A Tor Browser on :9150 is not touched because its
    command line and executable are outside TunnelDeck's Tor directory.
    """
    try:
        import psutil
    except Exception:
        psutil = None  # type: ignore[assignment]

    pids: set[int] = set()
    if TOR_PID_FILE.is_file():
        try:
            pids.add(int(TOR_PID_FILE.read_text(encoding="utf-8").strip()))
        except (OSError, ValueError):
            pass
    for proc in _portable_tor_processes():
        pids.add(proc.pid)

    if not pids:
        TOR_PID_FILE.unlink(missing_ok=True)
        return True, "Portable Tor is not running."

    killed: list[int] = []
    for pid in sorted(pids):
        try:
            proc = psutil.Process(pid) if psutil else None
            if proc is None:
                continue
            if "tor" not in proc.name().lower():
                continue
            proc.kill()
            killed.append(pid)
        except Exception:
            continue
    # Give the SOCKS listener a moment to close so a follow-up start does not
    # race the old process for the DataDirectory lock.
    for _ in range(30):
        if not test_socks5_alive(TOR_DEFAULT_SOCKS_PORT, timeout=0.2):
            break
        time.sleep(0.1)
    TOR_PID_FILE.unlink(missing_ok=True)
    if killed:
        joined = ", ".join(str(pid) for pid in killed)
        return True, f"Stopped portable Tor (PID {joined})."
    return True, "Portable Tor cleanup completed."


def _tor_auth_cookie() -> Path | None:
    candidates = (
        TOR_DATA_DIR / "control_auth_cookie",
        Path(os.environ.get("APPDATA", "")) / "Tor Browser" / "Browser" / "TorBrowser" / "Data" / "Tor" / "control_auth_cookie",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Tor Browser" / "Browser" / "TorBrowser" / "Data" / "Tor" / "control_auth_cookie",
    )
    for path in candidates:
        try:
            if path.is_file() and path.stat().st_size > 0:
                return path
        except OSError:
            pass
    return None


def signal_tor_newnym(control_port: int = 9051) -> bool:
    """Send SIGNAL NEWNYM to Tor control port to build a fresh circuit and exit node."""
    cookie = _tor_auth_cookie()
    auth = f'AUTHENTICATE "{cookie.read_bytes().hex()}"\r\n' if cookie else 'AUTHENTICATE ""\r\n'
    try:
        with socket.create_connection(("127.0.0.1", control_port), timeout=1.2) as s:
            s.sendall(auth.encode("ascii"))
            resp = s.recv(512)
            if b"250" in resp:
                s.sendall(b"SIGNAL NEWNYM\r\n")
                resp2 = s.recv(512)
                return b"250" in resp2
    except Exception:
        pass
    return False


def _tor_egress_ip() -> str:
    try:
        from ouc_common import get_egress_ip

        return get_egress_ip(timeout=6.0)
    except Exception:
        return ""


def rotate_tor_circuit(avoid: set[str] | None = None) -> tuple[bool, str]:
    """Rotate Tor circuit and confirm that the exit address changed.

    ``avoid`` holds exits that recently answered with the free limit. A new
    circuit can land on the same exit, so the request is repeated a few times
    and an exit outside ``avoid`` is preferred. If every candidate is on the
    list the changed one is still returned: a fresh circuit is never worse than
    the one that just walled.
    """
    avoid = {a for a in (avoid or set()) if a}
    before = _tor_egress_ip()

    for port in (9051, 9151):
        if not signal_tor_newnym(port):
            continue
        seen: list[str] = []
        for attempt in range(1, TOR_ROTATE_TRIES + 1):
            time.sleep(2.0)
            after = _tor_egress_ip()
            if after:
                seen.append(after)
                if after != before and after not in avoid:
                    return True, (
                        f"Tor circuit rotated via control port {port} "
                        f"({before or '?'} -> {after})"
                    )
            if attempt < TOR_ROTATE_TRIES:
                signal_tor_newnym(port)
        if not seen:
            return False, (
                f"Control port {port} accepted the circuit request, "
                "but the new exit IP could not be verified."
            )
        last = seen[-1]
        if last != before:
            return True, (
                f"Tor circuit rotated via control port {port} "
                f"({before or '?'} -> {last}; every candidate exit was recently limited)"
            )
        return False, (
            f"Tor accepted the circuit request but the exit IP stayed at {last}"
        )

    # No control port: restart the portable daemon to force a new circuit.
    if is_portable_tor_running():
        stop_portable_tor()
        time.sleep(1.0)
        ok, msg = start_portable_tor()
        if ok:
            after = _tor_egress_ip()
            if after and not before:
                return True, f"Portable Tor restarted; exit confirmed at {after}"
            if after and after != before:
                return True, f"Portable Tor restarted ({before} -> {after})"
            return False, (
                "Portable Tor restarted, but the new exit IP could not be verified."
            )
        return False, msg

    active = get_active_tor_target()
    if active:
        return False, (
            f"External Tor on {active[0]}:{active[1]} has no usable control port"
        )
    ok, msg = start_portable_tor()
    if not ok:
        return False, msg
    after = _tor_egress_ip()
    if after:
        return True, f"Tor started; exit confirmed at {after}"
    return False, "Tor started, but the exit IP could not be verified."


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    """Read exactly ``size`` bytes or return what is available on close."""
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def open_socks5_tunnel(
    dest_host: str,
    dest_port: int,
    socks_host: str = "127.0.0.1",
    socks_port: int = 9050,
    timeout: float = 12.0,
    username: str = "",
    password: str = "",
) -> socket.socket:
    """Establish an upstream TCP tunnel through a SOCKS5 proxy server."""
    sock = socket.create_connection((socks_host, socks_port), timeout=timeout)
    try:
        # Offer no-auth, and username/password only when credentials were
        # supplied. Tor's SOCKS port prefers method 2 whenever it is offered,
        # even though it also accepts 0, so advertising it without credentials
        # makes every tunnel fail with "requires credentials".
        if username:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")
        resp = _recv_exact(sock, 2)
        if len(resp) < 2 or resp[0] != 5:
            raise ConnectionError("SOCKS5 proxy returned an invalid greeting")
        method = resp[1]
        if method == 0x02:
            if not username:
                raise ConnectionError("SOCKS5 proxy requires credentials")
            user_b = username.encode("utf-8")
            pass_b = password.encode("utf-8")
            if len(user_b) > 255 or len(pass_b) > 255:
                raise ConnectionError("SOCKS5 credentials are too long")
            sock.sendall(
                b"\x01"
                + bytes([len(user_b)])
                + user_b
                + bytes([len(pass_b)])
                + pass_b
            )
            auth = _recv_exact(sock, 2)
            if len(auth) < 2 or auth[1] != 0:
                raise ConnectionError("SOCKS5 proxy rejected the credentials")
        elif method != 0x00:
            raise ConnectionError(
                f"SOCKS5 proxy does not offer a supported auth method ({method})"
            )

        # Connect command: support IPv4 (ATYP=1), IPv6 (ATYP=4), and Domain (ATYP=3)
        port_bytes = dest_port.to_bytes(2, "big")
        try:
            ip_v4 = socket.inet_aton(dest_host)
            req = b"\x05\x01\x00\x01" + ip_v4 + port_bytes
        except OSError:
            try:
                ip_v6 = socket.inet_pton(socket.AF_INET6, dest_host)
                req = b"\x05\x01\x00\x04" + ip_v6 + port_bytes
            except (OSError, AttributeError):
                host_bytes = dest_host.encode("idna")
                req = (
                    b"\x05\x01\x00\x03"
                    + bytes([len(host_bytes)])
                    + host_bytes
                    + port_bytes
                )
        sock.sendall(req)

        reply = _recv_exact(sock, 4)
        if len(reply) < 4 or reply[1] != 0:
            code = reply[1] if len(reply) >= 2 else -1
            raise ConnectionError(
                f"SOCKS5 proxy connection failed (error code {code})"
            )

        atyp = reply[3]
        if atyp == 1:
            to_read = 6
        elif atyp == 4:
            to_read = 18
        elif atyp == 3:
            raw_len = _recv_exact(sock, 1)
            to_read = (raw_len[0] + 2) if raw_len else 0
        else:
            raise ConnectionError(f"SOCKS5 proxy returned unknown address type {atyp}")
        if to_read and len(_recv_exact(sock, to_read)) < to_read:
            raise ConnectionError("SOCKS5 proxy closed the reply early")

        sock.settimeout(None)
        return sock
    except Exception:
        sock.close()
        raise
