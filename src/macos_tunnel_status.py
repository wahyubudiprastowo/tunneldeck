#!/usr/bin/env python3
"""Read-only tunnel, WARP, and Tor inventory for macOS."""
import os
import platform
import shutil
import socket
import subprocess
from pathlib import Path

WARP_PATHS = (
    '/Applications/Cloudflare WARP.app/Contents/Resources/warp-cli',
    '/Applications/Cloudflare WARP.app/Contents/MacOS/warp-cli',
    '/usr/local/bin/warp-cli',
    '/opt/homebrew/bin/warp-cli',
)


def parse_warp_status(text):
    low = (text or '').lower()
    if 'connected' in low and 'disconnected' not in low:
        return 'Connected'
    if 'disconnected' in low:
        return 'Disconnected'
    return 'Unknown'


def snapshot():
    if platform.system() != 'Darwin':
        return {'ok': False, 'message': 'Tunnel status requires macOS.', 'tunnels': [], 'warp': {}, 'tor': {}}
    import psutil
    tunnels = []
    stats = psutil.net_if_stats()
    for name, addrs in sorted(psutil.net_if_addrs().items()):
        if not name.startswith(('utun', 'tun', 'wg', 'ipsec', 'ppp')):
            continue
        st = stats.get(name)
        tunnels.append({
            'name': name,
            'up': bool(st and st.isup),
            'ipv4': any(a.family == socket.AF_INET for a in addrs),
            'ipv6': any(a.family == socket.AF_INET6 for a in addrs),
        })

    warp_cli = shutil.which('warp-cli') or next((p for p in WARP_PATHS if Path(p).is_file()), None)
    warp_app = Path('/Applications/Cloudflare WARP.app').is_dir()
    w_status, w_detail = 'Unknown', 'CLI unavailable'
    if warp_cli and os.access(warp_cli, os.X_OK):
        try:
            res = subprocess.run([warp_cli, 'status'], capture_output=True, text=True, timeout=5)
            w_status = parse_warp_status(res.stdout + res.stderr)
            w_detail = (res.stdout or res.stderr).strip()[:200]
        except Exception as exc:
            w_detail = str(exc)

    tor_bin = shutil.which('tor') or next((p for p in ('/opt/homebrew/bin/tor', '/usr/local/bin/tor') if Path(p).is_file()), None)
    tor_procs = 0
    unreadable = 0
    for proc in psutil.process_iter(['name']):
        try:
            if (proc.info.get('name') or '').lower() == 'tor':
                tor_procs += 1
        except Exception:
            unreadable += 1

    return {
        'ok': True,
        'tunnels': tunnels,
        'warp': {'installed': bool(warp_cli or warp_app), 'status': w_status, 'detail': w_detail},
        'tor': {'binary_detected': bool(tor_bin), 'process_count': tor_procs, 'unreadable_candidates': unreadable, 'detail': tor_bin or 'not found'},
        'message': 'Local inventory only.',
    }
