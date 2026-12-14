#!/usr/bin/env python3
"""Read-only macOS network interface, proxy, and loopback HTTP check."""
import http.server
import platform
import shutil
import socket
import subprocess
import threading
import urllib.request
from pathlib import Path


def parse_scutil_proxy(text):
    flags = {}
    for line in (text or '').splitlines():
        if ':' in line:
            k, v = line.split(':', 1)
            k = k.strip()
            if k in ('HTTPEnable', 'HTTPSEnable', 'SOCKSEnable', 'ProxyAutoConfigEnable'):
                flags[k] = v.strip() == '1'
    return flags


def snapshot():
    import psutil
    interfaces = []
    stats = psutil.net_if_stats()
    for name, addrs in sorted(psutil.net_if_addrs().items()):
        st = stats.get(name)
        ipv4 = any(a.family == socket.AF_INET for a in addrs)
        ipv6 = any(a.family == socket.AF_INET6 for a in addrs)
        interfaces.append({'name': name, 'up': bool(st and st.isup), 'ipv4': ipv4, 'ipv6': ipv6})

    system_proxy = {'available': False, 'flags': {}, 'message': 'scutil only on macOS'}
    if platform.system() == 'Darwin':
        try:
            res = subprocess.run(['/usr/sbin/scutil', '--proxy'], capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                system_proxy = {'available': True, 'flags': parse_scutil_proxy(res.stdout), 'message': 'ok'}
        except Exception as exc:
            system_proxy = {'available': False, 'flags': {}, 'message': str(exc)}

    return {
        'os': platform.system(),
        'interfaces': interfaces,
        'system_proxy': system_proxy,
        'warp_detected': bool(shutil.which('warp-cli') or Path('/Applications/Cloudflare WARP.app').is_dir()),
        'tor_detected': bool(shutil.which('tor') or Path('/opt/homebrew/bin/tor').is_file()),
    }


def loopback_test():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'ok')

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=3) as r:
            body = r.read().decode('utf-8')
            return {'ok': r.status == 200 and body == 'ok', 'status': r.status, 'port': port, 'body': body}
    finally:
        srv.shutdown()
        srv.server_close()
