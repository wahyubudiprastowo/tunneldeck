#!/usr/bin/env python3
"""Local mock HTTP transport lab verifying 200 and 429 Retry-After preservation."""
import http.server
import threading
import urllib.error
import urllib.request


def run_lab():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == '/limit':
                self.send_response(429)
                self.send_header('Retry-After', '30')
                self.end_headers()
                self.wfile.write(b'rate limited')
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'ok')

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    checks = []
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/ok', timeout=3) as r:
            checks.append({'name': 'Mock HTTP 200', 'ok': r.status == 200, 'detail': f'HTTP {r.status}'})
        try:
            urllib.request.urlopen(f'http://127.0.0.1:{port}/limit', timeout=3)
            checks.append({'name': 'Mock HTTP 429', 'ok': False, 'detail': 'Expected 429'})
        except urllib.error.HTTPError as err:
            ra = err.headers.get('Retry-After')
            checks.append({'name': 'Mock HTTP 429', 'ok': err.code == 429 and ra == '30', 'detail': f'HTTP {err.code}; Retry-After: {ra}'})
    finally:
        srv.shutdown()
        srv.server_close()
    return {'ok': all(c['ok'] for c in checks), 'checks': checks, 'message': 'Isolated mock transport only.'}
