r"""End-to-end check: OpenCode -> TunnelDeck proxy -> SOCKS5 -> destination.

The unit tests mock the proxy chain. This script runs the real client instead:
it starts TunnelDeck's local CONNECT proxy from ``src/``, points OpenCode at it
through the same environment variables the Windows shims use, and records every
SOCKS connection. Two modes:

``mock`` (default)
    A local SOCKS5 server maps ``mock.invalid`` to a local OpenAI-compatible
    server. The provider base URL only resolves inside the proxy, so a direct
    request cannot pass. Proves OpenCode actually honours the proxy variables.

``live`` (``E2E_LIVE=1``)
    The SOCKS server chains into a real Xray/sing-box listener (default
    ``127.0.0.1:40081``) and OpenCode calls a real provider. The script also
    compares the egress IP through the proxy with the direct IP.

Environment:
    OPENCODE_BIN       OpenCode CLI (default ``opencode``; ``.cmd`` on Windows is fine)
    E2E_LIVE=1         Use the real tunnel + provider instead of the mock
    E2E_XRAY_SOCKS     host:port of the real tunnel SOCKS listener (default 127.0.0.1:40081)
    E2E_MODEL          provider/model to run (default mock/e2e-model, or set for live)
    E2E_EXPECT         text the reply must contain in live mode (default OK)
    E2E_PROMPT         prompt to send (default ``Reply with exactly OK``)
    E2E_PROXY_CASE     ``both`` (default), ``upper``, or ``lower`` proxy variables
    E2E_BYPASS_SHIM=1  Do not export TUNNELDECK_PORT (Windows shim port override)
    E2E_TIMEOUT        Seconds to allow the client run (default 180)

Usage (Windows, from a checkout):
    set E2E_LIVE=1
    set E2E_MODEL=opencode/deepseek-v4.1-flash-free
    set OPENCODE_BIN=%LOCALAPPDATA%\opencode-unlimited\bin\opencode.cmd
    python tools\e2e_opencode_proxy.py

Exit code 0 means OpenCode ran, the traffic crossed the proxy's SOCKS hop, and
the reply matched. The script only writes to a temporary directory; it never
touches the live TunnelDeck lane files.
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

HOST_ALIAS = "mock.invalid"
LOG = Path(tempfile.gettempdir()) / "tunneldeck-opencode-e2e.log"


def log(msg: str) -> None:
    line = f"{time.time():.3f} {msg}\n"
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(line)
    print(line, end="", flush=True)


class SocksServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class SocksHandler(socketserver.BaseRequestHandler):
    mock_port = 0
    upstream_socks: tuple[str, int] | None = None

    def handle(self) -> None:
        sock = self.request
        try:
            head = self._recv(sock, 2)
            if not head or head[0] != 5:
                return
            self._recv(sock, head[1])
            sock.sendall(b"\x05\x00")
            req = self._recv(sock, 4)
            if not req or req[1] != 1:
                sock.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            atyp = req[3]
            if atyp == 3:
                n = self._recv(sock, 1)[0]
                target_host = self._recv(sock, n).decode("idna")
            elif atyp == 1:
                target_host = socket.inet_ntoa(self._recv(sock, 4))
            else:
                target_host = socket.inet_ntop(socket.AF_INET6, self._recv(sock, 16))
            target_port = struct.unpack("!H", self._recv(sock, 2))[0]
            log(f"SOCKS CONNECT {target_host}:{target_port}")
            if SocksHandler.upstream_socks:
                upstream = socks_connect(
                    SocksHandler.upstream_socks, target_host, target_port
                )
            else:
                real_host = "127.0.0.1" if target_host == HOST_ALIAS else target_host
                real_port = (
                    SocksHandler.mock_port
                    if target_host == HOST_ALIAS
                    else target_port
                )
                upstream = socket.create_connection((real_host, real_port), timeout=10)
            sock.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            self._pump(sock, upstream)
        except Exception as exc:  # noqa: BLE001
            log(f"SOCKS error: {type(exc).__name__}: {exc}")
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _recv(sock: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("peer closed")
            buf += chunk
        return buf

    @staticmethod
    def _pump(a: socket.socket, b: socket.socket) -> None:
        def copy(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=copy, args=(b, a), daemon=True)
        t.start()
        copy(a, b)
        t.join(timeout=5)


def socks_connect(
    via: tuple[str, int], host: str, port: int, timeout: float = 15.0
) -> socket.socket:
    """Open a SOCKS5 chain through ``via`` (a real Xray/sing-box listener)."""
    sock = socket.create_connection(via, timeout=timeout)
    sock.sendall(b"\x05\x01\x00")
    if sock.recv(2) != b"\x05\x00":
        raise ConnectionError("upstream SOCKS greeting failed")
    raw_host = host.encode("idna")
    req = (
        b"\x05\x01\x00\x03"
        + bytes([len(raw_host)])
        + raw_host
        + struct.pack("!H", port)
    )
    sock.sendall(req)
    reply = sock.recv(4)
    if len(reply) < 4 or reply[1] != 0:
        raise ConnectionError(f"upstream SOCKS CONNECT refused: {reply!r}")
    atyp = reply[3]
    if atyp == 1:
        sock.recv(4)
    elif atyp == 3:
        sock.recv(sock.recv(1)[0])
    elif atyp == 4:
        sock.recv(16)
    sock.recv(2)
    sock.settimeout(None)
    return sock


class MockAPI(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        log("API " + fmt % args)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(length) if length else b""

    def do_GET(self) -> None:  # noqa: N802
        log(f"API GET {self.path}")
        self._json({"ok": True})

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_body()
        log(f"API POST {self.path} bytes={len(body)}")
        try:
            payload = json.loads(body or b"{}")
        except ValueError:
            payload = {}
        if payload.get("stream"):
            self._stream()
        else:
            self._json(self._completion())

    def _completion(self) -> dict:
        return {
            "id": "chatcmpl-e2e",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": "e2e-model",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "E2E-TUNNEL-OK"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

    def _stream(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        chunk = {
            "id": "chatcmpl-e2e",
            "object": "chat.completion.chunk",
            "created": int(time.time()),
            "model": "e2e-model",
            "choices": [
                {
                    "index": 0,
                    "delta": {"role": "assistant", "content": "E2E-TUNNEL-OK"},
                    "finish_reason": None,
                }
            ],
        }
        done_chunk = {
            "id": "chatcmpl-e2e",
            "object": "chat.completion.chunk",
            "created": int(time.time()),
            "model": "e2e-model",
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
        }
        for item in (chunk, done_chunk):
            self.wfile.write(b"data: " + json.dumps(item).encode() + b"\n\n")
            self.wfile.flush()
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()

    def _json(self, payload: dict) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    LOG.unlink(missing_ok=True)
    import proxy_chain
    import zen_proxy

    tmp = Path(tempfile.mkdtemp(prefix="tunneldeck-e2e-"))
    # Keep the test's log/status files out of the live TunnelDeck lane.
    zen_proxy.LANE_DIR = tmp
    zen_proxy.PROXY_LOG_FILE = tmp / "proxy.log"
    zen_proxy.PROXY_STATUS_FILE = tmp / "proxy_status.json"
    zen_proxy.FALLBACK_FLAG = tmp / "fallback.flag"
    proxy_chain.EGRESS_CONFIG_FILE = tmp / "egress.json"
    proxy_chain.PROXY_INDEX_FILE = tmp / "index.txt"
    proxy_chain.RELAY_INSECURE_FLAG = tmp / "relay_insecure.flag"
    proxy_chain.LANE_DIR = tmp

    live = os.environ.get("E2E_LIVE") == "1"
    live_upstream = os.environ.get("E2E_XRAY_SOCKS", "127.0.0.1:40081")
    socks_port = free_port()
    socks = SocksServer(("127.0.0.1", socks_port), SocksHandler)
    if live:
        up_host, _, up_port = live_upstream.rpartition(":")
        SocksHandler.upstream_socks = (up_host, int(up_port))
        log(f"live mode: chaining through real tunnel socks {live_upstream}")
    threading.Thread(target=socks.serve_forever, daemon=True).start()
    log(f"socks listening {socks_port}")

    api = ThreadingHTTPServer(("127.0.0.1", 0), MockAPI)
    mock_port = api.server_address[1]
    SocksHandler.mock_port = mock_port
    threading.Thread(target=api.serve_forever, daemon=True).start()
    log(f"mock api listening {mock_port}")

    proxy_chain.set_egress_config(
        "custom", f"socks5://127.0.0.1:{socks_port}", "socks5", "isolated"
    )

    _srv, proxy_port, edge = zen_proxy.start_proxy_server(0)
    log(f"TunnelDeck proxy listening {proxy_port} edge={edge or 'isolated'}")

    config = {
        "$schema": "https://opencode.ai/config.json",
        "provider": {
            "mock": {
                "npm": "@ai-sdk/openai-compatible",
                "name": "Mock",
                "options": {
                    "baseURL": f"http://{HOST_ALIAS}:{mock_port}/v1",
                    "apiKey": "e2e-key",
                },
                "models": {"e2e-model": {"name": "E2E Model"}},
            }
        },
    }
    env = os.environ.copy()
    proxy_url = f"http://127.0.0.1:{proxy_port}"
    proxy_case = os.environ.get("E2E_PROXY_CASE", "both")
    for key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ):
        env.pop(key, None)
    keys = {
        "both": (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ),
        "upper": ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"),
        "lower": ("http_proxy", "https_proxy", "all_proxy"),
    }[proxy_case]
    for key in keys:
        env[key] = proxy_url
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost,::1"
    if live:
        env.pop("OPENCODE_CONFIG_CONTENT", None)
    else:
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps(config)
    # The Windows shim pins the proxy to this port while it listens, which is
    # exactly what this test wants to exercise.
    if os.environ.get("E2E_BYPASS_SHIM") != "1":
        env["TUNNELDECK_PORT"] = str(proxy_port)
    env["OPENCODE_DISABLE_TELEMETRY"] = "1"

    model = os.environ.get("E2E_MODEL", "mock/e2e-model")
    prompt = (
        os.environ.get("E2E_PROMPT", "Reply with exactly OK")
        if live
        else "Reply with the marker only."
    )
    cmd = [
        os.environ.get("OPENCODE_BIN", "opencode"),
        "run",
        "--standalone",
        "--model",
        model,
        prompt,
    ]
    log("running " + " ".join(cmd))
    if os.name == "nt" and cmd[0].lower().endswith((".cmd", ".bat")):
        cmd = ["cmd.exe", "/c", *cmd]
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=float(os.environ.get("E2E_TIMEOUT", "180")),
        )
    except subprocess.TimeoutExpired as exc:
        log(f"opencode timeout: {exc}")
        return 2
    log(f"opencode exit={proc.returncode}")
    print("--- stdout ---\n" + proc.stdout)
    print("--- stderr ---\n" + proc.stderr)
    events = LOG.read_text(encoding="utf-8")
    if live:
        through_socks = (
            "SOCKS CONNECT models.opencode.ai:" in events
            or "SOCKS CONNECT opencode.ai:" in events
        )
        api_hit = False
        expect = os.environ.get("E2E_EXPECT", "OK")
        ok = proc.returncode == 0 and through_socks and expect in proc.stdout
        curl = os.environ.get("CURL_BIN", "curl")
        try:
            proxied_ip = subprocess.run(
                [
                    curl,
                    "-s",
                    "--max-time",
                    "30",
                    "-x",
                    f"http://127.0.0.1:{proxy_port}",
                    "https://api.ipify.org",
                ],
                capture_output=True,
                text=True,
                timeout=45,
            ).stdout.strip()
            direct_ip = subprocess.run(
                [curl, "-s", "--max-time", "20", "https://api.ipify.org"],
                capture_output=True,
                text=True,
                timeout=35,
            ).stdout.strip()
            log(f"EGRESS proxied={proxied_ip} direct={direct_ip}")
            ok = ok and bool(proxied_ip) and proxied_ip != direct_ip
        except Exception as exc:  # noqa: BLE001
            log(f"EGRESS check failed: {exc}")
            ok = False
    else:
        through_socks = f"SOCKS CONNECT {HOST_ALIAS}:" in events
        api_hit = "API POST" in events
        ok = (
            proc.returncode == 0
            and through_socks
            and api_hit
            and "E2E-TUNNEL-OK" in proc.stdout
        )
    log(
        f"RESULT ok={ok} live={live} through_socks={through_socks} "
        f"api_hit={api_hit} proxy_case={proxy_case} bin={cmd[0]}"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
