"""Network inventory and loopback self-test for TunnelDeck (Windows)."""

from __future__ import annotations

import socket
import subprocess
import time
from typing import Any

from ouc_common import CREATE_NO_WINDOW, RELAY_PORT, run_hidden

DECK_DEFAULT_PROXY_PORT = 41990


def _deck_proxy_port() -> int:
    """The TunnelDeck proxy port is configurable; keep diagnostics in sync with it."""
    try:
        from deck_core_win import load_config

        return int(load_config().get("proxy_port", DECK_DEFAULT_PROXY_PORT))
    except Exception:
        return DECK_DEFAULT_PROXY_PORT


def _targets() -> tuple[tuple[str, int], ...]:
    return (
        ("TunnelDeck proxy", _deck_proxy_port()),
        ("Model relay", RELAY_PORT),
        ("Tor SOCKS", 9050),
    )


def _ps_json(script: str, timeout: float = 20.0) -> Any:
    import base64
    import json

    b64 = base64.b64encode(script.encode("utf-16-le")).decode()
    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", b64],
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    try:
        return json.loads((res.stdout or "").strip() or "null")
    except ValueError:
        return None


def _default_routes() -> list[str]:
    try:
        res = run_hidden(["route", "print", "-4", "0.0.0.0"], timeout=8.0)
        lines = [ln.strip() for ln in (res.stdout or "").splitlines()]
        return [ln for ln in lines if ln.startswith("0.0.0.0") and "0.0.0.0" in ln]
    except Exception:
        return []


def _dns_servers() -> list[str]:
    data = _ps_json(
        "Get-DnsClientServerAddress -AddressFamily IPv4 | "
        "ForEach-Object { [pscustomobject]@{if=$_.InterfaceAlias; dns=@($_.ServerAddresses)} } | ConvertTo-Json -Compress"
    )
    out: list[str] = []
    if isinstance(data, dict):
        data = [data]
    for row in data or []:
        for srv in row.get("dns") or []:
            if srv and srv not in out:
                out.append(str(srv))
    return out


def snapshot() -> dict[str, Any]:
    import psutil

    interfaces: dict[str, Any] = {}
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    for name, entries in addrs.items():
        st = stats.get(name)
        rows: list[dict[str, str]] = []
        for e in entries:
            fam = {socket.AF_INET: "IPv4", socket.AF_INET6: "IPv6"}.get(e.family, str(e.family))
            if fam not in ("IPv4", "IPv6"):
                continue
            address = e.address.split("%", 1)[0]
            rows.append({"family": fam, "address": address, "netmask": e.netmask or "", "broadcast": e.broadcast or ""})
        interfaces[name] = {
            "up": bool(st.isup) if st else False,
            "speed_mbps": int(st.speed) if st else 0,
            "addresses": rows,
        }

    listening: list[dict[str, Any]] = []
    try:
        for c in psutil.net_connections(kind="tcp"):
            if c.status == psutil.CONN_LISTEN:
                listening.append({"addr": c.laddr.ip if c.laddr else "", "port": c.laddr.port if c.laddr else 0})
    except Exception:
        listening = []
    listening.sort(key=lambda r: (r["port"], r["addr"]))

    proxy_ports = {
        label: {"port": port, "listening": _port_open(port)} for label, port in _targets()
    }
    return {
        "host": socket.gethostname(),
        "interfaces": interfaces,
        "default_routes": _default_routes(),
        "dns_servers": _dns_servers(),
        "proxy_ports": proxy_ports,
        "listening_tcp": listening,
    }


def _port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.3) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def loopback_test() -> dict[str, Any]:
    import requests

    session = requests.Session()
    session.trust_env = False
    results: list[dict[str, Any]] = []

    def probe(label: str, proxy: str | None) -> None:
        start = time.monotonic()
        try:
            proxies = {"http": proxy, "https": proxy} if proxy else None
            res = session.get("https://api64.ipify.org", proxies=proxies, timeout=10)
            ms = round((time.monotonic() - start) * 1000, 1)
            results.append({
                "route": label,
                "ok": bool(res.ok),
                "http_status": res.status_code,
                "ms": ms,
                "egress_ip": (res.text or "").strip()[:64] if res.ok else "",
            })
        except Exception as exc:
            results.append({
                "route": label,
                "ok": False,
                "http_status": 0,
                "ms": round((time.monotonic() - start) * 1000, 1),
                "error": str(exc)[:160],
            })

    deck_port = _deck_proxy_port()
    probe("Direct (no proxy)", None)
    probe(f"TunnelDeck proxy :{deck_port}", f"http://127.0.0.1:{deck_port}")
    probe(f"Model relay :{RELAY_PORT}", f"http://127.0.0.1:{RELAY_PORT}")

    ports = {label: {"port": port, "listening": _port_open(port)} for label, port in _targets()}
    return {"ok": any(r["ok"] for r in results), "probes": results, "ports": ports}
