# Architecture

How the TunnelDeck 6.0 pieces fit, which process owns which invariant, and where
state lives. Written for someone changing the code, not for someone installing
it. The 5.x lane (`warp_keeper.py`, `zen_guard.py`, `avatar_ui.py`) still ships
for in-place upgrades, but the desktop app and its keeper use the `deck_*` stack
described here.

## The shape

The product is a local egress controller, not a system VPN. One HTTP/CONNECT
proxy on `127.0.0.1:41990` accepts traffic from apps TunnelDeck launches, and the
keeper decides which engine carries that connection. Everything else on the
machine keeps its normal route.

Seven modes, one active at a time, stored in `config.json` (`active_tunnel`):

| mode | engine | local listener |
|---|---|---|
| `warp` | Cloudflare WARP userspace via sing-box + wgcf | `127.0.0.1:40080` |
| `xray` | bundled Xray-core with a WARP outbound, or a user JSON | `127.0.0.1:40081` |
| `singbox` | sing-box profile: VLESS/Reality, Hysteria2, TUIC, Trojan, Shadowsocks, WireGuard | `127.0.0.1:40082` |
| `tor` | portable Tor | `127.0.0.1:9050` |
| `ssh` | `ssh -D` | `127.0.0.1:10880` |
| `custom` | user SOCKS5/HTTP proxy list | remote |
| `system-warp` | the official WARP client (legacy lane) | system |

Custom Xray and sing-box profiles are never rewritten: they own their
credentials. Built-in WARP profiles are rebuilt from the live wgcf registration
on every start.

## Processes

| process | file | responsibility |
|---|---|---|
| dashboard | `deck_dashboard.py` (macOS), `deck_dashboard_win.py` (Windows) | pywebview window, status snapshot, start/stop, app launcher, log tail |
| keeper | `deck_keeper.py`, `deck_keeper_win.py` | service proxy, optional model relay, engine lifecycle, WARP probe, IP renewal |
| service control | `deck_service.py`, `deck_service_win.py` | LaunchAgent `local.tunneldeck.keeper` / Scheduled Task `TunnelDeck-Keeper` |
| platform adapter | `deck_core.py`, `deck_core_win.py` | config, mode selection, egress reporting, per-app launch |
| engines | `deck_tunnels.py`, `deck_tunnels_win.py` | start/stop/probe sing-box, Xray, Tor, WARP, SSH |
| shared dialler | `zen_proxy.py`, `proxy_chain.py`, `zen_relay.py` | HTTP/CONNECT proxy, upstream selection, relay |

The dashboard is the only process a user starts. The keeper is installed as a
logon agent and can also be started from the dashboard.

## Request path

```
app / CLI launched by TunnelDeck
  |
  +-- HTTP_PROXY / HTTPS_PROXY = http://127.0.0.1:41990
         zen_proxy handler -> proxy_chain -> active engine listener
```

The keeper binds `:41990` and forwards each connection to the listener of the
active mode. Switching modes only changes the upstream target; the client keeps
the same proxy address, so no app config changes.

The model relay on `127.0.0.1:41988` is **on demand**. It starts only when the
client config points a provider `baseURL` at it (`model_relay_wired()`). OpenCode
2.5 on Windows deliberately keeps the official endpoint, because pointing the
provider at the loopback relay drops the account credential and turns the first
request into a `429`. On those installs the relay stays off by design.

## Keeper and self-heal

The keeper owns three invariants:

1. **The proxy is listening.** If the proxy thread dies, it is restarted with
   backoff.
2. **The engine is up.** A missing engine process or a closed listener triggers
   a restart.
3. **The engine actually carries traffic.** After start, and at most every 60
   seconds, the keeper probes the engine's SOCKS port against
   `https://1.1.1.1/cdn-cgi/trace`, expecting `warp=on`. A hard connection
   timeout restarts the engine immediately and rotates the wgcf key/endpoint;
   softer errors need two consecutive failures. Custom Xray and sing-box
   profiles are never rotated or rewritten.

Auto-renew rotates the WARP registration on a configurable interval and
restarts the active engine.

## Windows vs macOS

The two platforms share `zen_proxy`, `zen_relay`, `proxy_chain`, `tor_manager`,
`ouc_common` and the dashboard HTML. They differ only in the adapter layer:

- **Services** — launchd LaunchAgent on macOS; Scheduled Task `TunnelDeck-Keeper`
  running the same EXE with `--keeper` on Windows.
- **Engines** — macOS resolves binaries from PATH/Homebrew; Windows resolves them
  from `%LOCALAPPDATA%\tunneldeck\bin` first.
- **Firewall** — macOS uses pf; Windows uses `netsh` rules when the user enables
  the kill switch.
- **UI copy** — `tools/make_windows_ui.py` generates the Windows HTML from the
  macOS HTML, swapping only platform wording (`launchd` → Scheduled Task, etc.).
  Layout and behaviour stay identical.

## State

| path | contents |
|---|---|
| `config.json` | proxy port, active tunnel, per-mode options, app assignments |
| `egress_mode.json` | last resolved egress mode |
| `renew_state.json`, `tor_renew_state.json` | rotation timestamps |
| `relay_wall.json` | last quota wall the relay saw |
| `keeper_heartbeat.txt` | keeper liveness |
| `logs/keeper.log`, `logs/proxy.log`, `logs/relay.log` | human-readable history |
| `wgcf/` | WARP registration, generated sing-box profile |
| `xray/xray.json` | generated or user Xray config |

macOS root: `~/.local/share/tunneldeck/`
Windows root: `%LOCALAPPDATA%\opencode-unlimited\tunneldeck\`

The `opencode-unlimited` Windows folder name is intentionally kept: the PATH
shim, scheduled task and in-place upgrade path predate the rename.

## Invariants

1. One stable proxy address (`:41990`) for every mode.
2. A mode switch never changes the client's proxy configuration.
3. User Xray/sing-box profiles are read-only inputs.
4. A listener that answers nothing is not healthy: probe the egress, not just the
   port.
5. Engine restarts are visible in `keeper.log`, with the probe result that
   triggered them.
6. The dashboard never blocks on the network; long probes run in the keeper.

## Known gaps (6.0)

- No Linux desktop dashboard. The Linux lane is terminal/systemd only.
- Hysteria2, TUIC, VLESS+Reality, Trojan, Shadowsocks and WireGuard have unit
  tests for config conversion but no live end-to-end run.
- Windows relay is deliberately off for OpenCode 2.5 (see above).
- macOS app bundles are ad-hoc signed but not notarized; Windows installers have
  no Authenticode signature.
- Legacy 5.x lane files still ship for in-place upgrades and are disabled by the
  installer; they are not used by the 6.0 dashboard.

## Tests

```sh
python -m unittest discover -s tests -p "test_*.py"
```

The suite covers the proxy/relay wire and unwire paths, WARP key rotation and
egress probing, sing-box profile conversion, Tor portability, dashboard service
control, and Windows scheduler parsing. Platform-only tests skip cleanly on the
other OS; the current baseline is 352 tests on macOS (7 skipped).
