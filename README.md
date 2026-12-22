# TunnelDeck

[![Version](https://img.shields.io/badge/version-6.0.3-6b8cff?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-0078d4?style=flat-square)](#)
[![Tests](https://github.com/wahyubudiprastowo/tunneldeck/actions/workflows/tests.yml/badge.svg)](https://github.com/wahyubudiprastowo/tunneldeck/actions/workflows/tests.yml)

TunnelDeck is a local egress controller. It keeps one loopback proxy on
`127.0.0.1:41990`, and that proxy can leave through Cloudflare WARP, an Xray
profile, a sing-box profile, Tor, an SSH `-D` tunnel, or any SOCKS5/HTTP proxy
you already run. Apps and CLI commands launched from TunnelDeck use that proxy;
everything else on the machine keeps its normal connection.

![TunnelDeck dashboard on Windows](assets/ui-preview.png)

Keep the MIT license and the credit if you fork this. Don't strip the author and
ship it as your own work.

## Download

| Platform | Installer | Notes |
| --- | --- | --- |
| Windows 10/11 x64 | [TunnelDeck-6.0.3-Setup.exe](https://github.com/wahyubudiprastowo/tunneldeck/releases/download/v6.0.3/TunnelDeck-6.0.3-Setup.exe) | Copies the app, creates Desktop/Start Menu shortcuts, registers the `TunnelDeck-Keeper` logon task and rewrites the `opencode` shims. Unsigned, so SmartScreen shows a prompt. |
| macOS 12+ (Apple silicon) | [TunnelDeck-6.0.3.dmg](https://github.com/wahyubudiprastowo/tunneldeck/releases/download/v6.0.3/TunnelDeck-6.0.3.dmg) | Drag `TunnelDeck.app` to Applications. Ad-hoc signed but not notarized; right-click and choose **Open** the first time. |
| Linux (systemd) | [install.sh](https://raw.githubusercontent.com/wahyubudiprastowo/tunneldeck/main/install.sh) | Terminal lane: Cloudflare WARP, systemd keeper/guard and an `opencode` shim. The desktop dashboard is Windows/macOS only for now. |

All releases: [github.com/wahyubudiprastowo/tunneldeck/releases](https://github.com/wahyubudiprastowo/tunneldeck/releases).

## What's new in 6.0.3

- **App Instances for any Windows app** — run two instances of the same
  installed app side by side, each through a different tunnel option picked
  directly from the existing list (Primary TunnelDeck, WARP user-space, Xray,
  sing-box, Tor, I2P, SSH `-D`, or a custom proxy URL). Every non-primary route
  gets its own Keeper listener, and Chromium/Electron apps get an isolated
  profile folder. OpenCode also gets its own background-service port and
  `service.json`. Legacy OpenCode instances stay supported in the same panel.
- **Live validation on Windows** — two Chrome instances and two OpenCode
  instances ran at once through Xray and Tor with distinct egress IPs
  (`104.28.245.128` vs a Tor exit confirmed by `check.torproject.org`), no
  direct-IP leak, and the legacy OpenCode listener untouched.

## What's new in 6.0

- **TunnelDeck identity** — new name, hexagon-`T` mark and dashboard header on
  both platforms; installer, tasks, modules and docs renamed.
- **Windows Setup EXE and macOS DMG** — both installers are produced from this
  source tree. macOS is ad-hoc signed but not notarized; Windows has no
  Authenticode signature yet.
- **WARP egress probe and self-heal** — the keeper probes the real handshake
  through the local SOCKS port at most every 60 seconds. A hard connection
  timeout restarts the engine immediately with a rotated wgcf key; softer errors
  need two consecutive failures.
- **Linux installer refreshed** — same TunnelDeck banner and repo URLs, terminal
  lane unchanged.
- **Cross-platform test suite** — 352 unit tests, with Windows-specific registry
  and scheduler tests skipped on other operating systems and CI runs on all
  three supported desktop platforms.

## What it does

- **Per-app routing** — launch a browser, editor, or CLI command through the
  selected tunnel without changing the system route.
- **One stable proxy** — every mode delivers SOCKS5 to the same local HTTP/CONNECT
  proxy, so switching tunnels does not change the app configuration.
- **User-space engines** — no TUN adapter, no admin-owned system route on
  Windows and macOS. WARP runs through sing-box + wgcf, Xray and sing-box
  profiles stay in their own ports, and Tor runs from the portable bundle.
- **Automatic recovery** — the keeper watches the proxy, restarts an engine that
  died, and probes the WARP hop itself so a listener that answers nothing is not
  reported as healthy.
- **IP renewal** — a toggle and a **Renew IP Now** button rotate the WARP
  registration and restart the active engine, on a configurable interval.
- **OpenCode integration** — a PATH shim and a launch button route `opencode`
  through `:41990` while the proxy is listening. On Windows, App Launcher can
  run multiple instances of any installed app at once (Chrome, OpenCode, or
  another `.exe`), each with an isolated profile and its own dedicated proxy
  route selected from the tunnel options.

## Tunnel modes

| Mode | Engine | Local port | Notes |
| --- | --- | --- | --- |
| WARP | Cloudflare WARP client | system | Needs the official WARP app |
| WARP (user-space) | sing-box + wgcf | `40080` | DoH over the tunnel; no TUN |
| Xray | Xray-core + wgcf, or your JSON | `40081` | A custom config must expose a SOCKS inbound |
| sing-box profile | sing-box | `40082` | VLESS/Reality, Hysteria2, TUIC, Trojan, Shadowsocks, WireGuard |
| Tor | portable Tor | `9050` | NewNYM rotation, pluggable transports |
| SSH | `ssh -D` | `10880` | Any reachable SSH host |
| Custom proxy | your proxy | — | SOCKS5 or HTTP, comma-separated list |

Custom Xray and sing-box profiles are never rewritten: they own their
credentials. The built-in WARP profiles are rebuilt from the live wgcf
registration on every start.

## Quick start (Windows)

Run the installer from [Download](#download), or build it yourself:

```powershell
powershell -ExecutionPolicy Bypass -File .\build-windows-tunneldeck.ps1
powershell -ExecutionPolicy Bypass -File .\install-windows-tunneldeck.ps1
```

The build produces `dist-win\TunnelDeck\TunnelDeck.exe` (PyInstaller one-folder,
windowed). The installer copies it to
`%LOCALAPPDATA%\opencode-unlimited\tunneldeck-app`, creates Desktop/Start Menu
shortcuts, registers the `TunnelDeck-Keeper` logon task, and rewrites the
`opencode` shims. `install-windows-tunneldeck.ps1 -InPlace` is the post-install
mode used by the Setup EXE.

## Quick start (macOS)

```sh
./build-macos-tunneldeck.sh --dmg
open "dist/TunnelDeck.app"
```

The bundle carries its own Python runtime and `Info.plist`
(`local.tunneldeck.app`, version 6.0). The optional keeper runs as the LaunchAgent
`local.tunneldeck.keeper`; install it from the dashboard's Services page or with
`./install-macos.sh --with-services` for the legacy workers.

## Quick start (Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/wahyubudiprastowo/tunneldeck/main/install.sh | bash
opencode
```

The Linux lane runs Cloudflare WARP in isolated proxy mode (`127.0.0.1:40000`),
installs the `opencode-unlimited-keeper` systemd service (root, tunnel + kill
switch) and the `opencode-unlimited-guard` user service (wall watcher /
rotation), and replaces `~/.local/bin/opencode` with a lane shim. Health:
`opencode-unlimited-doctor`; fresh identity: `opencode-unlimited-hop`. See
[`docs/LINUX.md`](docs/LINUX.md).

## Free-tier quota

OpenCode's free allowance is charged to the **egress IP** of the request, not to
a session or the tunnel mode. Switching from Xray to sing-box or Tor can still
land on a bucket that is already used. TunnelDeck reports upstream `429
FreeUsageLimitError` as a quota response, not as a tunnel failure. It does not
rotate exits to farm fresh buckets; rotation exists for connectivity, not for
evading limits.

## Ports and state

| Item | Windows | macOS |
| --- | --- | --- |
| State | `%LOCALAPPDATA%\opencode-unlimited\tunneldeck\` | `~/.local/share/tunneldeck/` |
| Engines | `%LOCALAPPDATA%\tunneldeck\` | `~/.local/share/tunneldeck/` |
| Proxy | `127.0.0.1:41990` | `127.0.0.1:41990` |
| Model relay | `127.0.0.1:41988` (on demand) | `127.0.0.1:41988` (on demand) |
| CDP (debug) | `127.0.0.1:9222` | `127.0.0.1:9222` |

Linux keeps its state under `~/.local/share/opencode-unlimited/` because the
install path predates the rename: WARP proxy `127.0.0.1:40000`, keepers managed
by systemd, no CDP port.

## Layout

```
src/deck_core.py          shared tunnel/egress model (macOS)
src/deck_core_win.py      Windows adapter
src/deck_tunnels.py       sing-box / Xray / Tor / WARP engines (macOS)
src/deck_tunnels_win.py   the same engines on Windows
src/deck_dashboard.py     macOS UI bridge (pywebview)
src/deck_dashboard_win.py Windows UI bridge
src/deck_app_profiles_win.py  generic per-app multi-instance profiles (Windows)
src/deck_keeper*.py       background proxy + tunnel keeper
src/deck_service*.py      LaunchAgent / Scheduled Task control
src/ui/deck_dashboard*    dashboard UI (Windows copy is generated)
src/avatar_ui.py          legacy tabbed GUI, exported icon source
install.sh                Linux terminal lane (systemd)
install-windows-tunneldeck.ps1   Windows in-place installer
```

## Build and test

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-macos.txt
.venv/bin/python -m unittest discover -s tests -p "test_*.py"
```

```powershell
python -m unittest discover -s tests -p "test_*.py"
```

Platform guides: [`docs/WINDOWS.md`](docs/WINDOWS.md),
[`docs/MACOS.md`](docs/MACOS.md), [`docs/LINUX.md`](docs/LINUX.md).
Internal design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Credit

Built and maintained by [wahyubudiprastowo](https://github.com/wahyubudiprastowo).
Repository: [wahyubudiprastowo/tunneldeck](https://github.com/wahyubudiprastowo/tunneldeck).

MIT, copyright 2026 wahyubudiprastowo.
