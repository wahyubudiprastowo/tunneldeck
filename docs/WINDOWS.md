# TunnelDeck — Windows Guide

## Architecture Overview

TunnelDeck on Windows reuses the same cross-platform core as macOS (`ouc_common.py`,
`proxy_chain.py`, `zen_proxy.py`, `zen_relay.py`, `tor_manager.py`, `desktop_brand.py`,
`account_pool.py`, `ouc_firewall.py`, `doctor.py`) through native Windows adapters:

- **UI Runtime**: `pywebview` + WebView2 (`src/deck_dashboard_win.py`), sharing the macOS
  layout. The Windows HTML is generated from the macOS one by
  `tools/make_windows_ui.py` (labels swap `launchd`/`pfctl`/`.app` wording; layout and
  behaviour stay identical). Regenerate instead of hand-editing
  `src/ui/deck_dashboard_windows.html`.
- **Background Service**: Scheduled Task `TunnelDeck-Keeper`
  (`src/deck_service_win.py`) running the same executable with `--keeper`
  (`src/deck_keeper_win.py`, proxy on `127.0.0.1:41990`, relay on `41988`).
- **Platform Layer**: `src/deck_core_win.py` (tunnel modes, WARP/Tor/SSH -D/custom proxy,
  per-app launches with `HTTP(S)_PROXY`, OpenCode CLI/desktop discovery, egress, firewall)
  and `src/deck_network_win.py` (interface inventory and loopback probes).
- **Tunnel Engines**: `src/deck_tunnels_win.py` manages user-space, non-TUN engines —
  WARP via sing-box + wgcf (:40080), Xray (:40081), a sing-box profile (:40082),
  I2P via i2pd (:4444/:4447), and Tor pluggable-transport bridges (Snowflake / obfs4).
  Binaries are resolved from
  `%LOCALAPPDATA%\tunneldeck\bin` first, then PATH, then the Tor Expert Bundle's
  `pluggable_transports` folder. Tor circuit renewal uses ControlPort `SIGNAL NEWNYM`
  (seamless, no reconnect) on a configurable interval.
- **Data Directory**: `%LOCALAPPDATA%\opencode-unlimited\tunneldeck\` (`config.json`,
  `logs\keeper.log`, `logs\proxy.log`, …). The app is installed to
  `%LOCALAPPDATA%\opencode-unlimited\tunneldeck-app`.
- **Firewall Kill-Switch**: Windows Firewall rules via `netsh` (`src/ouc_firewall.py`).

## Building

```powershell
powershell -ExecutionPolicy Bypass -File .\build-windows-tunneldeck.ps1
```

Creates `dist-win\TunnelDeck\TunnelDeck.exe` (PyInstaller `--onedir --windowed`,
bundled WebView2 host through `pywebview` + `pythonnet`). Requires Python 3.11+; the script
provisions `.venv-win` automatically.

## Installing (in place, keeps existing TunnelDeck state)

Download `TunnelDeck-6.0.3-Setup.exe` from
[Releases](https://github.com/wahyubudiprastowo/tunneldeck/releases) and run it.
The Setup EXE installs to
`%LOCALAPPDATA%\opencode-unlimited\tunneldeck-app`, creates the Desktop/Start
Menu shortcuts, registers `TunnelDeck-Keeper`, and rewrites the PATH shims.

Build the Setup EXE yourself (requires [Inno Setup 6](https://jrsoftware.org/isinfo.php)):

```powershell
powershell -ExecutionPolicy Bypass -File .\build-windows-tunneldeck.ps1
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" .\TunnelDeck.iss
```

From a source checkout without Inno Setup:

```powershell
powershell -ExecutionPolicy Bypass -File .\install-windows-tunneldeck.ps1
```

Pass `-NoLaunch` to skip opening the window from the installer. `-InPlace` is
the post-install mode used by the Setup EXE: it assumes the files already sit in
`tunneldeck-app` and only creates shortcuts, registers the keeper, migrates the
OpenCode service proxy, and repairs the shims.

## Running

- Open **TunnelDeck** from the Desktop or Start Menu (no console window).
- The keeper starts at logon; the dashboard's Tunnels page can Start/Restart/Stop it.
- Proxy endpoint: `127.0.0.1:41990`. Apps launched from App Launcher inherit
  `HTTP_PROXY`/`HTTPS_PROXY`, so only those apps use the tunnel IP.
- After choosing a tunnel, use **Reconnect OpenCode** on the App Launcher page to connect
  OpenCode Desktop to that route. It checks that the local proxy listener is up, writes
  the current proxy into OpenCode's persistent `service.json` environment while
  preserving other settings, restarts OpenCode's background CLI service when available,
  then relaunches the Electron app with `--proxy-server`. Save work first: this button
  closes and reopens OpenCode so both processes take the new proxy settings.
- **App Instances (Different Proxy Tunnels)** — on the App Launcher page, the
  **App Instances** panel can run several instances of the same installed app at
  once, each through a different tunnel option. Choose an app, an optional name,
  and a route from the same tunnel options as Tunnels & Proxy: Primary
  TunnelDeck, WARP user-space, Xray, sing-box, Tor, I2P, SSH `-D`, or a custom
  `socks5://` / `http://` proxy URL. The route list shows whether each engine is
  currently live; built-in routes use the engine's live local URL.
  - Every non-primary route gets a dedicated local proxy listener hosted by the
    Keeper (`42200+`; the first few instances normally get `42200`, `42201`, …)
    pinned to the chosen route. The route is fixed per instance, never advances
    the primary proxy's shared pool index, and never falls back to a direct
    connection. Each listener publishes its route fingerprint so the UI can show
    when it is still switching.
  - Chromium/Electron apps (Chrome, Edge, OpenCode Desktop, …) launch with an
    isolated profile folder under
    `%LOCALAPPDATA%\opencode-unlimited\tunneldeck\app_profiles\<id>\`,
    `--proxy-server`, and a `--tunneldeck-profile` marker. OpenCode additionally
    gets isolated `APPDATA`/XDG config, data and state folders plus its own
    `service.json` and background-service port (`43300+`; the first instances
    normally get `43300`, `43301`, …). Other Win32 apps get isolated
    `APPDATA`/`LOCALAPPDATA`/XDG environment variables and the
    `TUNNELDECK_APP_PROFILE` marker, but an app with a single-instance lock may
    still refuse to open a second window; the row labels that mode
    `env-only`.
  - Use **Launch** / **Relaunch** / **Stop** / **Remove** on each row and
    **Save Route** to change the selected tunnel. Rows show route, listener
    state, PID, and an inline route selector. Removing an instance stops its
    processes and deletes its entry from `config.json`; profile files are kept
    on disk.
  - Legacy OpenCode profiles (`opencode_profiles`, listeners `42100+`,
    service ports `43100+`) remain supported and appear in the same panel as
    `OpenCode · legacy profile` rows. Generic app profiles are stored under
    `app_profiles` in `config.json`.
  - The normal **Reconnect OpenCode** button and regular App Launcher
    Launch/Stop/Relaunch actions only affect the primary instance and skip
    isolated profile process trees, so running instances stay alive. Removing
    or stopping one instance never touches a sibling instance of the same app.
  - Isolated OpenCode profiles do not inherit the primary profile's login or
    provider configuration; sign in or copy the provider config inside each new
    profile. Because OpenCode's config is isolated, the first launch may show a
    fresh setup screen.
  - This panel is Windows-only; the macOS dashboard hides it because macOS does
    not yet implement the per-app profile API.
- **Verify IP** reports success only when the TunnelDeck proxy itself reaches the egress
  check; a working direct PC connection no longer masks a dead selected tunnel.

### PATH shims (OpenCode CLI and desktop)

A pre-6.0 installer left `%LOCALAPPDATA%\opencode-unlimited\bin\opencode.cmd`
running `zen_lane.py`, which read the legacy lane config (`tor`/`tun`) and started its own
WARP proxy on a random port. That silently bypassed TunnelDeck for every `opencode` call,
including the dashboard's **Launch CLI** button, while the desktop app stayed on `:41990`.

`install-windows-tunneldeck.ps1` now rewrites `bin\opencode.cmd` and `bin\opencode-desktop.cmd`
so both use the TunnelDeck proxy port (`proxy_port` from `tunneldeck\config.json`, default `41990`) and
exec the real `opencode-cli.exe` / `OpenCode.exe`. While the TunnelDeck proxy is listening the
shim forces `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` to it, so a stale user or system proxy
cannot make `opencode` bypass the tunnel. When the TunnelDeck proxy is not listening the shim does
not add a proxy pointing at a dead local port; it launches the real CLI directly, while any
proxy the user configured globally still applies. The desktop shim always keeps Chromium's
`--proxy-server` flag so its network service stays on the tunnel.

Verify with:

```powershell
where.exe opencode
Get-Content "$env:LOCALAPPDATA\opencode-unlimited\bin\opencode.cmd"
```

`opencode-cli.exe` processes must show `HTTP_PROXY=http://127.0.0.1:41990` in their
environment; a random `:54xxx` port means a legacy `zen_lane.py` shim came back.

### End-to-end check: OpenCode really crosses the proxy

`tools\e2e_opencode_proxy.py` starts a TunnelDeck proxy from this checkout,
launches the real OpenCode client with the same proxy variables the shims use,
and logs every SOCKS connection it carries. The default mock mode maps a
non-resolvable provider host through the proxy, so the reply can only arrive
when OpenCode used TunnelDeck. Live mode chains that SOCKS hop into the running
Xray/sing-box listener and also compares the proxied and direct egress IPs.

```powershell
# Mock provider: no account or tunnel needed
set OPENCODE_BIN=%LOCALAPPDATA%\opencode-unlimited\bin\opencode.cmd
python tools\e2e_opencode_proxy.py

# Real provider through the active tunnel's SOCKS listener
set E2E_LIVE=1
set E2E_MODEL=opencode/deepseek-v4.1-flash-free
set E2E_XRAY_SOCKS=127.0.0.1:9050   # Xray :40081, Tor :9050, sing-box when selected
set OPENCODE_BIN=%LOCALAPPDATA%\opencode-unlimited\bin\opencode.cmd
python tools\e2e_opencode_proxy.py
```

A run ends with `RESULT ok=True`, prints the model reply, and in live mode shows
`EGRESS proxied=... direct=...` with two different addresses. The script writes
only to the system temp directory, never to the live lane files. It was verified
on the Windows host with OpenCode 2.5.1 in both modes, including lowercase-only
`https_proxy`/`http_proxy` (the shape `service.json` already uses). Point
`E2E_XRAY_SOCKS` at whichever listener the active mode owns — live mode fails with a
timeout if it chains into a port the keeper is not running. `E2E_TIMEOUT` (seconds) and
`E2E_PROMPT` override the client timeout and prompt; a directive prompt such as
"Do not use any tools. Output only: OK" keeps a chatty model from treating the audit as a
coding task.

For the installed paths, run each model through the shim and check the desktop service:

```powershell
call "%LOCALAPPDATA%\opencode-unlimited\bin\opencode.cmd" run --format json `
  --model opencode/nemotron-3.5-lightning-free "Do not use any tools. Output only: OK" < NUL

# The background service that the desktop app uses must hold the proxy connections
Get-NetTCPConnection -State Established |
  Where-Object { $_.RemotePort -eq 41990 } |
  Group-Object OwningProcess
```

A healthy service shows established connections to `127.0.0.1:41990`, and a connection
snapshot taken during a run must not show any direct `:443` sockets from OpenCode
processes — only loopback endpoints (`41990` proxy, `28894` service, PTY pipes).


### OpenCode 2.5 and the model relay

Windows ships OpenCode 2.5.x, whose config stores providers under `providers` with
`settings`/`package` fields (the macOS client still uses the legacy `provider` block on
2.4.x). A 2.5 client only attaches the account credential when the provider points at the
official endpoint. Pointing it at the loopback relay makes it send `Bearer public` — or the
key without the `x-opencode-org-id` header — and the very first request (session-title
generation) is answered with `429 FreeUsageLimitError`.

TunnelDeck therefore leaves `providers.opencode` at the official endpoint and relies on the shim's
`HTTP(S)_PROXY` plus the desktop app's `--proxy-server` for per-app tunnelling. The relay
toggle reports `relay wiring skipped…` instead of writing a baseURL that would break chat.
The Tunnels page reflects that in the Model Relay card as
`Not needed (OpenCode 2.5 uses the proxy)` instead of the misleading `Unwired (Offline)`,
and a skipped wire is reported as a success with the explanation above. On builds that still
use the legacy `provider` block the relay works as before and the card shows
`Wired`/`Unwired` plus the listener state. The background keeper only binds `:41988` when
the client is actually wired, so an "offline" relay on OpenCode 2.5 is expected, not a fault.
Egress rotation still happens at the proxy (`41990`) for WARP/Xray/Tor/custom modes.

A `429` from `curl` is not a quota reading: the free gate accepts a real OpenCode request
shape (large system prompt plus tools), while a small hand-written request hits the gate.
Test with the client itself:

```powershell
opencode run --standalone --model opencode/big-pickle "Reply with exactly OK"
```

Account quota comes from the user's OpenCode account; `Bearer public` is the anonymous
bucket, so a hand-written request is not a quota reading. Keep the OpenCode credential in
place — copy it from a signed-in machine, run `opencode auth login`, or import an
`opencode auth export` file with `opencode auth import <file>`. On 2.5.x
`opencode auth list` can print `No authenticated integrations` even while `opencode run`
still works, so use the client itself as the check.

### Free-tier quota follows the egress IP

The free-model gate (`429 FreeUsageLimitError`, `Free usage limit reached`) is enforced by
OpenCode, not by TunnelDeck. It is charged against the egress IP (with the stored key), so the same
OpenCode credential can work from one WARP address and be exhausted on another. Xray,
sing-box, and WARP userspace on Windows share one wgcf WARP registration, so they normally
egress from the same WARP address and switching between them does **not** reset the limit.
A health-driven key rotation (see below) can assign a different WARP address; that is
recovery, not a way to farm free requests. A Tor exit is a shared address and is usually
exhausted already.

Diagnose the tunnel and the quota separately:

```powershell
curl.exe -s -x http://127.0.0.1:41990 https://api.ipify.org
```

If that returns the tunnel address, the tunnel is alive. OpenCode 2.5.1's `opencode run`
can then wait on the upstream `retryAfterMs` instead of printing the 429; its background
service reports `provider.free-limit` immediately through the API. That is client
behaviour, not a dead tunnel. Wait for the address's free window to reset or configure a
non-free provider. Do not rotate WARP identities or Tor exits to chase a fresh free bucket.

Verified on the Windows host through both Xray and sing-box WARP: the client reaches the
upstream and receives `provider.free-limit` / HTTP 429 for egress `104.28.245.124`. The
same request path through Tor reaches the upstream and receives the same 429 from a shared
Tor exit. Neither result is a tunnel failure.

### OpenCode CLI under a non-console shell

`opencode run` in 2.5.1 waits for stdin when it is started from a service/WinRM shell and
can look hung. Workarounds that return immediately:

```powershell
# Redirect stdin from NUL and request JSON events
call "%LOCALAPPDATA%\opencode-unlimited\bin\opencode.cmd" run --format json --model opencode/big-pickle "hi" < NUL
```

`opencode run --server <url>` needs the API password from
`%USERPROFILE%\.config\opencode\service.json` in `OPENCODE_PASSWORD`; `opencode api` reads it
itself and talks to the background service. `run` without `--server`/`--standalone` also uses
that service, while `--standalone` starts a private server in the same process. Either way the
model call is made by a process that holds `HTTP(S)_PROXY`; the desktop service keeps its
connections to `127.0.0.1:41990` open between requests, and `--standalone` inherits the shim
environment. The PATH shims export `HTTP(S)_PROXY`/`ALL_PROXY` to `127.0.0.1:41990` and
overwrite any stale value inherited from the shell, so every CLI invocation follows the active
TunnelDeck tunnel even when a dead proxy is already set.

### Xray engine (:40081)

The **Xray :40081** mode runs Xray as a user-space SOCKS engine. With no custom config,
TunnelDeck builds a WARP profile with wgcf; **Renew IP Now** regenerates that profile and restarts
Xray. A custom Xray JSON config must contain a SOCKS inbound: TunnelDeck pins that inbound to
`127.0.0.1:40081` in a patched copy under `%LOCALAPPDATA%\tunneldeck\xray\` and never
modifies your file. TunnelDeck runs `xray run -test -c` before touching the running daemon, so a
bad config is rejected while the previous Xray keeps serving. A custom config owns its
credentials, so renewal reports that rotation must happen in that config/provider. Quoted
Windows paths, `%LOCALAPPDATA%`-style variables, and UTF-8 BOM files are accepted. Passing
a new path to the mode button or **Start** reloads the daemon instead of reusing whatever is
listening on `:40081`. A start is reported as running only after the spawned process survives
the listener check, so a port conflict or an immediately-crashing binary is not shown as
healthy.

### sing-box profile engine (:40082)

The **sing-box :40082** mode runs a provider profile without a system TUN interface.
Point the profile field at a full sing-box JSON config, a single outbound object, or a
single WireGuard endpoint object, then press **Start** or the mode button. TunnelDeck replaces the
profile's inbound side with `127.0.0.1:40082` (mixed SOCKS5/HTTP), forces WireGuard
endpoints to user-space (`"system": false`), and routes app traffic through it. Hysteria2,
TUIC, VLESS+Reality, Trojan, Shadowsocks, WireGuard, and any other outbound or endpoint
type supported by the installed sing-box build are available.

TunnelDeck stages the generated profile as `profile.pending.json`, validates it with
`sing-box check`, and only then atomically replaces the running `profile.json`. A bad edit
therefore leaves both the last-good profile and the running daemon untouched. Quoted Windows
paths, `%LOCALAPPDATA%`-style variables, and UTF-8 BOM files are accepted. A new path passed
to the mode button reloads the daemon; **Start** also reloads it after a profile edit, and a
blank **Start** reuses the saved path instead of clearing it. The same listener-survival
check applies, so a profile that binds and then exits is reported as a failed start. A profile owns its own endpoint
and credentials, so **Renew IP Now** reports that rotation must happen at the provider; use a
second profile or a new subscription link to change exits. Keep the full config in a stable
path: TunnelDeck reads it again whenever the keeper restarts the engine.

The built-in WARP profile resolves names through DoH (`https://1.1.1.1` over `warp-wg`,
`route.default_domain_resolver: warp-dns`) instead of plain UDP/53. Some WARP networks drop
UDP DNS, and then every hostname lookup through the profile times out even though the
tunnel carries traffic. DoH uses TCP/443 through the same endpoint, so it works on the same
networks and still bypasses ISP/corporate DNS.

TunnelDeck rebuilds the built-in WARP profile from the live wgcf registration every time it starts
the sing-box engine. The profile is a snapshot of the WireGuard key, while **Renew IP Now**
in Xray/WARP modes rotates that key; without the rebuild, a sing-box start after a renewal
comes up with a dead key and every request through `:40082` times out. The rebuild keeps the
current WARP endpoint choice from the shared index. A rebuild failure keeps the existing
profile instead of deleting it. Custom profiles are never rewritten: they own their
credentials.

Verified end-to-end on the host: `curl -x http://127.0.0.1:41990 https://api.ipify.org`
returns the WARP address and `opencode run --format json … < NUL` reaches the upstream
through sing-box (answering `provider.free-limit`, not a network error).

### Silent-dead WARP engines are detected and rotated

An open listener is not proof that a WireGuard hop works: after a key rotation the daemon
can keep `127.0.0.1:40080/40081/40082` open while every handshake stalls, so the UI shows
a healthy tunnel that answers nothing. TunnelDeck therefore probes the built-in WARP paths with
`curl` (`socks5h://…` to `https://1.1.1.1/cdn-cgi/trace`, expecting `warp=on`) right after
starting them. When the probe fails, TunnelDeck registers a fresh wgcf key, advances the WARP
endpoint, restarts the engine once, and reports success only if the probe passes. Custom
Xray and sing-box profiles are never rotated: they own their credentials.

The keeper repeats the probe at most every three minutes for WARP userspace, the built-in
Xray config, and the built-in sing-box WARP profile. Two consecutive failures restart the
engine with a fresh key instead of trusting a listener that answers nothing.

### Tor mode (:9050)

Selecting **Tor** starts TunnelDeck's portable Tor automatically and waits for the SOCKS listener
on `127.0.0.1:9050` before switching egress. Selecting Xray, sing-box, WARP, WARP
userspace, i2p, or SSH stops the portable Tor it owns. A stale `tor.exe` without a PID file
is swept by command line and data directory, so an orphan from a previous run cannot hold
`:9050`. A daemon that is still bootstrapping is reused instead of restarted, and a busy
SOCKS handshake counts as alive, so a loaded machine cannot kill a healthy circuit. Tor
exits are shared and normally already exhausted for OpenCode free models; Tor mode is for
anonymity/isolation, not for a fresh free quota.

## Diagnostics

```powershell
& "$env:LOCALAPPDATA\opencode-unlimited\tunneldeck-app\TunnelDeck.exe" --check
```

The `Network & Diagnostics` page runs the same probes (network inventory, loopback HTTP
tests, source diagnostics). Logs live under
`%LOCALAPPDATA%\opencode-unlimited\tunneldeck\logs\`.
