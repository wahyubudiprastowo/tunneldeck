# Changelog

Newest first. Version numbers match the badge in the README.

## 6.0.3

Generic multi-instance routing for any Windows app, with routes picked directly
from TunnelDeck's tunnel options.

### Added

- **App Instances (Different Proxy Tunnels).** The App Launcher panel now runs
  two instances of any installed Windows `.exe` at once, not only OpenCode. Add
  an instance by choosing the app, optional name, and a tunnel route from the
  same options as Tunnels & Proxy: Primary TunnelDeck, WARP user-space
  (`:40080`), Xray (`:40081`), sing-box (`:40082`), Tor (`:9050`), I2P (`:4444`),
  SSH `-D`, or a custom `socks5://`/`http://` URL. Built-in options resolve the
  live engine URL and show whether the engine is currently online.
- **Dedicated fixed-route listeners.** Every non-primary route gets a Keeper
  listener from `42200+` pinned to that route, so instances never advance the
  shared proxy pool or fall back to a direct connection. Keeper reconciliation
  starts, swaps and stops these listeners as profiles change, and publishes a
  route fingerprint so the dashboard can show a pending switch.
- **Per-app isolation.** Chromium/Electron apps launch with `--user-data-dir`
  under `tunneldeck\app_profiles\<id>`, `--proxy-server` and a
  `--tunneldeck-profile` marker. OpenCode additionally gets isolated
  `APPDATA`/XDG folders and its own `service.json` and background-service port
  from `43300+`. Other Win32 apps receive isolated `APPDATA`/`LOCALAPPDATA`/XDG
  environment variables and an environment marker; the UI notes that apps with
  a single-instance lock may still reject a second window.
- **Legacy OpenCode instances kept.** Existing `opencode_profiles`, its `42100+`
  listeners, `43100+` service ports and all legacy OpenCode APIs and config stay
  compatible. The unified panel shows legacy rows next to generic app profiles.
- **Process ownership and protection.** Launch/Stop/Relaunch on the normal App
  Launcher skips isolated profile process trees, and stop/relaunch on one
  instance never terminates a sibling instance of the same app.

### Fixed

- The dashboard `app_profiles()` API degrades gracefully when installed-app
  enumeration or a component fails instead of losing the whole panel.
- The focused-input refresh guard no longer blocks refresh after actions in
  instance rows.

## 6.0.2

Windows keeper stability, and macOS OpenCode routing parity.

### Fixed

- **Windows keeper stopped after 72 hours.** `deck_service_win.register()` used
  `schtasks /Create` defaults, so any re-registration replaced the hardened task
  with a 72-hour `ExecutionTimeLimit`, no restart and no periodic trigger. Task
  Scheduler terminated the keeper (`0x41306`) three days after it started and
  the proxy stayed offline until the next logon. The task is now registered
  from XML with `ExecutionTimeLimit=PT0S`, restart on failure, battery-friendly
  settings and a five-minute repetition trigger; starting a stopped task
  re-registers it first. The installer uses the same settings.
- **Fresh Windows install stopped before registering the keeper.** The
  installer's `schtasks /End` for a task that does not exist yet wrote to
  stderr, which `$ErrorActionPreference = 'Stop'` turned into a fatal
  `NativeCommandError` before `Register-ScheduledTask` ran. The call is now
  silenced through `cmd.exe` redirection. The installer owns shortcuts (the
  helper skips its duplicates) and uninstall removes the installed files and
  any per-user shortcuts left by older builds.
- **Windows launch and Reconnect parity.** Launching OpenCode through TunnelDeck
  now writes the proxy environment into `service.json` on every launch, not
  only when migrating a legacy port. Reconnect OpenCode uses the desktop's
  bundled `opencode-cli` to stop the background service before relaunching, so
  the freshly spawned service inherits the proxy environment.
- **macOS OpenCode routed through TunnelDeck.** `service.json` receives the
  `HTTP(S)_PROXY` / `ALL_PROXY` environment for the selected TunnelDeck proxy,
  and the dashboard gains Reconnect OpenCode, which stops the background CLI
  service and relaunches the app so the service inherits the proxy env. A
  config with only the modern `providers` schema uses the proxy and reports the
  relay as `Not needed`. A hybrid config that still has an active legacy
  `provider.opencode` entry must keep the loopback relay alive; treating an
  unrelated modern provider as proof the relay was unused caused
  `ECONNREFUSED` on `127.0.0.1:41988`.
- **Reconnect OpenCode lives in App Launcher.** The action moved out of
  Tunnels & Proxy so tunnel controls stay separate from per-app launch and
  routing controls.

### Added

- **Multiple OpenCode instances with different proxies on Windows.** The App
  Launcher gains an **OpenCode Instances (Different Proxies)** panel. The
  primary instance keeps the standard profile and main proxy; each added
  instance gets an isolated profile folder (`APPDATA` + XDG config/data/state),
  its own background-service port, and a dedicated fixed-route proxy listener
  hosted by the Keeper (`42100+`). Launch/Relaunch/Stop affect only the chosen
  instance, and two OpenCode Desktops can stay live at once through distinct
  egress IPs without touching the shared proxy pool or leaking direct. Routes
  can be any reachable `socks5://` or `http://` URL. Platforms without the
  profile API hide the panel.

## 6.0.1

Windows routing fixes, plus an honest model-relay status for OpenCode 2.5.

### Fixed

- **Reconnect OpenCode.** New dashboard action on the Tunnels page writes the
  current proxy into OpenCode's `service.json`, restarts the background CLI
  service, and relaunches the desktop app with `--proxy-server`. Previously the
  desktop could be reopened while its long-running service kept an old or dead
  proxy environment.
- **Verify IP.** Success now requires the TunnelDeck proxy itself to reach the
  egress check; a working direct connection no longer masks a dead tunnel.
- **Fast failure.** A refused, timed-out, or CONNECT-refused SOCKS route is no
  longer retried as HTTP, which used to add five seconds to every failed
  OpenCode request. The scheme fallback remains for a non-SOCKS greeting.
- **Model relay status.** OpenCode 2.5 keeps its provider on the official
  endpoint, so the Tunnels card shows `Not needed (OpenCode 2.5 uses the proxy)`
  instead of a misleading `Unwired (Offline)`, and a skipped wire is reported
  as a success with the reason.

### Changed

- The Windows executable now carries version metadata, and the dashboard passes
  the TunnelDeck icon to pywebview so the window icon is correct even when run
  from source.

### Tests

- New Windows regressions for tunnel mapping, service wiring, Verify IP, and
  Reconnect OpenCode.
- `tools/e2e_opencode_proxy.py` runs OpenCode through a logging proxy hop, with
  mock and live modes; `docs/WINDOWS.md` documents the per-model audit.

## 6.0

Renamed the product to **TunnelDeck**. Display names, executable names, bundle
identifiers, launchd labels, scheduled task names, mutex names, Python modules,
state folders and documentation all use the new brand; no old-brand string or
module path remains in the tree. The `opencode-unlimited` folder namespace is
kept because the PATH shim and the in-place upgrade path live there.

### Added

- **Egress health probe.** WARP userspace, the built-in Xray config and the
  built-in sing-box WARP profile are probed through their local SOCKS port
  (`https://1.1.1.1/cdn-cgi/trace`, expecting `warp=on`) right after start.
  A dead handshake behind an open listener now rotates the wgcf key and the
  endpoint once instead of reporting success.
- **Keeper self-heal.** The same probe runs at most every minute for those
  three modes. A hard connection timeout restarts the engine at once with a
  fresh key; softer errors need two consecutive failures. Custom Xray and
  sing-box profiles are never rotated.
- **Installers.** The Windows Setup EXE (Inno Setup) copies the PyInstaller app,
  creates shortcuts, registers `TunnelDeck-Keeper` and repairs the PATH shims;
  the macOS DMG is built from `build-macos-tunneldeck.sh --dmg`. Both are
  attached to the GitHub release.
- **Cross-platform CI.** The unit suite runs on Windows, macOS and Linux for
  pushes and pull requests.
- **Linux documentation.** `docs/LINUX.md` describes the terminal lane, the
  systemd units and the current dashboard gap.

### Changed

- **New TunnelDeck mark.** The old "A" app icon is replaced by the hexagon-`T`
  logo (`src/assets/TunnelDeck.ico` / `TunnelDeck.icns`) on macOS and Windows,
  and the dashboard header now draws the matching hexagon mark with the
  `Tunnel`/`Deck` two-tone wordmark.
- **README.** New dashboard screenshot, Windows/macOS/Linux download table,
  Linux quick start, and a 6.0 changelog summary. The legacy tabbed GUI uses the
  same mark and window title.


### Fixed

- **macOS bundle signing and keeper path.** The copied Python framework now
  restores its standard symlinks before ad-hoc signing; signing failures stop
  the build instead of being ignored. The LaunchAgent uses the bundled runtime,
  and both app and keeper avoid writing bytecode into the signed bundle.
- **Legacy icon fallback removed.** All Windows build scripts and the legacy UI
  now use `TunnelDeck.ico`; the obsolete `avatar.ico` asset is removed.
- **Silent-dead tunnel shown as running.** A WireGuard daemon could keep
  `:40080`/`:40081`/`:40082` open while every request stalled. The keeper used
  to trust the listener alone.
- **macOS build refreshed.** The app bundle is now `TunnelDeck.app` (6.0) with
  `local.tunneldeck.app`, and the older dashboard builds as
  `TunnelDeck Dashboard.app` so the two cannot overwrite each other.

## 5.0

Renamed the product. The install folder and the scheduled task names keep the
old `opencode-unlimited` spelling so an existing install upgrades in place; only
the product name, the executable, and the window title changed.

### Fixed

- **Rotation on Tor and custom pools.** The guard held every rotation back while
  a response was still streaming. That is only true on WARP, where a reconnect
  resets every live socket; a new circuit or proxy node leaves open streams
  alone. The quiet-window rule is now WARP and Clean only.
- **Auto-start would not stay off.** When task registration was refused the
  installer fell back to `HKCU\...\Run` values, and nothing removed them later.
  Deleting the tasks then still started Keeper and Guard at the next logon. Both
  storage paths are cleared together now, the Watchdog task is included, and a
  refused disable is reported instead of claimed as a success.
- **Doctor on IPv4 exits.** An IPv4 egress on Tor or a custom pool is expected
  and is no longer reported as a broken `/64` rotation.

### Changed

- README rewritten. The duplicated v3.0 section, the stale "Tor exits are
  refused" line, and the broken UTF-8 in two tables are gone.
- `install.sh` fetches from this repository instead of the removed GitHub
  mirror.
- Frozen build accepts `--worker watchdog`, so the packaged app can run the
  recovery agent without the Python sources.

## 4.0

- Two-lane block relay in `relay/`: `prefix`, `warpgate`, and `hybrid`.
- WarpGate pool for operators without an IPv6 allocation.
- Guard falls back to Tor when the WARP allowance stops following the rotated
  address, instead of parking rotation until the reset.
- Relay wall pickup through `lane/relay_wall.json`.
- Redesigned dashboard.
