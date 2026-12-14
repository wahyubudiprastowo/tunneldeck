# TunnelDeck — macOS Guide

## Architecture Overview

TunnelDeck on macOS reuses the cross-platform Python core (`deck_core.py`,
`deck_tunnels.py`, `deck_keeper.py`, `tor_manager.py`, `proxy_chain.py`,
`zen_proxy.py`, `zen_relay.py`, `ouc_common.py`) and adds native macOS adapters:

- **UI Runtime**: `pywebview` + WKWebView (`src/deck_dashboard.py` plus
  `src/ui/deck_dashboard.html`). The window title is **TunnelDeck**; the layout is
  the same one Windows renders.
- **Background Service**: a per-user LaunchAgent managed by `src/deck_service.py`
  with the label `local.tunneldeck.keeper`. It runs `src/deck_keeper.py`, which
  keeps the proxy on `127.0.0.1:41990` and the relay on `41988`.
- **Tunnel Engines**: `src/deck_tunnels.py` — WARP through sing-box + wgcf
  (`:40080`), Xray (`:40081`, custom configs pinned to a SOCKS inbound),
  sing-box profiles (`:40082`), I2P and portable Tor (`:9050`).
- **State**: `~/.local/share/tunneldeck/` (`config.json`, `egress_mode.json`,
  `logs/`, `locks/`, `wgcf/`, `xray/`, `singbox/`).
- **Firewall Kill-Switch**: macOS `pfctl` anchor `com.apple/opencode_leakguard`
  (`/etc/pf.anchors/com.apple.opencode_leakguard`) in `src/ouc_firewall.py`.
- **Single-Instance Locking**: POSIX `fcntl.flock` lockfiles in
  `~/.local/share/tunneldeck/locks/`.

## Packaging

```sh
./build-macos-tunneldeck.sh          # dist/TunnelDeck.app
./build-macos-tunneldeck.sh --dmg    # dist/TunnelDeck-6.0.0.dmg
```

The bundle is ad-hoc signed, carries its own Python runtime, `TunnelDeck.icns`
and `Info.plist` (`CFBundleIdentifier` `local.tunneldeck.app`, version 6.0).
Copy it to `/Applications` or run it straight from `dist/`.

The older native dashboard is still buildable as a separate bundle so the two
never overwrite each other:

```sh
./build-macos.sh --dmg               # dist/TunnelDeck Dashboard.app
```

## Install and uninstall

```sh
./install-macos.sh                   # legacy dashboard + CLI shims
./uninstall-macos-tunneldeck.sh      # remove TunnelDeck.app and launch agents
```

`install-macos.sh` installs the legacy `TunnelDeck Dashboard.app` bundle and the
CLI shims (`opencode-unlimited`, `zen-hop`, `zen-guard`, `warp-keeper`). The
TunnelDeck keeper is started from the dashboard's **Services** page, which
registers `~/Library/LaunchAgents/local.tunneldeck.keeper.plist`.

## Health checks

Each dashboard page calls `deck_status()` over the pywebview bridge. The same
snapshot is available from the CLI:

```sh
"/Applications/TunnelDeck.app/Contents/MacOS/TunnelDeck" --check
```

`--check` prints the JSON snapshot (egress mode, engine ports, keeper state,
renewal countdown) without opening a window.
