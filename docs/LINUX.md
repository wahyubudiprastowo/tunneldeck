# TunnelDeck on Linux

The Linux build is the original terminal lane: Cloudflare WARP in isolated proxy
mode, a root keeper, a user guard, and an `opencode` shim. It is the same egress
model as the Windows/macOS app, but it does **not** ship the desktop dashboard
yet — the dashboard backend (`src/deck_dashboard.py`) is built on launchd,
`pmset` and macOS-only helpers, so shipping an untested port would be worse than
being explicit about the gap.

## Requirements

- systemd with a working user session (`systemd-run --user --scope true`)
- `/dev/net/tun` available (not inside a plain Docker container)
- `python3`, `curl`, and sudo
- A supported package manager for WARP: apt, dnf, pacman, nix, or zypper. If
  `warp-cli` is already installed, no package manager is required.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/wahyubudiprastowo/tunneldeck/main/install.sh | bash
```

From a clone:

```sh
./install.sh
```

The installer registers Cloudflare WARP (`warp-cli`), switches it to isolated
proxy mode on `127.0.0.1:40000`, installs the keeper/guard units, and rewrites
`~/.local/bin/opencode` to enter the lane before calling the real CLI.

## What gets installed

| Item | Path / unit |
| --- | --- |
| State | `~/.local/share/opencode-unlimited/` |
| Scripts | `~/.local/share/opencode-unlimited/scripts/` |
| Python lane modules | `~/.local/share/opencode-unlimited/python/` |
| Root keeper | `opencode-unlimited-keeper.service` |
| User guard | `~/.config/systemd/user/opencode-unlimited-guard.service` |
| CLI shim | `~/.local/bin/opencode` |
| Health check | `opencode-unlimited-doctor` |
| Fresh identity | `opencode-unlimited-hop` |

The `opencode-unlimited` folder names are kept on purpose: the install path, the
systemd unit names and the PATH shim predate the TunnelDeck rename, and changing
them would break in-place upgrades.

## Daily use

```sh
opencode                              # runs through the lane
opencode-unlimited-doctor             # health / egress check
opencode-unlimited-hop                # rotate the WARP identity
systemctl status opencode-unlimited-keeper
systemctl --user status opencode-unlimited-guard
```

The lane is per-command. Your host connection, SSH session and other apps keep
the normal route; only `opencode` launched through the shim uses WARP.

## Known gap

There is no Linux GUI in 6.0. The Windows and macOS dashboards share the same
HTML (`src/ui/deck_dashboard*.html`) and the same feature set; a Linux port needs
a NetworkManager/systemd backend plus a tested engine lifecycle first.
