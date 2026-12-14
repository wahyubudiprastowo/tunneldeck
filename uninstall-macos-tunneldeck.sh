#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "uninstall-macos-tunneldeck.sh must run on macOS." >&2
  exit 2
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "Run uninstall-macos-tunneldeck.sh as a standard user, without sudo." >&2
  exit 2
fi

PURGE=0
if [ "${1:-}" = "--purge" ]; then
  PURGE=1
fi

launchctl bootout "gui/$(id -u)/local.tunneldeck.keeper" >/dev/null 2>&1 || true
rm -f "$HOME/Library/LaunchAgents/local.tunneldeck.keeper.plist"
pkill -f "TunnelDeck.app/Contents" >/dev/null 2>&1 || true
rm -rf "$HOME/Applications/TunnelDeck.app"
if [ -w "/Applications/TunnelDeck.app" ] || [ -w "/Applications" ]; then
  rm -rf "/Applications/TunnelDeck.app"
fi
if [ "$PURGE" -eq 1 ]; then
  rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/tunneldeck"
fi
echo "Uninstalled TunnelDeck."
