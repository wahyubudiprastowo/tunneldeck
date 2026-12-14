#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "uninstall-macos.sh must run on macOS." >&2
  exit 2
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "Run uninstall-macos.sh as a standard user, without sudo." >&2
  exit 2
fi

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
PURGE=0
APP_DIR="$HOME/Applications"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"

while [ $# -gt 0 ]; do
  case "$1" in
    --purge)
      PURGE=1
      shift
      ;;
    --app-dir)
      APP_DIR="$2"
      shift 2
      ;;
    *)
      echo "Usage: $0 [--purge] [--app-dir DIR]" >&2
      exit 2
      ;;
  esac
done

PY="$REPO_DIR/.venv/bin/python"
if [ -x "$PY" ] && [ -f "$REPO_DIR/src/macos_service.py" ]; then
  "$PY" "$REPO_DIR/src/macos_service.py" uninstall --worker all >/dev/null 2>&1 || true
  "$PY" "$REPO_DIR/src/macos_service.py" uninstall >/dev/null 2>&1 || true
fi

for label in local.tunneldeck.health local.tunneldeck.keeper local.tunneldeck.guard local.tunneldeck.watchdog local.tunneldeck.proxy local.tunneldeck.relay; do
  plist="$HOME/Library/LaunchAgents/$label.plist"
  launchctl bootout "gui/$(id -u)/$label" >/dev/null 2>&1 || true
  rm -f "$plist"
done

pkill -f "TunnelDeck.app/Contents" >/dev/null 2>&1 || true

rm -rf "$APP_DIR/TunnelDeck.app" "$HOME/Applications/TunnelDeck.app"
if [ -w "/Applications/TunnelDeck.app" ] || [ -w "/Applications" ]; then
  rm -rf "/Applications/TunnelDeck.app"
fi
for shim in opencode-unlimited opencode-unlimited-doctor zen-hop zen-guard warp-keeper; do
  rm -f "$BIN_DIR/$shim"
done

if [ "$PURGE" -eq 1 ]; then
  rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/opencode-unlimited"
  rm -rf "$HOME/Library/Application Support/TunnelDeckLocal"
fi

echo "Uninstalled TunnelDeck macOS app, LaunchAgents, and CLI shims."
