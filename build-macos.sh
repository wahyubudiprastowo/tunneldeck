#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "build-macos.sh must run on macOS." >&2
  exit 2
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "Run build-macos.sh as a standard user, without sudo." >&2
  exit 2
fi

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$REPO_DIR/dist"
MAKE_DMG=0

while [ $# -gt 0 ]; do
  case "$1" in
    --output-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --dmg)
      MAKE_DMG=1
      shift
      ;;
    *)
      echo "Usage: $0 [--output-dir DIR] [--dmg]" >&2
      exit 2
      ;;
  esac
done

if [ ! -x "$REPO_DIR/.venv/bin/python" ]; then
  python3 -m venv "$REPO_DIR/.venv"
  "$REPO_DIR/.venv/bin/pip" install --upgrade pip
  "$REPO_DIR/.venv/bin/pip" install -r "$REPO_DIR/requirements-macos.txt"
fi

"$REPO_DIR/.venv/bin/python" "$REPO_DIR/build-macos-app.py" --repo "$REPO_DIR" --output-dir "$OUT_DIR" --force

if [ "$MAKE_DMG" -eq 1 ]; then
  DMG_PATH="$OUT_DIR/TunnelDeck-Dashboard-macOS.dmg"
  rm -f "$DMG_PATH"
  hdiutil create -volname "TunnelDeck Dashboard" -srcfolder "$OUT_DIR/TunnelDeck Dashboard.app" -ov -format UDZO "$DMG_PATH"
  echo "Created DMG: $DMG_PATH"
fi
