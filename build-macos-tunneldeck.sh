#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "build-macos-tunneldeck.sh must run on macOS." >&2
  exit 2
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "Run build-macos-tunneldeck.sh as a standard user, without sudo." >&2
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
  "$REPO_DIR/.venv/bin/pip" install -q -r "$REPO_DIR/requirements-macos.txt"
fi

"$REPO_DIR/.venv/bin/python" "$REPO_DIR/build-macos-tunneldeck.py" --repo "$REPO_DIR" --output-dir "$OUT_DIR" --force

if [ "$MAKE_DMG" -eq 1 ]; then
  DMG_PATH="$OUT_DIR/TunnelDeck-6.0.3.dmg"
  rm -f "$DMG_PATH"
  STAGE="$(mktemp -d "${TMPDIR:-/tmp}/tunneldeck-dmg.XXXXXX")"
  trap 'rm -rf "$STAGE"' EXIT
  ditto "$OUT_DIR/TunnelDeck.app" "$STAGE/TunnelDeck.app"
  ln -s /Applications "$STAGE/Applications"
  hdiutil create -volname "TunnelDeck" -srcfolder "$STAGE" -ov -format UDZO "$DMG_PATH"
  echo "Created DMG: $DMG_PATH"
fi
