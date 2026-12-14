#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "install-macos.sh must run on macOS." >&2
  exit 2
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "Run install-macos.sh as a standard user, without sudo." >&2
  exit 2
fi

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
WITH_SERVICES=0
APP_DIR="$HOME/Applications"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"

while [ $# -gt 0 ]; do
  case "$1" in
    --with-services)
      WITH_SERVICES=1
      shift
      ;;
    --app-dir)
      APP_DIR="$2"
      shift 2
      ;;
    *)
      echo "Usage: $0 [--with-services] [--app-dir DIR]" >&2
      exit 2
      ;;
  esac
done

if [ ! -x "$REPO_DIR/.venv/bin/python" ]; then
  python3 -m venv "$REPO_DIR/.venv"
fi
"$REPO_DIR/.venv/bin/pip" install -q -r "$REPO_DIR/requirements-macos.txt"

PY="$REPO_DIR/.venv/bin/python"
"$PY" "$REPO_DIR/build-macos-app.py" --repo "$REPO_DIR" --output-dir "$APP_DIR" --force

mkdir -p "$BIN_DIR"
write_shim() {
  local name="$1"
  local script="$2"
  cat > "$BIN_DIR/$name" <<EOF
#!/bin/sh
exec "$PY" "$REPO_DIR/src/$script" "\$@"
EOF
  chmod 0755 "$BIN_DIR/$name"
}

write_shim "opencode-unlimited" "zen_lane.py"
write_shim "opencode-unlimited-doctor" "doctor.py"
write_shim "zen-hop" "zen_hop.py"
write_shim "zen-guard" "zen_guard.py"
write_shim "warp-keeper" "warp_keeper.py"

if [ "$WITH_SERVICES" -eq 1 ]; then
  "$PY" "$REPO_DIR/src/macos_service.py" install --worker all
fi

echo "Installed TunnelDeck.app -> $APP_DIR/TunnelDeck.app"
echo "Installed CLI shims -> $BIN_DIR"
echo "Open from Finder/Spotlight or run: open \"$APP_DIR/TunnelDeck.app\""
