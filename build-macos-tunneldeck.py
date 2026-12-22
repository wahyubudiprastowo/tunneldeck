#!/usr/bin/env python3
"""Build a standalone TunnelDeck.app bundle for macOS."""
import argparse
import importlib.util
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def _load_common_builder(repo: Path):
    spec = importlib.util.spec_from_file_location("build_macos_app", repo / "build-macos-app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build(repo, output_dir, force=False):
    repo = Path(repo).resolve(strict=True)
    output_dir = Path(output_dir).expanduser().resolve()
    python = repo / ".venv/bin/python"
    for path in (
        python,
        repo / "src/deck_dashboard.py",
        repo / "src/deck_core.py",
        repo / "src/deck_keeper.py",
        repo / "src/deck_service.py",
        repo / "src/ui/deck_dashboard.html",
    ):
        if not path.is_file():
            raise ValueError(f"Missing prerequisite: {path}")

    common = _load_common_builder(repo)
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / "TunnelDeck.app"
    if target.exists() or target.is_symlink():
        if not force:
            raise ValueError(f"{target} already exists. Move it aside or pass --force.")
        shutil.rmtree(target) if target.is_dir() and not target.is_symlink() else target.unlink()

    with tempfile.TemporaryDirectory(prefix=".tunneldeck-build-", dir=output_dir) as tmp:
        app = Path(tmp) / "TunnelDeck.app"
        contents = app / "Contents"
        macos = contents / "MacOS"
        resources = contents / "Resources"
        macos.mkdir(parents=True)
        resources.mkdir(parents=True)
        has_icon = common._build_icns(repo, resources)
        common._bundle_standalone(repo, contents)
        plist = {
            "CFBundleName": "TunnelDeck",
            "CFBundleDisplayName": "TunnelDeck",
            "CFBundleIdentifier": "local.tunneldeck.app",
            "CFBundleExecutable": "TunnelDeck",
            "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": "6.0.2",
            "CFBundleVersion": "6.0.2",
            "CFBundleInfoDictionaryVersion": "6.0",
            "LSMinimumSystemVersion": "12.0",
            "LSArchitecturePriority": ["arm64", "x86_64"],
            "NSHighResolutionCapable": True,
            "NSAppleEventsUsageDescription": "TunnelDeck uses AppleScript to open Terminal for CLI proxy runs or authorize pfctl firewall rules.",
        }
        if has_icon:
            plist["CFBundleIconFile"] = "TunnelDeck"
        (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
        ver = f"{sys.version_info.major}.{sys.version_info.minor}"
        launcher = macos / "TunnelDeck"
        launcher.write_text(
            f'''#!/bin/sh
set -eu
if [ "$(/usr/bin/id -u)" -eq 0 ]; then exit 2; fi
CONTENTS="$(cd "$(dirname "$0")/.." && pwd)"
PY="$CONTENTS/Frameworks/Python.framework/Versions/{ver}/bin/python{ver}"
APP_DIR="$CONTENTS/Resources/app"
if [ ! -x "$PY" ] || [ ! -f "$APP_DIR/src/deck_dashboard.py" ]; then
    /usr/bin/osascript -e 'display alert "TunnelDeck" message "Bundled runtime or application files are missing." as critical' || true
    exit 1
fi
cd "$APP_DIR"
exec "$PY" -E -s -B "$APP_DIR/src/deck_dashboard.py" "$@"
''',
            encoding="utf-8",
        )
        launcher.chmod(0o755)
        codesign = shutil.which("codesign")
        if codesign:
            signed = subprocess.run(
                [codesign, "--force", "--deep", "--sign", "-", str(app)],
                capture_output=True, text=True, timeout=120,
            )
            if signed.returncode != 0:
                raise ValueError(f"codesign failed: {signed.stderr.strip()}")
        app.rename(target)
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parent))
    parser.add_argument("--output-dir", default=str(Path.home() / "Applications"))
    parser.add_argument("--force", action="store_true", help="Overwrite existing TunnelDeck.app")
    args = parser.parse_args()
    if sys.platform != "darwin" or os.geteuid() == 0:
        parser.exit(2, "Run on macOS as a standard user, without sudo.\n")
    target = build(args.repo, args.output_dir, force=args.force)
    print(f"Created: {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
