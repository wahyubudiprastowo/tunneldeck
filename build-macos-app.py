#!/usr/bin/env python3
"""Build a standalone TunnelDeck Dashboard.app bundle for macOS."""
import argparse
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def _build_icns(repo: Path, resources_dir: Path) -> bool:
    """Install TunnelDeck.icns (or build it from TunnelDeck.ico)."""
    assets = repo / 'src' / 'assets'
    ready_icns = assets / 'TunnelDeck.icns'
    if ready_icns.is_file():
        try:
            shutil.copy2(ready_icns, resources_dir / 'TunnelDeck.icns')
            return True
        except Exception:
            pass
    ico = assets / 'TunnelDeck.ico'
    if not ico.is_file():
        return False
    sips = shutil.which('sips')
    iconutil = shutil.which('iconutil')
    if not sips or not iconutil:
        return False
    try:
        with tempfile.TemporaryDirectory(prefix='.sb-icon-') as tmp:
            iconset = Path(tmp) / 'TunnelDeck.iconset'
            iconset.mkdir()
            base_png = Path(tmp) / 'base.png'
            res = subprocess.run([sips, '-s', 'format', 'png', str(ico), '--out', str(base_png)],
                                 capture_output=True, text=True, timeout=15)
            if res.returncode != 0 or not base_png.is_file():
                return False
            for size in (16, 32, 128, 256, 512):
                subprocess.run([sips, '-z', str(size), str(size), str(base_png),
                                '--out', str(iconset / f'icon_{size}x{size}.png')],
                               capture_output=True, timeout=10)
                if size <= 256:
                    dbl = size * 2
                    subprocess.run([sips, '-z', str(dbl), str(dbl), str(base_png),
                                    '--out', str(iconset / f'icon_{size}x{size}@2x.png')],
                                   capture_output=True, timeout=10)
            icns_out = resources_dir / 'TunnelDeck.icns'
            res_icns = subprocess.run([iconutil, '-c', 'icns', str(iconset), '-o', str(icns_out)],
                                      capture_output=True, text=True, timeout=15)
            return res_icns.returncode == 0 and icns_out.is_file()
    except Exception:
        return False


def _relocate_macho(contents: Path, py_ver_dir: Path) -> None:
    """Copy non-system dylibs into Contents/Frameworks/lib and rewrite Mach-O install names."""
    otool = shutil.which('otool')
    intool = shutil.which('install_name_tool')
    if not otool or not intool:
        return
    lib_dir = contents / 'Frameworks' / 'lib'
    lib_dir.mkdir(parents=True, exist_ok=True)
    py_dylib_prefix = str(Path(sys.base_prefix).resolve())
    copied: dict[str, Path] = {}
    queue: list[Path] = [
        py_ver_dir / 'bin' / f'python{sys.version_info.major}.{sys.version_info.minor}',
        py_ver_dir / 'Python',
    ]
    queue.extend((py_ver_dir / 'lib').rglob('*.so'))
    queue.extend((py_ver_dir / 'lib').rglob('*.dylib'))

    seen: set[Path] = set()
    while queue:
        target = queue.pop(0)
        if not target.is_file() or target.is_symlink() or target in seen:
            continue
        seen.add(target)
        res = subprocess.run([otool, '-L', str(target)], capture_output=True, text=True, timeout=10)
        if res.returncode != 0:
            continue
        target.chmod(target.stat().st_mode | 0o200)
        for line in res.stdout.splitlines()[1:]:
            dep = line.strip().split(' (', 1)[0]
            if not dep or dep.startswith(('/usr/lib/', '/System/Library/', '@')):
                continue
            if dep.startswith(py_dylib_prefix) and dep.endswith('/Python'):
                rel = os.path.relpath(py_ver_dir / 'Python', target.parent)
                subprocess.run([intool, '-change', dep, f'@loader_path/{rel}', str(target)],
                               capture_output=True, timeout=10)
                continue
            dep_path = Path(dep)
            if not dep_path.is_file():
                continue
            if dep not in copied:
                dest = lib_dir / dep_path.name
                if not dest.exists():
                    shutil.copy2(dep_path, dest)
                    dest.chmod(dest.stat().st_mode | 0o200)
                    subprocess.run([intool, '-id', f'@rpath/{dest.name}', str(dest)],
                                   capture_output=True, timeout=10)
                copied[dep] = dest
                queue.append(dest)
            rel_lib = os.path.relpath(copied[dep], target.parent)
            subprocess.run([intool, '-change', dep, f'@loader_path/{rel_lib}', str(target)],
                           capture_output=True, timeout=10)
    codesign = shutil.which('codesign')
    if codesign:
        for signed_target in [*copied.values(), *seen]:
            subprocess.run([codesign, '--force', '--sign', '-', str(signed_target)],
                           capture_output=True, timeout=15)


def _bundle_standalone(repo: Path, contents: Path) -> None:
    """Bundle src/, Python runtime, and site-packages inside TunnelDeck Dashboard.app."""
    app_dir = contents / 'Resources' / 'app'
    app_dir.mkdir(parents=True, exist_ok=True)
    ignore = shutil.ignore_patterns('__pycache__', '*.pyc', '*.pyo', '.DS_Store')
    shutil.copytree(repo / 'src', app_dir / 'src', ignore=ignore)

    ver = f'{sys.version_info.major}.{sys.version_info.minor}'
    base_prefix = Path(sys.base_prefix).resolve()
    py_ver_dst = contents / 'Frameworks' / 'Python.framework' / 'Versions' / ver
    py_ver_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        base_prefix,
        py_ver_dst,
        symlinks=True,
        ignore=shutil.ignore_patterns('__pycache__', '*.pyc', 'test', 'idlelib', 'tkinter', 'ensurepip', 'turtledemo'),
    )

    venv_site = repo / '.venv' / 'lib' / f'python{ver}' / 'site-packages'
    dst_site = py_ver_dst / 'lib' / f'python{ver}' / 'site-packages'
    if venv_site.is_dir():
        if dst_site.is_symlink():
            dst_site.unlink()
        elif dst_site.exists():
            shutil.rmtree(dst_site)
        shutil.copytree(venv_site, dst_site, symlinks=False, ignore=ignore)

    _relocate_macho(contents, py_ver_dst)
    _complete_framework(contents, ver)


def _complete_framework(contents: Path, ver: str) -> None:
    """Restore the symlinks codesign expects at the framework root.

    ``sys.base_prefix`` is ``.../Python.framework/Versions/<ver>``; copying it
    alone leaves ``Versions/Current`` and the top-level ``Python``/``Resources``
    links missing, which makes ``codesign --deep`` reject the bundle.
    """
    framework = contents / 'Frameworks' / 'Python.framework'
    links = {
        framework / 'Versions' / 'Current': Path(ver),
        framework / 'Python': Path('Versions/Current/Python'),
        framework / 'Resources': Path('Versions/Current/Resources'),
        framework / 'Headers': Path('Versions/Current/Headers'),
    }
    for link, target in links.items():
        if link.is_symlink() or link.exists():
            continue
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target)


def build(repo, output_dir, force=False):
    repo = Path(repo).resolve(strict=True)
    output_dir = Path(output_dir).expanduser().resolve()
    python = repo / '.venv/bin/python'
    dashboard = repo / 'src/macos_dashboard.py'
    required = [python, dashboard, repo / 'src/macos_doctor.py', repo / 'src/macos_network.py', repo / 'src/macos_integration.py', repo / 'src/ui/macos_dashboard.html']
    for path in required:
        if not path.is_file():
            raise ValueError(f'Missing prerequisite: {path}')
    if not os.access(python, os.X_OK):
        raise ValueError('Virtual environment Python is not executable')
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / 'TunnelDeck Dashboard.app'
    if target.exists() or target.is_symlink():
        if not force:
            raise ValueError(f'{target} already exists. Move it aside or pass --force.')
        shutil.rmtree(target) if target.is_dir() and not target.is_symlink() else target.unlink()
    with tempfile.TemporaryDirectory(prefix='.tunneldeck-build-', dir=output_dir) as tmp:
        app = Path(tmp) / 'TunnelDeck Dashboard.app'
        contents = app / 'Contents'
        macos = contents / 'MacOS'
        resources = contents / 'Resources'
        macos.mkdir(parents=True)
        resources.mkdir(parents=True)
        has_icon = _build_icns(repo, resources)
        _bundle_standalone(repo, contents)
        plist = {
            'CFBundleName': 'TunnelDeck Dashboard',
            'CFBundleDisplayName': 'TunnelDeck Dashboard',
            'CFBundleIdentifier': 'local.tunneldeck.dashboard',
            'CFBundleExecutable': 'TunnelDeck Dashboard',
            'CFBundlePackageType': 'APPL',
            'CFBundleShortVersionString': '5.0',
            'CFBundleVersion': '5.0.1',
            'CFBundleInfoDictionaryVersion': '6.0',
            'LSMinimumSystemVersion': '12.0',
            'LSArchitecturePriority': ['arm64', 'x86_64'],
            'NSHighResolutionCapable': True,
            'NSAppleEventsUsageDescription': 'The optional OpenCode CLI launcher opens Terminal in the selected project folder.',
        }
        if has_icon:
            plist['CFBundleIconFile'] = 'TunnelDeck'
        (contents / 'Info.plist').write_bytes(plistlib.dumps(plist))
        ver = f'{sys.version_info.major}.{sys.version_info.minor}'
        launcher = macos / 'TunnelDeck Dashboard'
        launcher.write_text(f'''#!/bin/sh
set -eu
if [ "$(/usr/bin/id -u)" -eq 0 ]; then exit 2; fi
CONTENTS="$(cd "$(dirname "$0")/.." && pwd)"
PY="$CONTENTS/Frameworks/Python.framework/Versions/{ver}/bin/python{ver}"
APP_DIR="$CONTENTS/Resources/app"
if [ ! -x "$PY" ] || [ ! -f "$APP_DIR/src/macos_dashboard.py" ]; then
    /usr/bin/osascript -e 'display alert "TunnelDeck Dashboard" message "Bundled runtime or application files are missing." as critical' || true
    exit 1
fi
cd "$APP_DIR"
exec "$PY" -E -s -B "$APP_DIR/src/macos_dashboard.py" "$@"
''', encoding='utf-8')
        launcher.chmod(0o755)
        codesign = shutil.which('codesign')
        if codesign:
            signed = subprocess.run(
                [codesign, '--force', '--deep', '--sign', '-', str(app)],
                capture_output=True, text=True, timeout=120,
            )
            if signed.returncode != 0:
                raise ValueError(f'codesign failed: {signed.stderr.strip()}')
        app.rename(target)
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default=str(Path(__file__).resolve().parent))
    parser.add_argument('--output-dir', default=str(Path.home() / 'Applications'))
    parser.add_argument('--force', action='store_true', help='Overwrite an existing TunnelDeck Dashboard.app')
    args = parser.parse_args()
    if sys.platform != 'darwin' or os.geteuid() == 0:
        parser.exit(2, 'Run on macOS as a standard user, without sudo.\n')
    try:
        target = build(args.repo, args.output_dir, force=args.force)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'Build failed: {exc}\n')
    print(f'Created: {target}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
