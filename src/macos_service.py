#!/usr/bin/env python3
"""macOS LaunchAgent lifecycle management for TunnelDeck workers and health checks."""
import argparse
import json
import os
import platform
import plistlib
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

LABEL = 'local.tunneldeck.health'
ROOT = Path(__file__).resolve().parent.parent

WORKERS = {
    'keeper': {'label': 'local.tunneldeck.keeper', 'script': 'src/warp_keeper.py', 'keep_alive': True},
    'guard': {'label': 'local.tunneldeck.guard', 'script': 'src/zen_guard.py', 'keep_alive': True},
    'watchdog': {'label': 'local.tunneldeck.watchdog', 'script': 'src/ouc_watchdog.py', 'interval': 60},
    'proxy': {'label': 'local.tunneldeck.proxy', 'script': 'src/zen_proxy.py', 'args': ['41987'], 'keep_alive': True},
    'relay': {'label': 'local.tunneldeck.relay', 'script': 'src/zen_relay.py', 'keep_alive': True},
}
CORE_WORKERS = ('keeper', 'guard', 'watchdog')


def paths(home):
    home = Path(home)
    return (
        home / 'Library/LaunchAgents' / (LABEL + '.plist'),
        home / 'Library/Application Support/TunnelDeckLocal/health.json',
    )


def agent_config(repo):
    repo = Path(repo).resolve()
    return {
        'Label': LABEL,
        'ProgramArguments': [str(repo / '.venv/bin/python'), '-E', '-s', str(repo / 'src/macos_service.py'), 'check'],
        'StartInterval': 900,
        'RunAtLoad': True,
        'ProcessType': 'Background',
    }


def local_health(repo):
    return {
        'timestamp_utc': datetime.now(timezone.utc).isoformat(),
        'os': platform.system(),
        'architecture': platform.machine(),
        'python': platform.python_version(),
        'dashboard_present': (repo / 'src/ui/macos_dashboard.html').is_file(),
        'virtual_environment': sys.prefix != sys.base_prefix,
    }


def write_private(path, data, exclusive=False):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | (os.O_EXCL if exclusive else 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        import stat
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode) or os.fstat(stream.fileno()).st_uid != os.getuid():
            raise ValueError('Refusing nonregular or foreign-owned file')
        os.fchmod(stream.fileno(), 0o600)
        stream.truncate(0)
        stream.write(data)


def launchctl(*args):
    return subprocess.run(['/bin/launchctl', *args], capture_output=True, text=True, timeout=20)


def domain():
    return f'gui/{os.getuid()}'


def status(home):
    plist, health = paths(home)
    result = launchctl('print', f'{domain()}/{LABEL}')
    last = None
    if health.is_file() and not health.is_symlink():
        try:
            last = json.loads(health.read_text())
        except (OSError, ValueError):
            pass
    return {
        'label': LABEL,
        'plist_present': plist.is_file(),
        'loaded': result.returncode == 0,
        'last_health_check': last,
        'interval_seconds': 900,
        'scope': 'Local health snapshot only; loaded does not mean continuously running.',
    }


def install(home, repo):
    plist, _ = paths(home)
    config = agent_config(repo)
    if not all(Path(p).is_file() for p in (config['ProgramArguments'][0], config['ProgramArguments'][3])):
        raise ValueError('Missing Python environment or service script')
    if not os.access(config['ProgramArguments'][0], os.X_OK):
        raise ValueError('Virtual environment Python is not executable')
    write_private(plist, plistlib.dumps(config), exclusive=True)
    result = launchctl('bootstrap', domain(), str(plist))
    if result.returncode:
        plist.unlink()
        raise ValueError('launchctl bootstrap failed: ' + result.stderr.strip())
    return status(home)


def uninstall(home):
    plist, _ = paths(home)
    loaded = launchctl('print', f'{domain()}/{LABEL}').returncode == 0
    if loaded:
        result = launchctl('bootout', f'{domain()}/{LABEL}')
        if result.returncode:
            raise ValueError('launchctl bootout failed: ' + result.stderr.strip())
    if plist.is_symlink():
        raise ValueError('Refusing symlink plist')
    if plist.exists():
        if plistlib.loads(plist.read_bytes()).get('Label') != LABEL:
            raise ValueError('Unexpected agent label; file not removed')
        plist.unlink()
    return status(home)


def worker_plist(name, home):
    spec = WORKERS[name]
    return Path(home) / 'Library/LaunchAgents' / (spec['label'] + '.plist')


def worker_config(name, repo):
    spec = WORKERS[name]
    repo = Path(repo).resolve()
    py = str(repo / '.venv/bin/python') if (repo / '.venv/bin/python').is_file() else sys.executable
    log_dir = Path.home() / 'Library' / 'Logs' / 'TunnelDeck'
    cfg = {
        'Label': spec['label'],
        'ProgramArguments': [py, str(repo / spec['script']), *spec.get('args', ())],
        'RunAtLoad': True,
        'ThrottleInterval': 2,
        'ProcessType': 'Background',
        'WorkingDirectory': str(repo),
        'StandardOutPath': str(log_dir / f'{name}.out.log'),
        'StandardErrorPath': str(log_dir / f'{name}.err.log'),
    }
    if spec.get('keep_alive'):
        cfg['KeepAlive'] = {'SuccessfulExit': False}
    if spec.get('interval'):
        cfg['StartInterval'] = int(spec['interval'])
    return cfg


def worker_status(name, home):
    spec = WORKERS[name]
    label = spec['label']
    plist = worker_plist(name, home)
    result = launchctl('print', f'{domain()}/{label}')
    disabled = False
    if plist.is_file() and not plist.is_symlink():
        try:
            disabled = plistlib.loads(plist.read_bytes()).get('Disabled') is True
        except (OSError, ValueError):
            pass
    return {
        'name': name,
        'label': label,
        'script': spec['script'],
        'plist_present': plist.is_file(),
        'loaded': result.returncode == 0,
        'disabled': disabled,
    }


def all_workers_status(home):
    res = launchctl('list')
    loaded_labels = set()
    if res.returncode == 0:
        for line in res.stdout.splitlines()[1:]:
            parts = line.split('\t')
            if len(parts) >= 3:
                loaded_labels.add(parts[2].strip())
    out = {}
    for name, spec in WORKERS.items():
        label = spec['label']
        plist = worker_plist(name, home)
        disabled = False
        if plist.is_file() and not plist.is_symlink():
            try:
                disabled = plistlib.loads(plist.read_bytes()).get('Disabled') is True
            except (OSError, ValueError):
                pass
        out[name] = {
            'name': name,
            'label': label,
            'script': spec['script'],
            'plist_present': plist.is_file(),
            'loaded': label in loaded_labels,
            'disabled': disabled,
        }
    return out


def install_worker(name, home, repo):
    spec = WORKERS[name]
    plist = worker_plist(name, home)
    cfg = worker_config(name, repo)
    if not Path(cfg['ProgramArguments'][1]).is_file():
        raise ValueError(f'Missing worker script: {cfg["ProgramArguments"][1]}')
    Path(cfg['StandardOutPath']).parent.mkdir(parents=True, exist_ok=True)
    write_private(plist, plistlib.dumps(cfg), exclusive=False)
    loaded = launchctl('print', f'{domain()}/{spec["label"]}').returncode == 0
    if loaded:
        launchctl('bootout', f'{domain()}/{spec["label"]}')
    result = launchctl('bootstrap', domain(), str(plist))
    if result.returncode:
        raise ValueError('launchctl bootstrap failed: ' + result.stderr.strip())
    return worker_status(name, home)


def restart_worker(name, home, repo):
    spec = WORKERS[name]
    plist = worker_plist(name, home)
    if plist.is_file() and launchctl('print', f'{domain()}/{spec["label"]}').returncode == 0:
        res = launchctl('kickstart', '-k', f'{domain()}/{spec["label"]}')
        if res.returncode == 0:
            return worker_status(name, home)
    return install_worker(name, home, repo)


def uninstall_worker(name, home):
    spec = WORKERS[name]
    plist = worker_plist(name, home)
    loaded = launchctl('print', f'{domain()}/{spec["label"]}').returncode == 0
    if loaded:
        result = launchctl('bootout', f'{domain()}/{spec["label"]}')
        if result.returncode:
            raise ValueError('launchctl bootout failed: ' + result.stderr.strip())
    if plist.is_symlink():
        raise ValueError('Refusing symlink plist')
    if plist.exists():
        if plistlib.loads(plist.read_bytes()).get('Label') != spec['label']:
            raise ValueError('Unexpected agent label; file not removed')
        plist.unlink()
    return worker_status(name, home)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['preview', 'install', 'status', 'check', 'uninstall'])
    parser.add_argument('--worker', default='health', choices=['health', 'all', *WORKERS.keys()])
    args = parser.parse_args()
    if platform.system() != 'Darwin' or os.geteuid() == 0:
        parser.exit(2, 'Run on macOS as a standard user, without sudo.\n')
    home = Path.home()
    try:
        if args.worker != 'health':
            targets = list(CORE_WORKERS) if args.worker == 'all' else [args.worker]
            if args.action == 'preview':
                result = {t: worker_config(t, ROOT) for t in targets}
            elif args.action == 'install':
                result = {t: install_worker(t, home, ROOT) for t in targets}
            elif args.action == 'uninstall':
                result = {t: uninstall_worker(t, home) for t in targets}
            else:
                result = {t: worker_status(t, home) for t in targets}
        elif args.action == 'preview':
            result = agent_config(ROOT)
        elif args.action == 'install':
            result = install(home, ROOT)
        elif args.action == 'status':
            result = status(home)
        elif args.action == 'uninstall':
            result = uninstall(home)
        else:
            result = local_health(ROOT)
            write_private(paths(home)[1], json.dumps(result, indent=2).encode())
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'Service error: {exc}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
