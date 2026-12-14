#!/usr/bin/env python3
"""Native TunnelDeck macOS dashboard: local metrics, diagnostics, OpenCode launcher, and TunnelDeck services."""
import argparse
import os
import platform
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / 'src' / 'ui' / 'macos_dashboard.html'
TERMINAL_SCRIPT = '''on run argv
    set projectDir to item 1 of argv
    set cliPath to item 2 of argv
    tell application "Terminal"
        activate
        do script ("cd " & quoted form of projectDir & " && " & quoted form of cliPath)
    end tell
end run'''


def cli_path():
    for path in (Path.home() / '.opencode/bin/opencode', Path('/opt/homebrew/bin/opencode'), Path('/usr/local/bin/opencode')):
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return None


def desktop_path():
    for base in (Path('/Applications'), Path.home() / 'Applications'):
        for name in ('OpenCode.app', 'opencode.app'):
            app = base / name
            if (app / 'Contents/Info.plist').is_file():
                return str(app)
    return None


def project_path(value):
    if not isinstance(value, str) or not value.strip() or '\x00' in value:
        raise ValueError('Enter a project directory.')
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ValueError('Use an absolute folder path or ~/…')
    path = path.resolve(strict=True)
    if not path.is_dir():
        raise ValueError('Selected path is not a directory.')
    return str(path)


def allowed_host():
    return platform.system() == 'Darwin' and os.geteuid() != 0


def launch_command(args):
    if not allowed_host():
        return {'ok': False, 'message': 'Launcher requires macOS and a non-root user.'}
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=25, check=False)
        if result.returncode:
            return {'ok': False, 'message': (result.stderr.strip() or f'Launcher exited {result.returncode}')[:1200]}
        return {'ok': True, 'message': 'Launch request accepted by macOS.'}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'ok': False, 'message': str(exc)}


class DashboardAPI:
    def snapshot(self):
        import psutil
        vm = psutil.virtual_memory()
        disk = shutil.disk_usage(Path.home())
        cli = cli_path()
        desktop = desktop_path()
        return {
            'os': platform.system(),
            'os_version': platform.mac_ver()[0] or platform.release(),
            'arch': platform.machine(),
            'python': platform.python_version(),
            'venv': sys.prefix != sys.base_prefix,
            'root': os.geteuid() == 0,
            'cpu': round(psutil.cpu_percent(interval=0.1), 1),
            'ram': round(vm.percent, 1),
            'ram_total': round(vm.total / 2**30, 1),
            'disk': round(100 * disk.used / disk.total, 1),
            'disk_free': round(disk.free / 2**30, 1),
            'cli': cli,
            'desktop': desktop,
            'home': str(Path.home()),
        }

    def diagnostics(self):
        try:
            from macos_doctor import report
            text, failed = report(ROOT)
            return {'ok': not failed, 'message': text}
        except (ImportError, OSError, ValueError, UnicodeError) as exc:
            return {'ok': False, 'message': f'Stage 2 diagnostics unavailable: {exc}'}

    def network_snapshot(self):
        from macos_network import snapshot
        return snapshot()

    def network_self_test(self):
        from macos_network import loopback_test
        return loopback_test()

    def transport_lab(self):
        from macos_transport_lab import run_lab
        return run_lab()

    def tunnel_status(self):
        from macos_tunnel_status import snapshot
        return snapshot()

    def process_status(self):
        from macos_integration import running_opencode
        return running_opencode(cli_path(), desktop_path())

    def integration_status(self):
        from macos_integration import integration_check
        return integration_check(cli_path(), desktop_path(), HTML, ROOT)

    def launch_cli(self, folder):
        try:
            path = project_path(folder)
        except (ValueError, OSError, RuntimeError) as exc:
            return {'ok': False, 'message': str(exc)}
        cli = cli_path()
        if not cli:
            return {'ok': False, 'message': 'OpenCode CLI not found in standard installation directories.'}
        return launch_command(['/usr/bin/osascript', '-e', TERMINAL_SCRIPT, path, cli])

    def launch_desktop(self):
        app = desktop_path()
        if not app:
            return {'ok': False, 'message': 'OpenCode Desktop not found in Applications.'}
        return launch_command(['/usr/bin/open', '-a', app])

    def overview_summary(self):
        from macos_service import CORE_WORKERS, all_workers_status
        from ouc_common import is_mutex_held
        import proxy_chain
        workers = all_workers_status(Path.home())
        mutex_map = {'keeper': 'OpencodeUnlimitedKeeper', 'guard': 'OpencodeUnlimitedGuard'}
        running = 0
        for name in CORE_WORKERS:
            mname = mutex_map.get(name)
            if (is_mutex_held(mname) if mname else workers.get(name, {}).get('loaded')):
                running += 1
        cfg = proxy_chain.get_egress_config()
        return {'ok': True, 'running': running, 'total': len(CORE_WORKERS), 'mode': cfg.get('mode', 'warp')}

    def tunneldeck_status(self):
        import socket
        from macos_service import WORKERS, all_workers_status
        from ouc_common import (
            RELAY_PORT,
            SERVICE_PROXY_PORT,
            find_warp_cli,
            get_warp_local_v6,
            is_mutex_held,
            warp_status,
        )
        import account_pool
        import auto_resume
        import desktop_brand
        import ouc_firewall
        import proxy_chain
        import tor_manager

        def _port_up(port: int) -> bool:
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.15):
                    return True
            except OSError:
                return False

        workers = all_workers_status(Path.home())
        mutex_map = {
            'keeper': 'OpencodeUnlimitedKeeper',
            'guard': 'OpencodeUnlimitedGuard',
        }
        port_map = {
            'proxy': SERVICE_PROXY_PORT,
            'relay': RELAY_PORT,
        }
        for name, item in workers.items():
            mname = mutex_map.get(name)
            if mname:
                item['running'] = is_mutex_held(mname)
            elif name in port_map:
                listening = _port_up(port_map[name])
                item['running'] = bool(item.get('loaded')) or listening
                item['hosted_by_keeper'] = listening and not bool(item.get('loaded'))
            else:
                item['running'] = bool(item.get('loaded'))

        egress = proxy_chain.get_egress_config()
        warp_bin = find_warp_cli()
        warp_ok, warp_state, warp_detail = warp_status(warp_bin) if warp_bin else (False, 'missing', 'warp-cli not found')
        tor_exe = tor_manager.find_tor_exe()
        tor_target = tor_manager.get_active_tor_target()
        try:
            accts = account_pool.accounts()
        except Exception:
            accts = []
        try:
            brand = desktop_brand.copy_status()
            if brand.get('patched'):
                brand['state'] = 'Patched'
            elif not brand.get('installed'):
                brand['state'] = 'Not installed'
            elif brand.get('reason'):
                brand['state'] = f"Unpatched ({brand['reason']})"
            else:
                brand['state'] = 'Original (ready)'
        except Exception as exc:
            brand = {'state': f'Error: {exc}', 'detail': str(exc)}

        return {
            'ok': True,
            'workers': workers,
            'worker_names': list(WORKERS.keys()),
            'egress': egress,
            'warp': {
                'installed': bool(warp_bin),
                'connected': warp_ok,
                'state': warp_state,
                'detail': warp_detail,
                'local_v6': get_warp_local_v6() or '',
            },
            'tor': {
                'installed': bool(tor_exe),
                'running': tor_manager.is_portable_tor_running() or bool(tor_target),
                'target': f'{tor_target[0]}:{tor_target[1]}' if tor_target else '',
            },
            'firewall': {
                'installed': ouc_firewall.is_killswitch_installed(),
            },
            'desktop_brand': brand,
            'accounts': accts,
            'auto_resume': auto_resume.is_auto_resume_enabled(),
        }

    def worker_action(self, name, action):
        from macos_service import CORE_WORKERS, WORKERS, install_worker, restart_worker, uninstall_worker
        if name == 'all':
            targets = list(WORKERS.keys()) if action == 'stop' else list(CORE_WORKERS)
        else:
            targets = [name]
        for t in targets:
            if t not in WORKERS:
                return {'ok': False, 'message': f'Unknown worker: {t}'}
        try:
            results = {}
            for t in targets:
                if action == 'start':
                    results[t] = install_worker(t, Path.home(), ROOT)
                elif action == 'stop':
                    results[t] = uninstall_worker(t, Path.home())
                elif action == 'restart':
                    results[t] = restart_worker(t, Path.home(), ROOT)
                else:
                    return {'ok': False, 'message': f'Unknown action: {action}'}
            return {'ok': True, 'message': f'{action} applied to {", ".join(targets)}', 'workers': results}
        except (OSError, ValueError, Exception) as exc:
            return {'ok': False, 'message': str(exc)}

    def set_egress_mode(self, mode, custom_url=''):
        import proxy_chain
        if mode not in ('warp', 'tor', 'custom'):
            return {'ok': False, 'message': f'Unsupported egress mode: {mode}'}
        try:
            cur = proxy_chain.get_egress_config()
            kwargs = {'warp_scope': cur.get('warp_scope')}
            if mode == 'custom' and custom_url.strip():
                import re
                entries = [x for x in re.split(r'[,;\s\n\r]+', custom_url.strip()) if x]
                specs = [s for s in (proxy_chain._parse_proxy_entry(x) for x in entries) if s is not None]
                if not specs or len(specs) != len(entries):
                    return {'ok': False, 'message': 'Invalid custom proxy format (use host:port or scheme://host:port)'}
                kwargs['custom_proxy'] = custom_url.strip()
                kwargs['custom_type'] = specs[0].get('type', 'socks5')
            cfg = proxy_chain.set_egress_config(mode, **kwargs)
            return {'ok': True, 'message': f'Egress mode set to {mode}', 'egress': cfg}
        except Exception as exc:
            return {'ok': False, 'message': str(exc)}

    def hop_now(self):
        import proxy_chain
        import tor_manager
        from ouc_common import find_warp_cli, get_egress_v6, get_warp_local_v6, hop_once, keeper_pause_ctx

        cfg = proxy_chain.get_egress_config()
        mode = cfg.get('mode', 'warp')
        if mode == 'tor':
            ok, msg = tor_manager.rotate_tor_circuit()
            return {'ok': ok, 'message': msg}
        if mode == 'custom':
            ok, msg = proxy_chain.rotate_custom_proxy()
            return {'ok': ok, 'message': msg}
        warp_bin = find_warp_cli()
        if not warp_bin:
            return {'ok': False, 'message': 'warp-cli not found'}
        old_v6 = get_egress_v6(timeout=6.0) or (get_warp_local_v6() or '')
        with keeper_pause_ctx('macos-dashboard', seconds=180):
            new_v6 = hop_once(warp_bin, max_reg_tries=3, previous=old_v6)
        if not new_v6:
            return {'ok': False, 'message': 'WARP rotation failed'}
        return {'ok': True, 'message': f'Rotated WARP IPv6: {old_v6 or "?"} -> {new_v6}'}

    def tor_action(self, action):
        import tor_manager
        if action == 'start':
            ok, msg = tor_manager.start_portable_tor()
        elif action == 'stop':
            ok, msg = tor_manager.stop_portable_tor()
        elif action == 'rotate':
            ok, msg = tor_manager.rotate_tor_circuit()
        else:
            return {'ok': False, 'message': f'Unknown Tor action: {action}'}
        return {'ok': ok, 'message': msg}

    def switch_account(self, credential_id):
        import account_pool
        ok = account_pool.switch(credential_id)
        return {'ok': ok, 'message': 'Account switched' if ok else 'Account switch failed'}

    def toggle_auto_resume(self, enabled):
        import auto_resume
        auto_resume.set_auto_resume(bool(enabled))
        return {
            'ok': True,
            'enabled': auto_resume.is_auto_resume_enabled(),
            'message': f'Auto-resume {"enabled" if enabled else "disabled"}',
        }

    def firewall_action(self, action):
        import ouc_firewall
        if action == 'install':
            ok, msg = ouc_firewall.install_killswitch()
        elif action == 'remove':
            ok, msg = ouc_firewall.remove_killswitch()
        else:
            ok = ouc_firewall.is_killswitch_installed()
            msg = 'installed' if ok else 'not installed'
            return {'ok': ok, 'message': msg}
        if not ok and sys.platform == 'darwin' and 'administrator' in msg.lower():
            py = str(ROOT / '.venv/bin/python') if (ROOT / '.venv/bin/python').is_file() else sys.executable
            fw_script = str(ROOT / 'src/ouc_firewall.py')
            shell_cmd = f'{shlex.quote(py)} {shlex.quote(fw_script)} {shlex.quote(action)}'
            escaped = shell_cmd.replace('\\', '\\\\').replace('"', '\\"')
            try:
                res = subprocess.run(
                    ['/usr/bin/osascript', '-e', f'do shell script "{escaped}" with administrator privileges'],
                    capture_output=True, text=True, timeout=60, check=False,
                )
                if res.returncode == 0:
                    return {'ok': True, 'message': (res.stdout or '').strip() or f'macOS firewall {action} completed'}
                return {'ok': False, 'message': (res.stderr or res.stdout).strip() or 'Authorization cancelled'}
            except (OSError, subprocess.TimeoutExpired) as exc:
                return {'ok': False, 'message': str(exc)}
        return {'ok': ok, 'message': msg}

    def desktop_brand_action(self, action):
        import desktop_brand
        if action == 'apply':
            ok, msg = desktop_brand.apply_copy()
            return {'ok': ok, 'message': msg}
        if action == 'restore':
            ok, msg = desktop_brand.restore_copy()
            return {'ok': ok, 'message': msg}
        st = desktop_brand.copy_status()
        return {'ok': True, 'status': st, 'message': st.get('detail', st.get('state', 'unknown'))}

    def launch_lane(self, folder):
        try:
            path = project_path(folder)
        except (ValueError, OSError, RuntimeError) as exc:
            return {'ok': False, 'message': str(exc)}
        py = str(ROOT / '.venv/bin/python') if (ROOT / '.venv/bin/python').is_file() else sys.executable
        lane_script = str(ROOT / 'src/zen_lane.py')
        cmd_str = f'{shlex.quote(py)} {shlex.quote(lane_script)}'
        return launch_command(['/usr/bin/osascript', '-e', TERMINAL_SCRIPT, path, cmd_str])

    def read_logs(self, kind='guard', tail_lines=120):
        from ouc_common import GUARD_LOG_FILE, KEEPER_LOG_FILE, LANE_DIR
        from ouc_watchdog import WATCHDOG_LOG_FILE
        import desktop_brand
        import tor_manager

        log_map = {
            'guard': GUARD_LOG_FILE,
            'keeper': KEEPER_LOG_FILE,
            'watchdog': WATCHDOG_LOG_FILE,
            'relay': LANE_DIR / 'relay.log',
            'proxy': LANE_DIR / 'proxy.log',
            'tor': tor_manager.TOR_LOG_FILE,
            'brand': desktop_brand.BRAND_LOG_FILE,
            'lane': LANE_DIR / 'lane.log',
        }
        path = log_map.get(kind)
        if not path:
            return {'ok': False, 'message': f'Unknown log: {kind}', 'text': ''}
        if not path.is_file():
            return {'ok': True, 'path': str(path), 'text': f'(No log file yet at {path})'}
        try:
            lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
            return {'ok': True, 'path': str(path), 'text': '\n'.join(lines[-int(tail_lines):]) or '(Log is empty)'}
        except OSError as exc:
            return {'ok': False, 'message': str(exc), 'text': ''}

    def security_audit(self):
        import json
        from macos_security import MANIFEST, audit
        try:
            manifest = json.loads(MANIFEST.read_text(encoding='utf-8')) if MANIFEST.is_file() else {}
            res = audit(ROOT, Path.home(), manifest)
            res['ok'] = True
            return res
        except Exception as exc:
            return {'ok': False, 'message': str(exc), 'checks': []}

    def get_config(self):
        import auto_resume
        import proxy_chain
        from ouc_common import LANE_DIR, RELAY_PORT, SERVICE_PROXY_PORT, model_relay_wired
        cfg = proxy_chain.get_egress_config()
        return {
            'ok': True,
            'egress': cfg,
            'strict_proxy': (LANE_DIR / 'strict_proxy.flag').is_file(),
            'auto_resume': auto_resume.is_auto_resume_enabled(),
            'relay_port': RELAY_PORT,
            'proxy_port': SERVICE_PROXY_PORT,
            'relay_wired': model_relay_wired(),
        }

    def save_config(self, warp_scope='isolated', strict_proxy=False):
        import proxy_chain
        from ouc_common import LANE_DIR, ensure_dirs
        ensure_dirs()
        flag = LANE_DIR / 'strict_proxy.flag'
        if strict_proxy:
            flag.write_text('1', encoding='utf-8')
        else:
            flag.unlink(missing_ok=True)
        if warp_scope not in ('isolated', 'tun'):
            return {'ok': False, 'message': f'Invalid warp_scope: {warp_scope}'}
        cur = proxy_chain.get_egress_config()
        cfg = proxy_chain.set_egress_config(cur.get('mode', 'warp'), warp_scope=warp_scope)
        return {'ok': True, 'message': f'Saved config (scope={warp_scope}, strict={bool(strict_proxy)})', 'egress': cfg}

    def relay_wire_action(self, action):
        import zen_relay
        from ouc_common import model_relay_wired
        if action == 'wire':
            msg = zen_relay.wire_client()
            return {'ok': model_relay_wired(), 'message': msg, 'relay_wired': model_relay_wired()}
        if action == 'unwire':
            msg = zen_relay.unwire_client()
            return {'ok': not model_relay_wired(), 'message': msg, 'relay_wired': model_relay_wired()}
        return {'ok': False, 'message': f'Unknown relay action: {action}'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Print local status without opening the GUI')
    parser.add_argument('--integration-check', action='store_true', help='Read-only prerequisite and loopback checks')
    args = parser.parse_args()
    if not allowed_host():
        print('Run on macOS as a regular user, not root.', file=sys.stderr)
        return 2
    api = DashboardAPI()
    if args.integration_check:
        import json
        result = api.integration_status()
        print(json.dumps(result, indent=2))
        return 0 if result['ok'] else 1
    if args.check:
        import json
        print(json.dumps(api.snapshot(), indent=2))
        return 0
    try:
        import webview
        content = HTML.read_text(encoding='utf-8')
        webview.create_window(
            'TunnelDeck — macOS Dashboard',
            html=content,
            js_api=api,
            width=1100,
            height=760,
            min_size=(760, 540),
            text_select=True,
        )
        webview.start(debug=False)
    except Exception as exc:
        print(f'Dashboard error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
