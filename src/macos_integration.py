#!/usr/bin/env python3
"""Read-only OpenCode process and prerequisite checks for macOS."""
import importlib.util
import os
import platform
from pathlib import Path


def running_opencode(cli, desktop):
    import psutil
    processes = []
    unreadable = 0
    cli_res = str(Path(cli).resolve()) if cli else ''
    desk_res = str(Path(desktop).resolve()).lower() if desktop else ''
    for proc in psutil.process_iter(['pid', 'name', 'exe']):
        try:
            exe = proc.info.get('exe') or ''
        except Exception:
            unreadable += 1
            continue
        if not exe:
            continue
        low = exe.lower()
        if cli_res and exe == cli_res:
            processes.append({'pid': proc.pid, 'type': 'OpenCode CLI'})
        elif (desk_res and desk_res in low) or 'opencode.app/contents/macos/' in low:
            processes.append({'pid': proc.pid, 'type': 'OpenCode Desktop'})
    return {'processes': processes, 'unreadable': unreadable, 'message': 'Read-only process scan.'}


def integration_check(cli, desktop, html_path, root):
    from macos_network import loopback_test
    lb = loopback_test()
    checks = [
        {'name': 'macOS host', 'ok': platform.system() == 'Darwin', 'detail': platform.system()},
        {'name': 'Standard user', 'ok': os.geteuid() != 0 if hasattr(os, 'geteuid') else False, 'detail': 'Non-root required'},
        {'name': 'Dashboard HTML', 'ok': Path(html_path).is_file(), 'detail': 'Local asset present' if Path(html_path).is_file() else 'Missing'},
        {'name': 'PyWebView', 'ok': importlib.util.find_spec('webview') is not None, 'detail': 'Module discoverability only'},
        {'name': 'OpenCode CLI', 'ok': bool(cli), 'detail': 'Executable detected; not launched' if cli else 'Not found'},
        {'name': 'OpenCode Desktop', 'ok': bool(desktop), 'detail': 'App bundle detected; not launched' if desktop else 'Not found'},
        {'name': 'Stage 2 doctor', 'ok': (Path(root) / 'src/macos_doctor.py').is_file(), 'detail': 'Diagnostic source present'},
        {'name': 'Local HTTP exchange', 'ok': bool(lb.get('ok')), 'detail': 'Local HTTP exchange passed' if lb.get('ok') else 'Failed'},
    ]
    return {'ok': all(c['ok'] for c in checks), 'checks': checks, 'message': 'Read-only prerequisites and loopback test.'}
