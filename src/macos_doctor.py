#!/usr/bin/env python3
"""Static source scan for macOS compatibility."""
import importlib.util
import os
import platform
import re
import shutil
import sys
from pathlib import Path

PATTERNS = {
    'Windows API': r'ctypes\.(?:windll|WinDLL)|\bwinreg\b|\bschtasks\b|\bnetsh\b|\btaskkill\b',
    'Linux-specific API': r'\bsystemctl\b|\bsystemd-run\b|/dev/net/tun|\biptables\b|\bxdotool\b',
}


def scan_file(path):
    text = Path(path).read_text(encoding='utf-8', errors='replace')
    hits = []
    for label, pattern in PATTERNS.items():
        for match in re.finditer(pattern, text):
            line = text[:match.start()].count('\n') + 1
            hits.append((line, label, match.group(0)))
    return hits


def report(root):
    root = Path(root)
    src = root / 'src'
    results = {}
    for py in sorted(src.glob('*.py')):
        if py.name.startswith('macos_'):
            continue
        results[str(py.relative_to(root))] = scan_file(py)
    lines = [
        f'OS: {platform.system()} {platform.machine()}',
        f'Python: {platform.python_version()}',
        f'Venv: {sys.prefix != sys.base_prefix}',
        f'Root user: {os.geteuid() == 0 if hasattr(os, "geteuid") else "unknown"}',
        f'OpenCode executable on PATH: {shutil.which("opencode") or "not found"}',
        f'pywebview available: {importlib.util.find_spec("webview") is not None}',
        '',
        f'Files scanned: {len(results)}',
        'Static matches may include comments or guarded branches; not a runtime compatibility test.',
        '',
    ]
    for rel, hits in results.items():
        if hits:
            lines.append(f'{rel}: {len(hits)} platform-guarded/static match(es)')
            for line_no, label, token in hits[:5]:
                lines.append(f'  L{line_no} [{label}] {token}')
    return '\n'.join(lines), False
