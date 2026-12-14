#!/usr/bin/env python3
"""Read-only audit of the local dashboard; not a macOS or upstream security certification."""
import argparse
import hashlib
import json
import os
import plistlib
import stat
from pathlib import Path
from html.parser import HTMLParser

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = Path(__file__).with_name('macos_security_manifest.json')


class DashboardHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.csp = ''
        self.external = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'meta' and attrs.get('http-equiv', '').lower() == 'content-security-policy':
            self.csp = attrs.get('content', '')
        for key in ('src', 'href', 'action'):
            value = attrs.get(key, '').strip()
            if value.lower().startswith(('http:', 'https:', '//')):
                self.external.append((tag, key))


def private_enough(path, uid):
    try:
        info = path.lstat()
        return not stat.S_ISLNK(info.st_mode) and info.st_uid == uid and not (info.st_mode & 0o022)
    except OSError:
        return False


def audit(repo, home, manifest):
    repo, home = Path(repo), Path(home)
    checks = []

    def add(name, status, detail):
        checks.append(dict(name=name, status=status, detail=detail))

    uid = os.getuid()
    add('Non-root execution', 'PASS' if uid else 'REVIEW', 'Standard user expected')
    perm_targets = ['', 'src', 'src/ui']
    if (repo / '.venv').exists():
        perm_targets.extend(('.venv', '.venv/bin'))
    for relative in perm_targets:
        add('Permissions: ' + (relative or 'repository'), 'PASS' if private_enough(repo / relative, uid) else 'REVIEW', 'Owner and group/other write bits; ACLs not evaluated')
    for relative, digest in sorted(manifest.items()):
        p = repo / relative
        try:
            match = private_enough(p, uid) and p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == digest
        except OSError:
            match = False
        add('Baseline: ' + relative, 'PASS' if match else 'REVIEW', 'SHA-256 against local manifest; not a signed provenance check')
    try:
        parser = DashboardHTML()
        parser.feed((repo / 'src/ui/macos_dashboard.html').read_text(encoding='utf-8'))
        policy = {x.split()[0]: x.split()[1:] for x in parser.csp.split(';') if x.strip()}
        restricted = all(policy.get(k) == ["'none'"] for k in ('default-src', 'connect-src', 'base-uri', 'form-action'))
        add('Dashboard CSP restrictions', 'PASS' if restricted and not parser.external else 'REVIEW', 'Static HTML only; no browser enforcement test')
        if any(x in policy.get('script-src', []) for x in ("'unsafe-inline'", "'unsafe-eval'")):
            add('Dashboard script policy', 'REVIEW', 'Inline/eval permissions remain for PyWebView bridge; not a hardened CSP')
    except (OSError, UnicodeError, ValueError):
        add('Dashboard CSP restrictions', 'REVIEW', 'Cannot inspect HTML')
    app_candidates = [Path('/Applications/TunnelDeck Dashboard.app'), home / 'Applications/TunnelDeck Dashboard.app']
    app = next((c for c in app_candidates if c.exists()), app_candidates[1])
    try:
        plist = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
        launcher = app / 'Contents/MacOS/TunnelDeck Dashboard'
        valid = plist.get('CFBundleIdentifier') == 'local.tunneldeck.dashboard' and plist.get('CFBundleExecutable') == 'TunnelDeck Dashboard' and all(private_enough(p, uid) for p in (app, app / 'Contents', app / 'Contents/MacOS', app / 'Contents/Info.plist', launcher)) and os.access(launcher, os.X_OK)
        add('Application bundle metadata', 'PASS' if valid else 'REVIEW', 'Expected identifier, launcher and ownership; signature not verified')
    except (OSError, ValueError, TypeError):
        add('Application bundle metadata', 'REVIEW', 'Bundle missing or invalid')
    agent = home / 'Library/LaunchAgents/local.tunneldeck.health.plist'
    if agent.exists() or agent.is_symlink():
        try:
            data = plistlib.loads(agent.read_bytes()) if private_enough(agent, uid) else {}
            expected = [str(repo.resolve() / '.venv/bin/python'), '-E', '-s', str(repo.resolve() / 'src/macos_service.py'), 'check']
            match = data == {'Label': 'local.tunneldeck.health', 'ProgramArguments': expected, 'StartInterval': 900, 'RunAtLoad': True, 'ProcessType': 'Background'}
        except (OSError, ValueError, TypeError):
            match = False
        add('LaunchAgent file', 'PASS' if match else 'REVIEW', 'On-disk configuration only; loaded state not checked')
    else:
        add('LaunchAgent file', 'INFO', 'Absent; optional health agent is not installed on disk')
    add('Code signing and notarization', 'INFO', 'Ad-hoc signed local bundle; not Apple Developer notarized')
    return {'summary': {s: sum(c['status'] == s for c in checks) for s in ('PASS', 'REVIEW', 'INFO')}, 'checks': checks, 'scope': 'Read-only local security audit.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    manifest = json.loads(MANIFEST.read_text())
    print(json.dumps(audit(ROOT, Path.home(), manifest), indent=2))


if __name__ == '__main__':
    main()
