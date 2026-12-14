#!/usr/bin/env python3
"""Render the Windows copy of the TunnelDeck dashboard UI.

The macOS dashboard and the Windows dashboard share one layout.  This script
produces ``src/ui/deck_dashboard_windows.html`` from the macOS source so the
Windows build keeps the identical design while platform wording stays correct.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src" / "ui" / "deck_dashboard.html"
TARGET = ROOT / "src" / "ui" / "deck_dashboard_windows.html"

# Order matters: long, specific phrases first, generic words last.
REPLACEMENTS: list[tuple[str, str]] = [
    ("TunnelDeck — macOS", "TunnelDeck — Windows"),
    ('<span class="tag">macOS</span>', '<span class="tag">Windows</span>'),
    ("Official Cloudflare WARP App (macOS Client)", "Official Cloudflare WARP App (Windows Client)"),
    ("IP Lokal Laptop / Mac (Direct)", "IP Lokal PC (Direct)"),
    ("Koneksi langsung laptop (tanpa proxy TunnelDeck)", "Koneksi langsung PC (tanpa proxy TunnelDeck)"),
    ("Keeper LaunchAgent", "Keeper Task"),
    ("Assign &amp; Launch macOS App (.app)", "Assign &amp; Launch Windows App (.exe)"),
    ("No user .app bundles", "No user .exe apps"),
    ("Select any .app above", "Select any app above"),
    ("Missing bundle", "Missing file"),
    ("String(p.path).endsWith('/TunnelDeck.app')", "String(p.path).toLowerCase().endsWith('tunneldeck.exe')"),
    ("Daemon (LaunchAgent)", "Keeper (Scheduled Task)"),
    ("Proxy Keeper Service (LaunchAgent)", "Proxy Keeper Service (Scheduled Task)"),
    ("launchd_err", "task_err"),
    ("logLaunchd", "logTaskErr"),
    ("Launchd stderr", "Task stderr"),
    ("Disconnect WARP (Restore Local Mac &amp; Tunnel)", "Disconnect WARP (Restore Local Connection &amp; Tunnel)"),
    ("Local Mac / PC &amp; VPN Route Conflict", "Local PC &amp; VPN Route Conflict"),
    ("WARP: tun / pfctl Kill-Switch", "WARP: tun / netsh Kill-Switch"),
    ("Host Firewall Kill-Switch (pfctl)", "Host Firewall Kill-Switch (netsh)"),
    ("pfctl Firewall Kill-Switch", "Windows Firewall Kill-Switch"),
    ("pfctl Anchor", "Firewall Rule"),
    ("Requires macOS password/Touch ID.", "Requires Administrator privileges."),
    ("Entire Local Mac/PC", "Entire Local PC"),
    ("across your entire local Mac/PC", "across your entire local PC"),
    ("local Mac/PC", "local PC"),
    ("Local Mac/PC", "Local PC"),
    ("Whole Mac", "Whole PC"),
    ("entire Mac", "entire PC"),
    ("in Terminal", "in Command Prompt"),
    ("Terminal", "Command Prompt"),
    ("Mac", "PC"),
]


def render(text: str) -> str:
    for old, new in REPLACEMENTS:
        text = text.replace(old, new)
    return text


def main() -> int:
    if not SOURCE.is_file():
        print(f"missing {SOURCE}", file=sys.stderr)
        return 1
    rendered = render(SOURCE.read_text(encoding="utf-8"))
    leftovers = [w for w in ("macOS", "pfctl", "LaunchAgent", "Launchd", "Terminal", "Missing bundle", "Select any .app", "No user .app", "Mac") if w in rendered]
    if leftovers:
        print("unreplaced platform words: " + ", ".join(leftovers), file=sys.stderr)
        return 2
    TARGET.write_text(rendered, encoding="utf-8")
    print(f"wrote {TARGET.relative_to(ROOT)} ({len(rendered)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
