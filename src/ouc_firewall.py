"""Optional firewall kill-switch rules for TunnelDeck (Windows Defender / macOS pfctl)."""

from __future__ import annotations

import sys
from pathlib import Path

from ouc_common import (
    FW_RULE_PREFIX,
    find_opencode_cli,
    is_admin,
    run_hidden,
)

CLI_RULE_NAME = f"{FW_RULE_PREFIX}CLI"
PF_ANCHOR = "com.apple/opencode_leakguard"
PF_ANCHOR_FILE = Path("/etc/pf.anchors") / "com.apple.opencode_leakguard"
_PF_RULES = """\
table <ouc_local> const { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, ::1/128, fc00::/7, fe80::/10 }
pass out quick on lo0 all
pass out quick proto { tcp, udp } to <ouc_local>
pass out quick proto udp to any port { 2408, 500, 4500, 51820 }
block drop out quick proto tcp to !<ouc_local> port { 80, 443 }
"""
_PUBLIC_RANGES = (
    "0.0.0.0-9.255.255.255,"
    "11.0.0.0-126.255.255.255,"
    "128.0.0.0-172.15.255.255,"
    "172.32.0.0-192.167.255.255,"
    "192.169.0.0-255.255.255.255,"
    "2000::/3"
)


def is_killswitch_installed() -> bool:
    """Return True if the TunnelDeck leakguard firewall rule/anchor is active."""
    if sys.platform == "darwin":
        try:
            res = run_hidden(["pfctl", "-a", PF_ANCHOR, "-sr"], timeout=6.0)
            if res.returncode == 0:
                return "block" in (res.stdout or "").lower()
        except Exception:
            pass
        return PF_ANCHOR_FILE.is_file()
    try:
        res = run_hidden(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={CLI_RULE_NAME}"],
            timeout=6.0,
        )
        return res.returncode == 0 and CLI_RULE_NAME in res.stdout
    except Exception:
        return False


def killswitch_target() -> str:
    """Return the program path the Windows leak-guard rule blocks ("" if unknown).

    The legacy TunnelDeck installer pinned ``OUC_LEAKGUARD_CLI`` to whichever
    ``opencode-cli.exe`` existed at the time. After a Desktop update that path no
    longer exists, so the rule protects nothing and must not be reported as a
    host-wide block.
    """
    if sys.platform == "darwin":
        return ""
    try:
        res = run_hidden(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={CLI_RULE_NAME}", "verbose"],
            timeout=6.0,
        )
        out = res.stdout or ""
    except Exception:
        return ""
    lines = out.splitlines()
    for idx, line in enumerate(lines):
        if line.strip().lower().startswith("program:"):
            rest = line.split(":", 1)[1].strip()
            if rest:
                return rest
            for nxt in lines[idx + 1:]:
                if nxt.strip():
                    return nxt.strip()
    return ""


def killswitch_status_detail() -> tuple[bool, str]:
    """Return (installed_or_file_present, human_detail) without false certainty."""
    if sys.platform == "darwin":
        try:
            res = run_hidden(["pfctl", "-a", PF_ANCHOR, "-sr"], timeout=6.0)
            if res.returncode == 0:
                active = "block" in (res.stdout or "").lower()
                return active, "Active in pf" if active else "Not active in pf"
        except Exception:
            pass
        if PF_ANCHOR_FILE.is_file():
            return True, "Anchor file on disk (click Remove Kill-Switch to clear)"
        return False, "Not installed"
    if not is_killswitch_installed():
        return False, "Not installed"
    target = killswitch_target()
    if target and not Path(target).is_file():
        return True, f"Stale rule targets a missing CLI ({target})"
    return True, "Installed"


def install_killswitch() -> tuple[bool, str]:
    """Install outbound leak-guard firewall rule (Windows netsh / macOS pfctl)."""
    if sys.platform == "darwin":
        if not is_admin():
            return False, "administrator privileges required for macOS pfctl firewall kill-switch (run with sudo)"
        try:
            PF_ANCHOR_FILE.parent.mkdir(parents=True, exist_ok=True)
            PF_ANCHOR_FILE.write_text(_PF_RULES, encoding="utf-8")
            check = run_hidden(["pfctl", "-nf", str(PF_ANCHOR_FILE)], timeout=6.0)
            if check.returncode != 0:
                PF_ANCHOR_FILE.unlink(missing_ok=True)
                return False, (check.stderr or check.stdout).strip() or "pfctl syntax check failed"
            load = run_hidden(["pfctl", "-a", PF_ANCHOR, "-f", str(PF_ANCHOR_FILE)], timeout=8.0)
            if load.returncode != 0:
                return False, (load.stderr or load.stdout).strip() or "pfctl anchor load failed"
            run_hidden(["pfctl", "-E"], timeout=6.0)
            return True, f"installed macOS pf anchor {PF_ANCHOR}"
        except Exception as exc:
            return False, str(exc)
    if not is_admin():
        return False, "administrator privileges required for firewall kill-switch"

    cli = find_opencode_cli()
    if not cli or not cli.lower().endswith(".exe"):
        return False, "opencode-cli.exe not found (skipping program firewall rule)"

    remove_killswitch()
    res = run_hidden(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={CLI_RULE_NAME}",
            "dir=out",
            "action=block",
            f"program={cli}",
            f"remoteip={_PUBLIC_RANGES}",
            "profile=any",
            "enable=yes",
            "description=TunnelDeck: force opencode-cli through localhost zen-proxy/WARP",
        ],
        timeout=10.0,
    )
    if res.returncode == 0:
        return True, f"installed rule {CLI_RULE_NAME} for {cli}"
    return False, (res.stderr or res.stdout).strip() or "netsh failed"


def remove_killswitch() -> tuple[bool, str]:
    """Remove any TunnelDeck leakguard firewall rules / macOS pf anchor."""
    if sys.platform == "darwin":
        if not is_admin():
            return False, "administrator privileges required to remove macOS pfctl firewall rules (run with sudo)"
        try:
            res = run_hidden(["pfctl", "-a", PF_ANCHOR, "-F", "all"], timeout=8.0)
            PF_ANCHOR_FILE.unlink(missing_ok=True)
            if res.returncode == 0:
                return True, f"removed macOS pf anchor {PF_ANCHOR}"
            return False, (res.stderr or res.stdout).strip() or "pfctl flush failed"
        except Exception as exc:
            return False, str(exc)
    if not is_admin():
        return False, "administrator privileges required to remove firewall rules"
    run_hidden(
        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={CLI_RULE_NAME}"],
        timeout=8.0,
    )
    return True, f"removed rule {CLI_RULE_NAME}"


def main() -> int:
    action = sys.argv[1].lower() if len(sys.argv) > 1 else "status"
    if action == "install":
        ok, msg = install_killswitch()
    elif action == "remove":
        ok, msg = remove_killswitch()
    elif action == "status":
        ok = is_killswitch_installed()
        msg = "installed" if ok else "not installed"
    else:
        print("Usage: ouc_firewall.py [install|remove|status]", file=sys.stderr)
        return 2
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
