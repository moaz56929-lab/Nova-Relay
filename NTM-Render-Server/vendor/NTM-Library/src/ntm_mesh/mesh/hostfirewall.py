"""Opt-in Linux nftables guard for NTM's TCP peer listener.

This module only touches its own `inet ntm_guard` table and only the configured
peer TCP port. It never flushes the host firewall. Applying/removing requires
explicit confirmation and root privileges.
"""
from __future__ import annotations
import ipaddress
import shutil
import subprocess

TABLE = "ntm_guard"
CHAIN = "input"


def validate(port: int, allowlist: list[str]) -> list[str]:
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be 1..65535")
    normalized = []
    for item in allowlist:
        net = ipaddress.ip_network(item, strict=False)
        normalized.append(str(net))
    return sorted(set(normalized))


def ruleset(port: int, allowlist: list[str]) -> str:
    nets = validate(port, allowlist)
    lines = [f"table inet {TABLE} {{",
             f"  chain {CHAIN} {{",
             "    type filter hook input priority -10; policy accept;",
             '    iifname "lo" accept',
             "    ct state established,related accept"]
    for net in nets:
        family = "ip" if net.split("/")[0].count(":") == 0 else "ip6"
        lines.append(f"    {family} saddr {net} tcp dport {port} accept")
    lines.append(f"    tcp dport {port} drop")
    lines.extend(["  }", "}"])
    return "\n".join(lines) + "\n"


def preview(port: int, allowlist: list[str]) -> dict:
    text = ruleset(port, allowlist)
    return {"table": TABLE, "port": port, "allowlist": validate(port, allowlist),
            "scope": "Only inbound TCP to the selected peer port. Existing firewall tables/rules are not changed.",
            "rules": text, "command": "nft -f - (requires root)"}


def _nft() -> str:
    path = shutil.which("nft")
    if not path:
        raise RuntimeError("nft command not found; install nftables")
    return path


def status() -> dict:
    path = shutil.which("nft")
    if not path:
        return {"available": False, "installed": False, "active": False, "detail": "nftables command missing"}
    r = subprocess.run([path, "list", "table", "inet", TABLE], capture_output=True, text=True, timeout=5)
    return {"available": True, "installed": True, "active": r.returncode == 0,
            "detail": r.stdout.strip() if r.returncode == 0 else "NTM guard table not installed"}


def apply(port: int, allowlist: list[str]) -> dict:
    if not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() != 0:
        raise PermissionError("apply requires root; run with sudo")
    path = _nft()
    text = ruleset(port, allowlist)
    current = status()
    if current["active"]:
        # Flush only the NTM-owned chain; never the host's firewall tables.
        batch = f"flush chain inet {TABLE} {CHAIN}\\n" + "\\n".join(
            f"add rule inet {TABLE} {CHAIN} {line.strip()}" for line in text.splitlines()[3:-3]
        ) + "\\n"
        r = subprocess.run([path, "-f", "-"], input=batch, capture_output=True, text=True, timeout=8)
    else:
        r = subprocess.run([path, "-f", "-"], input=text, capture_output=True, text=True, timeout=8)
    if r.returncode:
        raise RuntimeError((r.stderr or r.stdout or "nft apply failed")[:500])
    return {"active": True, "port": port, "allowlist": validate(port, allowlist), "detail": "NTM guard applied"}


def remove() -> dict:
    if not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() != 0:
        raise PermissionError("remove requires root; run with sudo")
    path = _nft()
    r = subprocess.run([path, "delete", "table", "inet", TABLE], capture_output=True, text=True, timeout=5)
    if r.returncode and "No such file" not in (r.stderr + r.stdout):
        raise RuntimeError((r.stderr or r.stdout)[:500])
    return {"active": False, "detail": "NTM-owned guard table removed"}
