"""Default-deny access policy, evaluated on the node that receives the connection."""
from __future__ import annotations

from datetime import datetime, timezone


def _alive(rule: dict, now: datetime) -> bool:
    exp = rule.get("expires_at")
    if not exp:
        return True
    try:
        return datetime.fromisoformat(exp) > now
    except ValueError:
        return False


class PolicyEngine:
    def __init__(self, dataset: dict):
        self.rules = dataset.get("acl", {}).get("rules", [])
        self.default = dataset.get("acl", {}).get("default", "deny")
        self.nodes = {n["id"]: n for n in dataset.get("nodes", [])}
        self.services = {s["id"]: s for s in dataset.get("services", [])}

    def check(self, src_node: str, dst_node: str, service_id: str | None = None,
              port: int | None = None) -> tuple[bool, str, str]:
        """Returns (allowed, rule_id, reason). Deny always beats allow; unknown = deny."""
        src = self.nodes.get(src_node)
        if not src or src.get("status") != "active":
            return False, "-", "source node unknown or not active"
        dst = self.nodes.get(dst_node)
        if not dst or dst.get("status") != "active":
            return False, "-", "destination node unknown or not active"
        now = datetime.now(timezone.utc)
        allow = deny = None
        for r in self.rules:
            if not _alive(r, now):
                continue
            if r.get("src") not in ("*", src_node):
                continue
            tgt = r.get("dst")
            if tgt not in ("*", dst_node) and not (service_id and tgt == service_id):
                continue
            if r.get("port") not in (None, 0, port):
                continue
            if r.get("action") == "deny":
                deny = deny or r
            elif r.get("action") == "allow":
                allow = allow or r
        if deny:
            return False, deny["id"], "explicit deny rule"
        if allow:
            return True, allow["id"], "allowed by rule"
        return (self.default == "allow"), "-", "default policy"
