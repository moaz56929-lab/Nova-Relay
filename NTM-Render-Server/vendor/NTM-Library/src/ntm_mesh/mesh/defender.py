"""Application-layer firewall + internal defender (runs inside every node and the Controller).

It is NOT an OS firewall: it decides which sessions the NTM process itself will serve and
records every decision. Kernel firewall integration is intentionally a separate, opt-in step.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque


class Defender:
    def __init__(self, max_conn_per_min: int = 120, deny_threshold: int = 8,
                 window: int = 60, block_seconds: int = 300):
        self.max_conn, self.deny_threshold = max_conn_per_min, deny_threshold
        self.window, self.block_seconds = window, block_seconds
        self.conns: dict[str, deque] = defaultdict(deque)
        self.denies: dict[str, deque] = defaultdict(deque)
        self.blocked: dict[str, float] = {}
        self.stats = {"accepted": 0, "denied": 0, "suspicious": 0, "blocked": 0}

    @staticmethod
    def _trim(q: deque, now: float, window: int) -> None:
        while q and now - q[0] > window:
            q.popleft()

    def admit(self, source: str) -> tuple[bool, str]:
        """Pre-handshake / pre-request gate."""
        now = time.monotonic()
        until = self.blocked.get(source)
        if until:
            if until > now:
                self.stats["blocked"] += 1
                return False, "source temporarily blocked by defender"
            self.blocked.pop(source, None)
        q = self.conns[source]
        self._trim(q, now, self.window)
        if len(q) >= self.max_conn:
            self._block(source)
            self.stats["suspicious"] += 1
            return False, "connection rate limit exceeded"
        q.append(now)
        return True, "ok"

    def _block(self, source: str) -> None:
        self.blocked[source] = time.monotonic() + self.block_seconds

    def note(self, source: str, verdict: str) -> str | None:
        """Record an outcome; returns 'blocked' if this pushed the source over the line."""
        self.stats[verdict] = self.stats.get(verdict, 0) + 1
        if verdict in ("denied", "suspicious"):
            now = time.monotonic()
            q = self.denies[source]
            self._trim(q, now, self.window)
            q.append(now)
            if len(q) >= self.deny_threshold and source not in self.blocked:
                self._block(source)
                return "blocked"
        return None

    def unblock(self, source: str) -> bool:
        return self.blocked.pop(source, None) is not None

    def snapshot(self) -> dict:
        now = time.monotonic()
        return {"stats": dict(self.stats),
                "blocked": {k: max(0, int(v - now)) for k, v in self.blocked.items() if v > now}}
