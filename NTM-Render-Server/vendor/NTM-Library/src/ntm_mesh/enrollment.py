"""Python form for joining an NTM mesh with a temporary enrollment token.

Outbound-only: keys are generated locally (private keys never leave this machine), the request is
submitted with the one-use token, and stays pending until an administrator approves it.
"""
from __future__ import annotations

import base64
import ipaddress
import os
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any



def _validate_server_url(value: str) -> str:
    value = value.strip().rstrip("/")
    if not value.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        raise ValueError("Use HTTPS; plain HTTP is allowed only on loopback")
    return value


def _validate_domain(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    name = value.strip().lower().rstrip(".")
    if not name.endswith(".ntm") or len(name) > 253:
        raise ValueError("Internal domain must end in .ntm")
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+ntm", name):
        raise ValueError("Invalid internal domain")
    return name


@dataclass
class EnrollmentForm:
    """Fill the form, call submit(); then run `ntm-mesh run` (or NodeAgent) to finish after approval."""

    server_url: str
    name: str
    internal_address: str
    enroll_token: str = ""
    server_type: str = "other"
    proposed_domain: str | None = None
    public_address: str | None = None
    requested_permissions: list[str] = field(default_factory=list)
    peer_port: int = 7443
    home: str = "~/.config/ntm"
    ca_file: str | None = None
    identity_file: str = ""          # kept for backward compatibility; keys now live under `home`
    timeout: float = 15.0

    def validate(self) -> None:
        _validate_server_url(self.server_url)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{1,79}", self.name.strip()):
            raise ValueError("Name must be 2-80 safe characters")
        ipaddress.ip_address(self.internal_address.strip())
        if self.server_type not in {"cloud", "private", "local", "virtual_machine", "other"}:
            raise ValueError("Unsupported server_type")
        _validate_domain(self.proposed_domain)
        if not 1 <= self.peer_port <= 65535:
            raise ValueError("peer_port out of range")
        for perm in self.requested_permissions:
            if not re.fullmatch(r"[a-z][a-z0-9_.-]{1,63}", perm):
                raise ValueError(f"Invalid permission identifier: {perm!r}")

    async def submit(self) -> dict[str, Any]:
        """Send the request with the temporary token and prove key possession. Returns the pending status."""
        import asyncio
        from .mesh.agent import request_join
        self.validate()
        if not self.enroll_token:
            raise ValueError("enroll_token is required (create one in the dashboard)")
        return await asyncio.to_thread(
            request_join, self.server_url, self.enroll_token, self.name.strip().lower().replace(" ", "-"),
            self.internal_address.strip(), Path(self.home).expanduser(), self.peer_port, self.server_type, self.ca_file)
