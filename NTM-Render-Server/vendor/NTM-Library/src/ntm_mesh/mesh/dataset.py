"""Signed Network State Dataset: what a node needs to keep working while the Controller is off."""
from __future__ import annotations

import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .crypto import canonical, sign, verify

SCHEMA = 1
MAX_BYTES = 2_000_000


class DatasetError(Exception):
    pass


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def build(*, network_id: str, version: int, nodes, records, tlds, services, tunnels, acl,
          revoked_fps, overlay_cidr: str, ttl_hours: int, signing_key) -> dict:
    now = datetime.now(timezone.utc)
    payload = {
        "schema": SCHEMA, "network_id": network_id, "version": version,
        "issued_at": _iso(now), "expires_at": _iso(now + timedelta(hours=ttl_hours)),
        "overlay_cidr": overlay_cidr, "nodes": nodes, "tlds": sorted(tlds), "records": records,
        "services": services, "tunnels": tunnels, "acl": acl, "revoked_fps": sorted(revoked_fps),
    }
    return {"payload": payload, "signature": sign(signing_key, payload)}


def verify_envelope(env: dict, controller_pub_b64: str, *, network_id: str | None = None,
                    min_version: int = 0, allow_expired: bool = False) -> dict:
    """Raises DatasetError unless the dataset is authentic, current and not a rollback."""
    if len(json.dumps(env)) > MAX_BYTES:
        raise DatasetError("dataset too large")
    try:
        payload, sig = env["payload"], env["signature"]
    except (KeyError, TypeError) as exc:
        raise DatasetError("malformed envelope") from exc
    if not verify(controller_pub_b64, payload, sig):
        raise DatasetError("bad signature")
    if payload.get("schema") != SCHEMA:
        raise DatasetError("unsupported schema")
    if network_id and payload.get("network_id") != network_id:
        raise DatasetError("wrong network")
    if int(payload.get("version", 0)) < min_version:
        raise DatasetError("version is older than the one already applied (rollback refused)")
    if not allow_expired and datetime.fromisoformat(payload["expires_at"]) < datetime.now(timezone.utc):
        raise DatasetError("dataset expired")
    ipaddress.ip_network(payload["overlay_cidr"])
    return payload


class LocalDataset:
    """Node-side persistence: atomic apply, previous copy kept, freshness reporting."""

    def __init__(self, directory: Path | str, controller_pub: str, network_id: str):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.pub, self.network_id = controller_pub, network_id
        self.current: dict | None = None
        self.last_error = ""
        self._load()

    def _load(self) -> None:
        f = self.dir / "dataset.json"
        if f.exists():
            try:
                env = json.loads(f.read_text())
                self.current = verify_envelope(env, self.pub, network_id=self.network_id, allow_expired=True)
            except (DatasetError, ValueError, OSError) as exc:
                self.last_error = f"stored dataset rejected: {exc}"

    @property
    def version(self) -> int:
        return int(self.current["version"]) if self.current else 0

    def state(self) -> str:
        if not self.current:
            return "none"
        if datetime.fromisoformat(self.current["expires_at"]) < datetime.now(timezone.utc):
            return "expired"
        return "current"

    def apply(self, env: dict) -> bool:
        """Verify then swap atomically. Failure leaves the previous dataset untouched."""
        try:
            payload = verify_envelope(env, self.pub, network_id=self.network_id, min_version=self.version + 1)
        except DatasetError as exc:
            self.last_error = str(exc)
            return False
        f, tmp, prev = self.dir / "dataset.json", self.dir / "dataset.json.tmp", self.dir / "dataset.prev.json"
        if f.exists():
            os.replace(f, prev)
        tmp.write_text(json.dumps(env))
        os.replace(tmp, f)
        self.current, self.last_error = payload, ""
        return True
