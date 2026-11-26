"""Durable event storage. Backends: local directory (spool/tests) and Hugging Face Dataset repo.

Every record is sealed (AES-256-GCM, network telemetry key) and signed by the sending node
(Ed25519), so the storage provider sees ciphertext only and forged records are rejected.
Nodes spool locally when the remote is unreachable and flush later: nothing is lost while the
dashboard (or the internet) is down.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Protocol

from .crypto import canonical, redact, seal, sign, unseal, verify


class Backend(Protocol):
    def put(self, path: str, data: bytes) -> None: ...
    def list(self, prefix: str) -> list[str]: ...
    def get(self, path: str) -> bytes: ...


class LocalBackend:
    def __init__(self, root: Path | str):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _p(self, path: str) -> Path:
        p = (self.root / path).resolve()
        if self.root.resolve() not in p.parents and p != self.root.resolve():
            raise ValueError("path escapes storage root")
        return p

    def put(self, path: str, data: bytes) -> None:
        p = self._p(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, p)

    def list(self, prefix: str) -> list[str]:
        base = self._p(prefix) if prefix else self.root
        if not base.exists():
            return []
        return sorted(str(f.relative_to(self.root)) for f in base.rglob("*") if f.is_file() and not f.name.endswith(".tmp"))

    def get(self, path: str) -> bytes:
        return self._p(path).read_bytes()


class HFBackend:
    """Hugging Face Dataset repo (use a PRIVATE repo + a token scoped to that one repo)."""

    def __init__(self, repo_id: str, token: str):
        try:
            from huggingface_hub import HfApi
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("pip install huggingface_hub to enable Hugging Face storage") from exc
        self.repo_id, self.token, self.api = repo_id, token, HfApi(token=token)
        self.api.create_repo(repo_id, repo_type="dataset", private=True, exist_ok=True)

    def put(self, path: str, data: bytes) -> None:  # pragma: no cover - needs network
        self.api.upload_file(path_or_fileobj=data, path_in_repo=path, repo_id=self.repo_id, repo_type="dataset",
                             commit_message=f"ntm {path.split('/')[0]}")

    def list(self, prefix: str) -> list[str]:  # pragma: no cover
        return sorted(f for f in self.api.list_repo_files(self.repo_id, repo_type="dataset") if f.startswith(prefix))

    def get(self, path: str) -> bytes:  # pragma: no cover
        from huggingface_hub import hf_hub_download
        return Path(hf_hub_download(self.repo_id, path, repo_type="dataset", token=self.token, force_download=True)).read_bytes()


def make_event(*, src: str, dst: str, kind: str, verdict: str, reason: str = "", bytes_: int = 0,
               latency_ms: float | None = None, detail: dict | None = None) -> dict:
    return {"id": uuid.uuid4().hex, "ts": time.time(), "src": src, "dst": dst, "kind": kind,
            "verdict": verdict, "reason": reason, "bytes": bytes_, "latency_ms": latency_ms,
            "detail": redact(detail or {})}


class EventStore:
    """Node side: buffer -> spool file -> remote backend, with replay protection per record."""

    def __init__(self, node_id: str, signing_key, telemetry_key: bytes, spool: Path | str,
                 remote: Backend | None = None):
        self.node_id, self.key, self.tkey = node_id, signing_key, telemetry_key
        self.spool = Path(spool)
        self.spool.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.remote = remote
        self.buf: list[dict] = []
        self.last_flush_error = ""

    def add(self, event: dict) -> None:
        self.buf.append(event)

    def drain(self) -> list[dict]:
        out, self.buf = self.buf, []
        return out

    def seal_batch(self, events: list[dict]) -> dict:
        body = {"node": self.node_id, "events": events, "sent_at": time.time()}
        return {"node": self.node_id, "sealed": seal(self.tkey, canonical(body), self.node_id.encode()),
                "sig": sign(self.key, body)}

    def flush(self) -> int:
        """Write buffered events to the spool, then try to push every spooled file to the remote."""
        events = self.drain()
        if events:
            name = f"{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}.json"
            (self.spool / name).write_text(json.dumps(self.seal_batch(events)))
        sent = 0
        if self.remote:
            for f in sorted(self.spool.glob("*.json")):
                try:
                    self.remote.put(f"events/{self.node_id}/{f.name}", f.read_bytes())
                    f.unlink()
                    sent += 1
                    self.last_flush_error = ""
                except Exception as exc:  # network down: keep the file, retry next flush
                    self.last_flush_error = type(exc).__name__
                    break
        return sent

    def spooled(self) -> int:
        return len(list(self.spool.glob("*.json")))


def open_batch(blob: bytes, telemetry_key: bytes, node_pubkeys: dict[str, str]) -> list[dict]:
    """Controller side: authenticate + decrypt one stored batch. Raises ValueError if forged."""
    env = json.loads(blob)
    node = env["node"]
    pub = node_pubkeys.get(node)
    if not pub:
        raise ValueError("unknown node")
    body = json.loads(unseal(telemetry_key, env["sealed"], node.encode()))
    if body.get("node") != node or not verify(pub, body, env["sig"]):
        raise ValueError("signature mismatch")
    evs = body["events"]
    for e in evs:
        if e.get("src") != node and e.get("dst") != node:
            raise ValueError("event does not involve the signing node")
    return evs
