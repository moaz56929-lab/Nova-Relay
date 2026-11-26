"""NTM Native Protocol v1 primitives.

This module provides authenticated encrypted frames and an environment-aware
transport selector. It deliberately does not pretend to create OS-level routes.
"""
from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Iterable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_NAME = "NTM-Native"
PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 4 * 1024 * 1024


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


@dataclass(frozen=True)
class ProtocolEnvelope:
    version: int
    tunnel_id: str
    source_node: str
    destination_node: str
    kind: str
    sequence: int
    created_at: float
    ciphertext: str

    def to_dict(self) -> dict[str, Any]:
        return {"protocol": PROTOCOL_NAME, "version": self.version, "tunnel_id": self.tunnel_id,
                "source_node": self.source_node, "destination_node": self.destination_node,
                "kind": self.kind, "sequence": self.sequence, "created_at": self.created_at,
                "ciphertext": self.ciphertext}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProtocolEnvelope":
        if data.get("protocol") != PROTOCOL_NAME or data.get("version") != PROTOCOL_VERSION:
            raise ValueError("Unsupported NTM protocol or version")
        fields = ("tunnel_id", "source_node", "destination_node", "kind", "sequence", "created_at", "ciphertext")
        if any(k not in data for k in fields):
            raise ValueError("Malformed NTM envelope")
        env = cls(PROTOCOL_VERSION, str(data["tunnel_id"]), str(data["source_node"]),
                  str(data["destination_node"]), str(data["kind"]), int(data["sequence"]),
                  float(data["created_at"]), str(data["ciphertext"]))
        if len(_unb64(env.ciphertext)) > MAX_FRAME_BYTES:
            raise ValueError("NTM frame exceeds size limit")
        if env.sequence < 0:
            raise ValueError("Invalid sequence number")
        return env


class SecureChannel:
    """AES-256-GCM channel with per-direction keys and strict replay rejection."""
    def __init__(self, key: bytes, *, tunnel_id: str, source_node: str, destination_node: str):
        if len(key) != 32:
            raise ValueError("SecureChannel requires a 32-byte key")
        self._key = key
        self.tunnel_id = tunnel_id
        self.source_node = source_node
        self.destination_node = destination_node
        self._send_seq = 0
        self._recv_seq = -1

    def encrypt(self, payload: bytes, *, kind: str = "data") -> ProtocolEnvelope:
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        if len(payload) > MAX_FRAME_BYTES:
            raise ValueError("payload exceeds frame limit")
        seq = self._send_seq
        self._send_seq += 1
        nonce = seq.to_bytes(12, "big")
        aad = _canonical({"v": PROTOCOL_VERSION, "tunnel": self.tunnel_id,
                          "src": self.source_node, "dst": self.destination_node, "kind": kind, "seq": seq})
        ciphertext = AESGCM(self._key).encrypt(nonce, payload, aad)
        return ProtocolEnvelope(PROTOCOL_VERSION, self.tunnel_id, self.source_node,
                                self.destination_node, kind, seq, time.time(), _b64(ciphertext))

    def decrypt(self, envelope: ProtocolEnvelope | dict[str, Any]) -> bytes:
        env = ProtocolEnvelope.from_dict(envelope) if isinstance(envelope, dict) else envelope
        if env.tunnel_id != self.tunnel_id or env.destination_node != self.destination_node:
            raise ValueError("Envelope is addressed to another tunnel or node")
        if env.source_node != self.source_node:
            raise ValueError("Unexpected envelope source")
        if env.sequence <= self._recv_seq:
            raise ValueError("Replay or out-of-order envelope rejected")
        nonce = env.sequence.to_bytes(12, "big")
        aad = _canonical({"v": PROTOCOL_VERSION, "tunnel": env.tunnel_id,
                          "src": env.source_node, "dst": env.destination_node,
                          "kind": env.kind, "seq": env.sequence})
        plaintext = AESGCM(self._key).decrypt(nonce, _unb64(env.ciphertext), aad)
        self._recv_seq = env.sequence
        return plaintext


def generate_ephemeral() -> tuple[X25519PrivateKey, str]:
    """Generate a session ephemeral key; public key is URL-safe base64."""
    key = X25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, _b64(raw)


def signed_ephemeral(private_key: Ed25519PrivateKey, node_id: str, ephemeral_public: str,
                     tunnel_id: str, nonce: str) -> dict[str, str]:
    """Sign an ephemeral exchange transcript with the node's long-term identity."""
    transcript = {"node_id": node_id, "ephemeral_public": ephemeral_public,
                  "tunnel_id": tunnel_id, "nonce": nonce, "protocol": PROTOCOL_NAME,
                  "version": PROTOCOL_VERSION}
    sig = private_key.sign(_canonical(transcript))
    return {**transcript, "signature": _b64(sig)}


def verify_ephemeral(identity_public: bytes, message: dict[str, str]) -> bool:
    try:
        transcript = {k: message[k] for k in ("node_id", "ephemeral_public", "tunnel_id", "nonce", "protocol", "version")}
        if transcript["protocol"] != PROTOCOL_NAME or int(transcript["version"]) != PROTOCOL_VERSION:
            return False
        Ed25519PublicKey.from_public_bytes(identity_public).verify(_unb64(message["signature"]), _canonical(transcript))
        return True
    except (KeyError, ValueError, TypeError, InvalidSignature):
        return False


def derive_session_keys(private_key: X25519PrivateKey, peer_public: str, *,
                        tunnel_id: str, initiator: bool) -> tuple[bytes, bytes]:
    """Return (send_key, receive_key), deterministically role-separated."""
    shared = private_key.exchange(X25519PublicKey.from_public_bytes(_unb64(peer_public)))
    material = HKDF(algorithm=hashes.SHA256(), length=64, salt=tunnel_id.encode(),
                    info=b"NTM-Native-v1-pairwise-session").derive(shared)
    initiator_key, responder_key = material[:32], material[32:]
    return (initiator_key, responder_key) if initiator else (responder_key, initiator_key)


class TunnelSession:
    """Logical tunnel cryptographic session; independent of the transport socket."""
    def __init__(self, tunnel_id: str, local_node: str, remote_node: str,
                 send_key: bytes, receive_key: bytes):
        self.id = tunnel_id
        self.local_node = local_node
        self.remote_node = remote_node
        self.send = SecureChannel(send_key, tunnel_id=tunnel_id, source_node=local_node,
                                 destination_node=remote_node)
        self.receive = SecureChannel(receive_key, tunnel_id=tunnel_id, source_node=remote_node,
                                     destination_node=local_node)

    def seal(self, payload: bytes, kind: str = "data") -> dict[str, Any]:
        return self.send.encrypt(payload, kind=kind).to_dict()

    def open(self, envelope: dict[str, Any]) -> bytes:
        return self.receive.decrypt(envelope)


class TransportSelector:
    """Select a supported transport based on advertised and policy capabilities."""
    PREFERENCE = ("wss", "https", "tcp_tls", "quic")

    @classmethod
    def select(cls, available: Iterable[str], *, requested: str = "auto",
               policy: Iterable[str] | None = None) -> str:
        supported = set(available)
        if policy is not None:
            supported &= set(policy)
        if requested != "auto":
            if requested not in supported:
                raise ValueError(f"Requested transport {requested!r} is unavailable")
            return requested
        for name in cls.PREFERENCE:
            if name in supported:
                return name
        raise RuntimeError("No mutually supported NTM transport")
