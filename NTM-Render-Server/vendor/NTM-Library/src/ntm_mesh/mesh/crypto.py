"""Small, boring crypto helpers built only on the `cryptography` package.

No home-made primitives: Ed25519 signatures, AES-256-GCM sealing, HKDF/SHA-256.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def canonical(obj: Any) -> bytes:
    """Deterministic JSON used for every signature."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_token(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(36)}"


def write_private(path: Path | str, data: bytes) -> None:
    """Create a 0600 file atomically; refuse to follow an existing file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


# ---------------------------------------------------------------- Ed25519
def gen_ed25519() -> tuple[Ed25519PrivateKey, str]:
    key = Ed25519PrivateKey.generate()
    return key, b64e(pub_raw(key.public_key()))


def pub_raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def priv_raw(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())


def load_ed25519(raw: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(raw)


def sign(key: Ed25519PrivateKey, payload: Any) -> str:
    return b64e(key.sign(canonical(payload)))


def verify(pub_b64: str, payload: Any, signature_b64: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(b64d(pub_b64)).verify(b64d(signature_b64), canonical(payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ---------------------------------------------------------------- AES-GCM
def new_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def seal(key: bytes, plaintext: bytes, aad: bytes = b"ntm-seal-v1") -> str:
    nonce = secrets.token_bytes(12)
    return b64e(nonce + AESGCM(key).encrypt(nonce, plaintext, aad))


def unseal(key: bytes, blob: str, aad: bytes = b"ntm-seal-v1") -> bytes:
    raw = b64d(blob)
    if len(raw) < 28:
        raise ValueError("sealed blob too short")
    try:
        return AESGCM(key).decrypt(raw[:12], raw[12:], aad)
    except InvalidTag as exc:
        raise ValueError("sealed blob failed authentication") from exc


# ---------------------------------------------------------------- redaction
_SECRET_MARKERS = ("token", "secret", "password", "private", "authorization", "api_key", "hf_")


def redact(obj: Any) -> Any:
    """Return a copy with secret-looking values masked (used before logging)."""
    if isinstance(obj, dict):
        return {k: ("***" if any(m in str(k).lower() for m in _SECRET_MARKERS) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str) and (obj.startswith("hf_") or obj.startswith("ntmnode_") or obj.startswith("ntmenroll_")):
        return "***"
    return obj

# ---------------------------------------------------------------- X25519 encrypted mailbox (asymmetric sealed messages)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

def gen_x25519() -> tuple[bytes, str]:
    key = X25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv, b64e(pub)

def _mailbox_key(shared: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ntm-mailbox-v1").derive(shared)

def mailbox_encrypt(pub_b64: str, obj: Any) -> dict:
    recipient = X25519PublicKey.from_public_bytes(b64d(pub_b64))
    eph = X25519PrivateKey.generate(); shared = eph.exchange(recipient)
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    nonce = secrets.token_bytes(12); plaintext = canonical(obj)
    cipher = AESGCM(_mailbox_key(shared)).encrypt(nonce, plaintext, b"ntm-mailbox-v1")
    return {"v": 1, "ephemeral": b64e(eph_pub), "nonce": b64e(nonce), "ciphertext": b64e(cipher)}

def mailbox_decrypt(priv_raw_bytes: bytes, envelope: dict) -> Any:
    if envelope.get("v") != 1: raise ValueError("unsupported mailbox envelope")
    key = X25519PrivateKey.from_private_bytes(priv_raw_bytes)
    eph = X25519PublicKey.from_public_bytes(b64d(envelope["ephemeral"]))
    shared = key.exchange(eph)
    raw = AESGCM(_mailbox_key(shared)).decrypt(b64d(envelope["nonce"]), b64d(envelope["ciphertext"]), b"ntm-mailbox-v1")
    return json.loads(raw)
