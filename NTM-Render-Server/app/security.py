import hashlib
import hmac
import secrets
from pathlib import Path
from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Header, HTTPException, Depends
from .config import get_settings
from .database import get_database

def new_secret(prefix: str = "ntm") -> str:
    return f"{prefix}_{secrets.token_urlsafe(36)}"

def digest_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

_password_hasher = PasswordHasher()

def hash_password(value: str) -> str:
    return _password_hasher.hash(value)

def verify_password(password_hash: str, value: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, value)
    except Exception:
        return False

def get_master_key() -> bytes:
    settings = get_settings()
    path = Path(settings.master_key_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        key = path.read_bytes()
        if len(key) != 32:
            raise RuntimeError("NTM master key file must contain exactly 32 bytes")
        return key
    key = AESGCM.generate_key(bit_length=256)
    import os
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(key)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return key

def encrypt_secret(plaintext: str) -> str:
    key = get_master_key()
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), b"ntm-secret-v1")
    import base64
    return "v1:" + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")

def decrypt_secret(value: str) -> str:
    if not value.startswith("v1:"):
        raise RuntimeError("Unsupported secret encryption version")
    import base64
    raw = base64.urlsafe_b64decode(value[3:].encode("ascii"))
    nonce, ciphertext = raw[:12], raw[12:]
    return AESGCM(get_master_key()).decrypt(nonce, ciphertext, b"ntm-secret-v1").decode("utf-8")

def require_admin(authorization: str | None = Header(default=None)) -> str:
    settings = get_settings()
    expected = settings.admin_token
    if not expected:
        raise HTTPException(status_code=503, detail="Admin authentication is not configured")
    scheme, _, supplied = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Invalid administrator credentials",
                            headers={"WWW-Authenticate": "Bearer"})
    return "admin"

def require_node(x_node_token: str | None = Header(default=None)) -> dict:
    if not x_node_token:
        raise HTTPException(status_code=401, detail="Node token required")
    db = get_database()
    node = db.node_by_token_hash(digest_secret(x_node_token))
    if not node or node["revoked"]:
        raise HTTPException(status_code=401, detail="Unknown or revoked node credential")
    return node
