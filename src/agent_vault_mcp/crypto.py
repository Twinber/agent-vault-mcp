"""Shared, dependency-free cryptographic and encoding primitives (stdlib only)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any


def derive_subkey(secret: str, purpose: str) -> bytes:
    """Derive a 32-byte domain-separated subkey via HKDF-SHA256 (RFC 5869, stdlib only)."""
    if not secret:
        raise ValueError("secret must not be empty")
    if not purpose:
        raise ValueError("purpose must not be empty")
    ikm = secret.encode("utf-8")
    salt = b"agent-vault-mcp-hkdf-v1"
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    info = purpose.encode("utf-8") + b"\x01"
    return hmac.new(prk, info, hashlib.sha256).digest()


def b64u_encode(data: bytes) -> str:
    """Encode bytes using unpadded URL-safe Base64."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64u_decode(text: str) -> bytes:
    """Decode unpadded URL-safe Base64 text back into bytes."""
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def hash_password(password: str) -> str:
    """Hash a plaintext password using stdlib scrypt."""
    if not password:
        raise ValueError("Password must not be empty")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${b64u_encode(salt)}${b64u_encode(dk)}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    try:
        salt = b64u_decode(parts[1])
        expected = b64u_decode(parts[2])
    except Exception:
        return False
    try:
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(expected)
        )
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)


def _key_bytes(secret: str | bytes) -> bytes:
    return secret if isinstance(secret, bytes) else secret.encode("utf-8")


def sign_payload(payload: dict[str, Any], secret: str | bytes, ttl_seconds: int) -> str:
    """Serialize, add expiration, and HMAC-SHA256 sign a JSON payload."""
    body = {**payload, "exp": int(time.time()) + max(1, int(ttl_seconds))}
    encoded = b64u_encode(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(_key_bytes(secret), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{b64u_encode(sig)}"


def verify_signed_payload(token: str, secret: str | bytes) -> dict[str, Any]:
    """Verify signature and expiration of a token created by sign_payload."""
    parts = (token or "").strip().split(".")
    if len(parts) != 2:
        raise ValueError("Malformed signed payload")
    encoded, sig_b64 = parts
    expected = hmac.new(_key_bytes(secret), encoded.encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(sig_b64, b64u_encode(expected)):
        raise ValueError("Invalid signed payload signature")
    try:
        data = json.loads(b64u_decode(encoded).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Corrupted signed payload") from exc
    if not isinstance(data, dict):
        raise ValueError("Signed payload must be a JSON object")
    exp = int(data.get("exp") or 0)
    if exp <= int(time.time()):
        raise ValueError("Signed payload expired")
    return data
