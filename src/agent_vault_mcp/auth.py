"""Shared, storage-agnostic authentication primitives for device-scoped tokens and scopes."""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

TOKEN_SCOPES: tuple[str, ...] = ("read", "write", "admin")
SCOPE_SET: frozenset[str] = frozenset(TOKEN_SCOPES)

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

TOOL_REQUIRED_SCOPES: dict[str, str] = {
    # Read-only MCP tools
    "memory_index": "read",
    "memory_digest": "read",
    "memory_search": "read",
    "memory_get": "read",
    "memory_around": "read",
    "memory_related": "read",
    "memory_graph": "read",
    "vault_tags": "read",
    "asset_list": "read",
    "asset_search": "read",
    "asset_get": "read",
    "asset_signed_url": "read",
    "resource_grants": "read",
    # Write MCP tools
    "memory_append": "write",
    "memory_supersede": "write",
    "memory_link_asset": "write",
    "memory_unlink_asset": "write",
    "asset_register": "write",
    "asset_upload": "write",
    "resource_grant": "write",
    "resource_revoke": "write",
}

ENDPOINT_REQUIRED_SCOPES: dict[tuple[str, str], str] = {
    ("GET", "/healthz"): "read",
    ("POST", "/assets/upload"): "write",
}


def utc_now_iso() -> str:
    """Return the current UTC timestamp as an ISO-8601 string with trailing Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("Timestamp must not be empty")
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_iso_utc(dt: datetime) -> str:
    """Format a datetime as a UTC ISO-8601 string with trailing Z."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_expired(expires_at: str | None, *, now: datetime | None = None) -> bool:
    """Return True if expires_at is set and is at or before now."""
    if not expires_at:
        return False
    ref = now or datetime.now(timezone.utc)
    return parse_iso_utc(expires_at) <= ref


def normalize_principal_slug(slug: str) -> str:
    """Validate and normalize a principal slug."""
    norm = (slug or "").strip().lower()
    if not norm or not _SLUG_RE.match(norm):
        raise ValueError(
            "Principal slug must be 1-64 lowercase characters matching [a-z0-9._-] "
            "and start with an alphanumeric character"
        )
    return norm


def normalize_scopes(scopes: Iterable[str]) -> frozenset[str]:
    """Validate and normalize token scopes to a non-empty subset of TOKEN_SCOPES."""
    cleaned: set[str] = set()
    for raw in scopes:
        for part in str(raw).split(","):
            item = part.strip().lower()
            if not item:
                continue
            if item not in SCOPE_SET:
                raise ValueError(
                    f"Invalid scope {item!r}. Allowed scopes: {', '.join(TOKEN_SCOPES)}"
                )
            cleaned.add(item)
    if not cleaned:
        raise ValueError(f"At least one scope is required ({', '.join(TOKEN_SCOPES)})")
    return frozenset(cleaned)


def hash_token(plaintext: str) -> str:
    """Return the SHA-256 hex digest of a plaintext token or pairing code."""
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def generate_token(prefix: str = "avm_") -> tuple[str, str]:
    """Generate a cryptographically random bearer token and return (plaintext, sha256_hex)."""
    secret_part = secrets.token_urlsafe(32)
    plaintext = f"{prefix}{secret_part}"
    return plaintext, hash_token(plaintext)


def normalize_pairing_code(code: str) -> str:
    """Normalize a human-entered pairing code by stripping separators and uppercasing."""
    return re.sub(r"[\s-]+", "", (code or "").strip()).upper()


def generate_pairing_code(ttl_seconds: int = 600) -> tuple[str, str, str]:
    """Generate a short-lived human-friendly pairing code.

    Returns (display_code, code_hash, expires_at_iso).
    """
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")
    raw = "".join(secrets.choice(_PAIRING_ALPHABET) for _ in range(8))
    display_code = f"{raw[:4]}-{raw[4:]}"
    code_hash = hash_token(normalize_pairing_code(display_code))
    expires_at = format_iso_utc(datetime.now(timezone.utc) + timedelta(seconds=int(ttl_seconds)))
    return display_code, code_hash, expires_at


def required_scope_for_tool(tool_name: str) -> str:
    """Return the minimum scope required to invoke an MCP tool (fail-closed to 'admin')."""
    return TOOL_REQUIRED_SCOPES.get(tool_name, "admin")


@dataclass(frozen=True)
class AuthContext:
    """Authenticated principal and token context attached to each protected request."""

    principal_id: str
    principal_slug: str
    role: str
    token_id: str
    token_label: str
    scopes: frozenset[str]
    is_static_token: bool = False

    def has_scope(self, scope: str) -> bool:
        """Return True if this context holds the requested scope (or 'admin')."""
        return "admin" in self.scopes or scope in self.scopes


def static_token_auth_context() -> AuthContext:
    """Build the synthetic AuthContext granted to the optional static AGENT_VAULT_TOKEN."""
    return AuthContext(
        principal_id="admin",
        principal_slug="admin",
        role="admin",
        token_id="static-admin",
        token_label="AGENT_VAULT_TOKEN",
        scopes=SCOPE_SET,
        is_static_token=True,
    )
