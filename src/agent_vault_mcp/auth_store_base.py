"""Shared dialect-neutral auth store base class, schemas, and helpers."""

from __future__ import annotations

import hmac
import json
import logging
import secrets
import uuid
from abc import ABC, abstractmethod
from collections.abc import Iterable
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta
from typing import Any

from .audit_log import audit_event
from .auth import (
    AuthContext,
    format_iso_utc,
    generate_pairing_code,
    generate_token,
    hash_token,
    is_expired,
    normalize_pairing_code,
    normalize_principal_slug,
    normalize_scopes,
    parse_iso_utc,
    utc_now_iso,
)
from .crypto import hash_password, verify_password
from .oauth import (
    DEVICE_GRANT_TYPE,
    derive_slug_from_email,
    validate_redirect_uri,
    verify_pkce_s256,
)

logger = logging.getLogger("agent_vault_mcp.auth_store")

_LAST_USED_THROTTLE_SECONDS = 300
_DUMMY_SCRYPT_HASH = hash_password(secrets.token_urlsafe(24))
_ALLOWED_OAUTH_GRANTS = frozenset({"authorization_code", "refresh_token", DEVICE_GRANT_TYPE})

AUTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS principals (
    id                TEXT PRIMARY KEY,
    slug              TEXT UNIQUE NOT NULL,
    display_name      TEXT NOT NULL,
    role              TEXT NOT NULL DEFAULT 'agent',
    email             TEXT,
    external_provider TEXT,
    external_subject  TEXT,
    password_hash     TEXT,
    session_version   INTEGER NOT NULL DEFAULT 1,
    created_at        TEXT NOT NULL,
    disabled_at       TEXT
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id           TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    label        TEXT NOT NULL,
    token_hash   TEXT UNIQUE NOT NULL,
    scopes       TEXT NOT NULL,
    family_id    TEXT,
    expires_at   TEXT,
    revoked_at   TEXT,
    last_used_at TEXT,
    created_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_principal ON api_tokens(principal_id);

CREATE TABLE IF NOT EXISTS pairing_codes (
    code_hash    TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    label        TEXT NOT NULL,
    scopes       TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    redeemed_at  TEXT,
    created_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pairing_codes_principal ON pairing_codes(principal_id);

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id                  TEXT PRIMARY KEY,
    client_secret_hash         TEXT,
    client_name                TEXT NOT NULL,
    redirect_uris              TEXT NOT NULL,
    grant_types                TEXT NOT NULL,
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
    created_at                 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash             TEXT PRIMARY KEY,
    client_id             TEXT NOT NULL REFERENCES oauth_clients(client_id),
    principal_id          TEXT NOT NULL REFERENCES principals(id),
    redirect_uri          TEXT NOT NULL,
    scopes                TEXT NOT NULL,
    code_challenge        TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL DEFAULT 'S256',
    resource              TEXT,
    expires_at            TEXT NOT NULL,
    used_at               TEXT,
    created_at            TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_codes_client ON oauth_codes(client_id);

CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    id           TEXT PRIMARY KEY,
    family_id    TEXT NOT NULL,
    client_id    TEXT NOT NULL,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    label        TEXT NOT NULL,
    token_hash   TEXT UNIQUE NOT NULL,
    scopes       TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    revoked_at   TEXT,
    last_used_at TEXT,
    created_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_refresh_family ON oauth_refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_oauth_refresh_principal ON oauth_refresh_tokens(principal_id);

CREATE TABLE IF NOT EXISTS oauth_device_codes (
    device_code_hash TEXT PRIMARY KEY,
    user_code_hash   TEXT UNIQUE NOT NULL,
    client_id        TEXT NOT NULL,
    client_name      TEXT NOT NULL,
    scopes           TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending',
    principal_id     TEXT REFERENCES principals(id),
    expires_at       TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL DEFAULT 5,
    last_polled_at   TEXT,
    redeemed_at      TEXT,
    created_at       TEXT NOT NULL
);
"""

_INDEXES_SQL = (
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_principals_ext_identity
        ON principals(external_provider, external_subject)
        WHERE external_provider IS NOT NULL AND external_subject IS NOT NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_principals_email_lower
        ON principals(LOWER(email))
        WHERE email IS NOT NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_api_tokens_expires
        ON api_tokens(expires_at)
        WHERE expires_at IS NOT NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_api_tokens_revoked
        ON api_tokens(revoked_at)
        WHERE revoked_at IS NOT NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_api_tokens_family
        ON api_tokens(family_id)
        WHERE family_id IS NOT NULL
    """,
    "CREATE INDEX IF NOT EXISTS idx_pairing_codes_expires ON pairing_codes(expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_oauth_codes_expires ON oauth_codes(expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_oauth_refresh_expires ON oauth_refresh_tokens(expires_at)",
    """
    CREATE INDEX IF NOT EXISTS idx_oauth_refresh_revoked
        ON oauth_refresh_tokens(revoked_at)
        WHERE revoked_at IS NOT NULL
    """,
    "CREATE INDEX IF NOT EXISTS idx_oauth_device_expires ON oauth_device_codes(expires_at)",
)

_PG_MIGRATION_SQL = (
    """
    ALTER TABLE principals ADD COLUMN IF NOT EXISTS email TEXT;
    ALTER TABLE principals ADD COLUMN IF NOT EXISTS external_provider TEXT;
    ALTER TABLE principals ADD COLUMN IF NOT EXISTS external_subject TEXT;
    ALTER TABLE principals ADD COLUMN IF NOT EXISTS password_hash TEXT;
    ALTER TABLE principals ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS family_id TEXT;
    """
    + ";\n".join(stmt.strip() for stmt in _INDEXES_SQL)
    + ";"
)


def _decode_str_list(raw: str) -> list[str]:
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(x) for x in parsed]
    except (TypeError, ValueError):
        pass
    return [s.strip() for s in str(raw).split(",") if s.strip()]


def _refresh_public_dict(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "family_id": row["family_id"],
        "client_id": row["client_id"],
        "principal_id": row["principal_id"],
        "principal_slug": row.get("principal_slug", ""),
        "label": row["label"],
        "scopes": _decode_scopes(row["scopes"]),
        "expires_at": row["expires_at"],
        "revoked_at": row["revoked_at"],
        "last_used_at": row["last_used_at"],
        "created_at": row["created_at"],
    }


def _client_dict(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "client_id": row["client_id"],
        "client_secret_hash": row["client_secret_hash"],
        "client_name": row["client_name"],
        "redirect_uris": _decode_str_list(row["redirect_uris"]),
        "grant_types": _decode_str_list(row["grant_types"]),
        "token_endpoint_auth_method": row["token_endpoint_auth_method"],
        "created_at": row["created_at"],
    }


def _resolve_expiry(expires_at: str | None, ttl_seconds: int | None) -> str | None:
    if expires_at is not None and ttl_seconds is not None:
        raise ValueError("Provide at most one of expires_at or ttl_seconds")
    if ttl_seconds is not None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        return format_iso_utc(datetime.now(UTC) + timedelta(seconds=int(ttl_seconds)))
    if expires_at is not None:
        return format_iso_utc(parse_iso_utc(expires_at))
    return None


def _decode_scopes(raw: str) -> list[str]:
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return sorted(str(s) for s in parsed)
    except (TypeError, ValueError):
        pass
    return sorted(s.strip() for s in str(raw).split(",") if s.strip())


def _token_public_dict(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "principal_id": row["principal_id"],
        "principal_slug": row["principal_slug"],
        "label": row["label"],
        "scopes": _decode_scopes(row["scopes"]),
        "family_id": row.get("family_id"),
        "expires_at": row["expires_at"],
        "revoked_at": row["revoked_at"],
        "last_used_at": row["last_used_at"],
        "created_at": row["created_at"],
    }


def _principal_dict(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "slug": row["slug"],
        "display_name": row["display_name"],
        "role": row["role"],
        "email": row.get("email"),
        "external_provider": row.get("external_provider"),
        "session_version": int(row.get("session_version") or 1),
        "created_at": row["created_at"],
        "disabled_at": row["disabled_at"],
    }


def _normalize_label(label: str) -> str:
    clean = (label or "").strip()
    if not clean:
        raise ValueError("Token label must not be empty")
    return clean[:128]


def _normalize_role(role: str) -> str:
    clean = (role or "agent").strip().lower()
    if not clean:
        return "agent"
    return clean[:32]


def _prune_cutoffs(
    now: float | None,
    refresh_retention_seconds: int,
) -> tuple[str, str]:
    now_dt = (
        datetime.fromtimestamp(float(now), tz=UTC)
        if now is not None
        else datetime.now(UTC)
    )
    retention = max(0, int(refresh_retention_seconds))
    return (
        format_iso_utc(now_dt),
        format_iso_utc(now_dt - timedelta(seconds=retention)),
    )


def _is_poll_too_fast(last_polled_at: str | None, interval_seconds: int, now_dt: datetime) -> bool:
    if not last_polled_at:
        return False
    try:
        last_dt = parse_iso_utc(str(last_polled_at))
    except ValueError:
        return False
    return (now_dt - last_dt).total_seconds() < float(max(1, int(interval_seconds)))


def _verify_client_secret_row(client: dict[str, Any] | None, client_secret: str | None) -> bool:
    if client is None:
        return False
    method = str(client.get("token_endpoint_auth_method") or "none").strip()
    if method == "none":
        return True
    if method == "client_secret_post":
        stored_hash = str(client.get("client_secret_hash") or "")
        provided = (client_secret or "").strip()
        if not stored_hash or not provided:
            return False
        return hmac.compare_digest(hash_token(provided), stored_hash)
    return False


def _clamp_limit_offset(limit: int, offset: int) -> tuple[int, int]:
    return max(1, min(int(limit), 500)), max(0, int(offset))


def _check_oidc_link_allowed(
    row: dict[str, Any],
    norm_provider: str,
    norm_subject: str,
) -> None:
    """Reject automatic re-linking by email to local-password or differently-bound accounts."""
    if row["disabled_at"] is not None:
        raise PermissionError(f"Principal '{row['slug']}' is disabled")
    existing_provider = row.get("external_provider")
    existing_subject = row.get("external_subject")
    if existing_provider and existing_subject:
        if existing_provider != norm_provider or existing_subject != norm_subject:
            raise PermissionError(
                f"Email is already linked to a different external identity ({row['slug']})"
            )
    elif row.get("password_hash"):
        raise PermissionError(
            f"Cannot automatically link OIDC identity to local password account '{row['slug']}'"
        )


def _compute_oidc_role(
    row: dict[str, Any],
    norm_provider: str,
    norm_role: str,
    *,
    sync_admin_role: bool,
) -> str:
    """Bidirectionally sync admin role for OIDC-managed principals without touching local admins."""
    current_role = str(row["role"])
    if norm_role == "admin":
        return "admin"
    is_oidc_managed = (
        row.get("external_provider") == norm_provider
        and not row.get("password_hash")
    )
    if sync_admin_role and is_oidc_managed and current_role == "admin":
        return "agent"
    return current_role


class _BaseAuthStore(ABC):
    """Dialect-neutral auth/OAuth 2.1 store logic shared by SQLite and PostgreSQL backends."""

    _ph: str = "?"
    _unique_errors: tuple[type[BaseException], ...] = (Exception,)
    _use_device_precheck: bool = False

    @abstractmethod
    def _connect(self) -> AbstractContextManager[Any]:
        ...

    @abstractmethod
    def _get_principal_row(self, con: Any, slug_or_id: str) -> Any | None:
        ...

    @abstractmethod
    def health_ping(self) -> bool:
        ...

    @abstractmethod
    def integrity_check(self) -> bool:
        ...

    def _for_update(self, alias: str = "") -> str:
        return ""

    def _begin_write_tx(self, con: Any) -> None:
        return None

    def _lock_family_in_tx(self, con: Any, row: Any) -> Any:
        return row

    @abstractmethod
    def _revoke_family_in_tx(self, con: Any, family_id: str, now: str) -> None:
        ...

    def _device_code_precheck(
        self,
        device_hash: str,
        clean_client_id: str,
        now_dt: datetime,
    ) -> dict[str, Any] | None:
        p = self._ph
        with self._connect() as con:
            pre = con.execute(
                f"""
                SELECT client_id, status, expires_at, redeemed_at, interval_seconds, last_polled_at
                FROM oauth_device_codes
                WHERE device_code_hash = {p}
                """,
                (device_hash,),
            ).fetchone()
        if pre is None or pre["client_id"] != clean_client_id or pre["redeemed_at"] is not None:
            return {"error": "invalid_grant"}
        if is_expired(pre["expires_at"], now=now_dt):
            return {"error": "expired_token"}
        if pre["status"] == "pending" and _is_poll_too_fast(pre["last_polled_at"], pre["interval_seconds"], now_dt):
            return {"error": "slow_down"}
        return None

    def create_principal(
        self,
        slug: str,
        display_name: str = "",
        role: str = "agent",
    ) -> dict[str, Any]:
        p = self._ph
        norm_slug = normalize_principal_slug(slug)
        norm_name = (display_name or "").strip() or norm_slug
        norm_role = _normalize_role(role)
        pid = uuid.uuid4().hex
        now = utc_now_iso()
        try:
            with self._connect() as con:
                con.execute(
                    f"""
                    INSERT INTO principals
                        (id, slug, display_name, role, session_version, created_at, disabled_at)
                    VALUES ({p}, {p}, {p}, {p}, 1, {p}, NULL)
                    """,
                    (pid, norm_slug, norm_name, norm_role, now),
                )
        except self._unique_errors as exc:
            raise ValueError(f"Principal with slug '{norm_slug}' already exists") from exc
        audit_event("auth.principal_created", actor=norm_slug, detail={"role": norm_role, "principal_id": pid})
        return {
            "id": pid,
            "slug": norm_slug,
            "display_name": norm_name,
            "role": norm_role,
            "session_version": 1,
            "created_at": now,
            "disabled_at": None,
        }

    def get_principal_by_slug(self, slug: str) -> dict[str, Any] | None:
        p = self._ph
        norm_slug = (slug or "").strip().lower()
        if not norm_slug:
            return None
        with self._connect() as con:
            row = con.execute(f"SELECT * FROM principals WHERE slug = {p}", (norm_slug,)).fetchone()
            return _principal_dict(dict(row)) if row is not None else None

    def list_principals(self, *, include_disabled: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM principals"
        if not include_disabled:
            query += " WHERE disabled_at IS NULL"
        query += " ORDER BY created_at ASC, slug ASC"
        with self._connect() as con:
            return [_principal_dict(dict(r)) for r in con.execute(query).fetchall()]

    def disable_principal(self, slug_or_id: str) -> dict[str, Any]:
        p = self._ph
        now = utc_now_iso()
        with self._connect() as con:
            row = self._get_principal_row(con, slug_or_id)
            if row is None:
                raise KeyError(f"Principal not found: {slug_or_id}")
            disabled_at = row["disabled_at"] or now
            con.execute(
                f"UPDATE principals SET disabled_at = {p}, session_version = session_version + 1 WHERE id = {p}",
                (disabled_at, row["id"]),
            )
            updated = con.execute(f"SELECT * FROM principals WHERE id = {p}", (row["id"],)).fetchone()
            assert updated is not None
            result = _principal_dict(dict(updated))
        audit_event("auth.principal_disabled", actor=result["slug"], detail={"principal_id": result["id"]})
        return result

    def create_token(
        self,
        principal_slug_or_id: str,
        label: str,
        scopes: Iterable[str] = ("read", "write"),
        *,
        expires_at: str | None = None,
        ttl_seconds: int | None = None,
        family_id: str | None = None,
    ) -> dict[str, Any]:
        p = self._ph
        clean_label = _normalize_label(label)
        norm_scopes = sorted(normalize_scopes(scopes))
        expiry = _resolve_expiry(expires_at, ttl_seconds)
        plaintext, token_hash = generate_token()
        token_id = uuid.uuid4().hex
        now = utc_now_iso()
        scopes_json = json.dumps(norm_scopes)

        with self._connect() as con:
            principal = self._get_principal_row(con, principal_slug_or_id)
            if principal is None:
                raise KeyError(f"Principal not found: {principal_slug_or_id}")
            if principal["disabled_at"] is not None:
                raise ValueError(f"Principal '{principal['slug']}' is disabled")
            con.execute(
                f"""
                INSERT INTO api_tokens
                    (id, principal_id, label, token_hash, scopes, family_id, expires_at, revoked_at, last_used_at, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, NULL, NULL, {p})
                """,
                (token_id, principal["id"], clean_label, token_hash, scopes_json, family_id, expiry, now),
            )
            principal_id = str(principal["id"])
            principal_slug = str(principal["slug"])

        audit_event(
            "auth.token_created",
            actor=principal_slug,
            detail={"token_id": token_id, "label": clean_label, "scopes": norm_scopes, "family_id": family_id},
        )
        return {
            "id": token_id,
            "principal_id": principal_id,
            "principal_slug": principal_slug,
            "label": clean_label,
            "scopes": norm_scopes,
            "family_id": family_id,
            "expires_at": expiry,
            "revoked_at": None,
            "last_used_at": None,
            "created_at": now,
            "token": plaintext,
        }

    def list_tokens(
        self,
        principal_slug_or_id: str | None = None,
        *,
        include_revoked: bool = True,
        include_expired: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        p = self._ph
        clauses: list[str] = []
        params: list[Any] = []
        lim, off = _clamp_limit_offset(limit, offset)
        now_iso = utc_now_iso()
        with self._connect() as con:
            if principal_slug_or_id is not None:
                principal = self._get_principal_row(con, principal_slug_or_id)
                if principal is None:
                    raise KeyError(f"Principal not found: {principal_slug_or_id}")
                clauses.append(f"t.principal_id = {p}")
                params.append(principal["id"])
            if not include_revoked:
                clauses.append("t.revoked_at IS NULL")
            if not include_expired:
                clauses.append(f"(t.expires_at IS NULL OR t.expires_at > {p})")
                params.append(now_iso)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = con.execute(
                f"""
                SELECT
                    t.id, t.principal_id, p.slug AS principal_slug,
                    t.label, t.scopes, t.family_id, t.expires_at, t.revoked_at, t.last_used_at, t.created_at
                FROM api_tokens t
                JOIN principals p ON p.id = t.principal_id
                {where}
                ORDER BY t.created_at DESC, t.id ASC
                LIMIT {p} OFFSET {p}
                """,
                [*params, lim, off],
            ).fetchall()
            return [_token_public_dict(dict(r)) for r in rows]

    def revoke_token(self, token_id: str, *, principal_id: str | None = None) -> dict[str, Any]:
        p = self._ph
        key = (token_id or "").strip()
        if not key:
            raise KeyError("Token ID must not be empty")
        now = utc_now_iso()
        with self._connect() as con:
            rows = con.execute(
                f"""
                SELECT
                    t.id, t.principal_id, p.slug AS principal_slug,
                    t.label, t.scopes, t.family_id, t.expires_at, t.revoked_at, t.last_used_at, t.created_at
                FROM api_tokens t
                JOIN principals p ON p.id = t.principal_id
                WHERE t.id = {p}
                """,
                (key,),
            ).fetchall()
            if not rows:
                safe_prefix = key.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                rows = con.execute(
                    f"""
                    SELECT
                        t.id, t.principal_id, p.slug AS principal_slug,
                        t.label, t.scopes, t.family_id, t.expires_at, t.revoked_at, t.last_used_at, t.created_at
                    FROM api_tokens t
                    JOIN principals p ON p.id = t.principal_id
                    WHERE t.id LIKE {p} ESCAPE '\\'
                    """,
                    (f"{safe_prefix}%",),
                ).fetchall()
            if not rows:
                raise KeyError(f"Token not found: {key}")
            if len(rows) > 1:
                raise ValueError(f"Ambiguous token prefix '{key}' ({len(rows)} matches)")
            row = dict(rows[0])
            if principal_id is not None and str(row["principal_id"]) != principal_id:
                raise PermissionError("Cannot revoke another user's token")
            revoked_at = row["revoked_at"] or now
            con.execute(
                f"UPDATE api_tokens SET revoked_at = {p} WHERE id = {p}",
                (revoked_at, row["id"]),
            )
            row["revoked_at"] = revoked_at
            result = _token_public_dict(row)
        audit_event("auth.token_revoked", actor=result["principal_slug"], detail={"token_id": result["id"]})
        return result

    def authenticate_token(self, plaintext: str) -> AuthContext | None:
        p = self._ph
        if not plaintext:
            return None
        token_hash = hash_token(plaintext)
        now_dt = datetime.now(UTC)
        now = format_iso_utc(now_dt)
        throttle_cutoff = format_iso_utc(now_dt - timedelta(seconds=_LAST_USED_THROTTLE_SECONDS))
        with self._connect() as con:
            row = con.execute(
                f"""
                SELECT
                    t.id AS token_id,
                    t.label AS token_label,
                    t.scopes,
                    t.expires_at,
                    t.revoked_at,
                    t.last_used_at,
                    p.id AS principal_id,
                    p.slug AS principal_slug,
                    p.role AS principal_role,
                    p.disabled_at AS principal_disabled_at
                FROM api_tokens t
                JOIN principals p ON p.id = t.principal_id
                WHERE t.token_hash = {p}
                """,
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            if row["revoked_at"] is not None:
                return None
            if row["principal_disabled_at"] is not None:
                return None
            if is_expired(row["expires_at"], now=now_dt):
                return None
            last_used = row["last_used_at"]
            if last_used is None or str(last_used) < throttle_cutoff:
                con.execute(
                    f"""
                    UPDATE api_tokens
                    SET last_used_at = {p}
                    WHERE id = {p} AND (last_used_at IS NULL OR last_used_at < {p})
                    """,
                    (now, row["token_id"], throttle_cutoff),
                )
        scopes = frozenset(_decode_scopes(row["scopes"]))
        return AuthContext(
            principal_id=str(row["principal_id"]),
            principal_slug=str(row["principal_slug"]),
            role=str(row["principal_role"]),
            token_id=str(row["token_id"]),
            token_label=str(row["token_label"]),
            scopes=scopes,
            is_static_token=False,
        )

    def create_pairing_code(
        self,
        principal_slug_or_id: str,
        label: str,
        scopes: Iterable[str] = ("read", "write"),
        *,
        ttl_seconds: int = 600,
    ) -> dict[str, Any]:
        p = self._ph
        clean_label = _normalize_label(label)
        norm_scopes = sorted(normalize_scopes(scopes))
        display_code, code_hash, expires_at = generate_pairing_code(ttl_seconds=ttl_seconds)
        now = utc_now_iso()
        scopes_json = json.dumps(norm_scopes)

        with self._connect() as con:
            principal = self._get_principal_row(con, principal_slug_or_id)
            if principal is None:
                raise KeyError(f"Principal not found: {principal_slug_or_id}")
            if principal["disabled_at"] is not None:
                raise ValueError(f"Principal '{principal['slug']}' is disabled")
            con.execute(
                f"""
                INSERT INTO pairing_codes
                    (code_hash, principal_id, label, scopes, expires_at, redeemed_at, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, NULL, {p})
                """,
                (code_hash, principal["id"], clean_label, scopes_json, expires_at, now),
            )
            principal_id = str(principal["id"])
            principal_slug = str(principal["slug"])

        audit_event(
            "auth.pairing_code_created",
            actor=principal_slug,
            detail={"label": clean_label, "scopes": norm_scopes},
        )
        return {
            "code": display_code,
            "principal_id": principal_id,
            "principal_slug": principal_slug,
            "label": clean_label,
            "scopes": norm_scopes,
            "expires_at": expires_at,
            "created_at": now,
        }

    def redeem_pairing_code(self, code: str, *, label: str | None = None) -> dict[str, Any]:
        p = self._ph
        normalized = normalize_pairing_code(code)
        if not normalized:
            raise ValueError("Invalid pairing code")
        code_hash = hash_token(normalized)
        now = utc_now_iso()
        plaintext, token_hash = generate_token()
        token_id = uuid.uuid4().hex

        with self._connect() as con:
            self._begin_write_tx(con)
            row = con.execute(
                f"""
                SELECT
                    c.code_hash, c.principal_id, c.label, c.scopes, c.expires_at, c.redeemed_at,
                    p.slug AS principal_slug, p.disabled_at AS principal_disabled_at
                FROM pairing_codes c
                JOIN principals p ON p.id = c.principal_id
                WHERE c.code_hash = {p}{self._for_update("c")}
                """,
                (code_hash,),
            ).fetchone()
            if row is None:
                raise ValueError("Invalid pairing code")
            if row["redeemed_at"] is not None:
                raise ValueError("Pairing code has already been redeemed")
            if row["principal_disabled_at"] is not None:
                raise ValueError("Principal is disabled")
            if is_expired(row["expires_at"]):
                raise ValueError("Pairing code has expired")

            cur = con.execute(
                f"UPDATE pairing_codes SET redeemed_at = {p} WHERE code_hash = {p} AND redeemed_at IS NULL",
                (now, code_hash),
            )
            if cur.rowcount != 1:
                raise ValueError("Pairing code has already been redeemed")

            final_label = _normalize_label(label) if label else str(row["label"])
            scopes_json = str(row["scopes"])
            con.execute(
                f"""
                INSERT INTO api_tokens
                    (id, principal_id, label, token_hash, scopes, family_id, expires_at, revoked_at, last_used_at, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, NULL, NULL, NULL, NULL, {p})
                """,
                (token_id, row["principal_id"], final_label, token_hash, scopes_json, now),
            )
            principal_id = str(row["principal_id"])
            principal_slug = str(row["principal_slug"])

        audit_event(
            "auth.pairing_code_redeemed",
            actor=principal_slug,
            detail={"token_id": token_id, "label": final_label},
        )
        return {
            "id": token_id,
            "principal_id": principal_id,
            "principal_slug": principal_slug,
            "label": final_label,
            "scopes": _decode_scopes(scopes_json),
            "family_id": None,
            "expires_at": None,
            "revoked_at": None,
            "last_used_at": None,
            "created_at": now,
            "token": plaintext,
        }

    def get_principal_by_id(self, principal_id: str) -> dict[str, Any] | None:
        p = self._ph
        key = (principal_id or "").strip()
        if not key:
            return None
        with self._connect() as con:
            row = con.execute(f"SELECT * FROM principals WHERE id = {p}", (key,)).fetchone()
            return _principal_dict(dict(row)) if row is not None else None

    def set_principal_password(self, principal_slug_or_id: str, password_hash: str) -> dict[str, Any]:
        p = self._ph
        with self._connect() as con:
            row = self._get_principal_row(con, principal_slug_or_id)
            if row is None:
                raise KeyError(f"Principal not found: {principal_slug_or_id}")
            con.execute(
                f"UPDATE principals SET password_hash = {p}, session_version = session_version + 1 WHERE id = {p}",
                (password_hash, row["id"]),
            )
            updated = con.execute(f"SELECT * FROM principals WHERE id = {p}", (row["id"],)).fetchone()
            assert updated is not None
            result = _principal_dict(dict(updated))
        audit_event("auth.password_updated", actor=result["slug"])
        return result

    def authenticate_password(self, slug: str, password: str) -> dict[str, Any] | None:
        p = self._ph
        norm_slug = (slug or "").strip().lower()
        if not norm_slug or not password:
            return None
        with self._connect() as con:
            row = con.execute(f"SELECT * FROM principals WHERE slug = {p}", (norm_slug,)).fetchone()
        if row is None or row["disabled_at"] is not None or not row["password_hash"]:
            verify_password(password, _DUMMY_SCRYPT_HASH)
            return None
        if not verify_password(password, str(row["password_hash"])):
            return None
        return _principal_dict(dict(row))

    def upsert_oidc_principal(
        self,
        provider: str,
        subject: str,
        email: str,
        display_name: str,
        *,
        auto_provision: bool = True,
        default_role: str = "agent",
        sync_admin_role: bool = True,
    ) -> dict[str, Any]:
        p = self._ph
        norm_provider = (provider or "").strip().lower()
        norm_subject = (subject or "").strip()
        norm_email = (email or "").strip().lower()
        norm_name = (display_name or "").strip() or norm_email
        norm_role = _normalize_role(default_role)
        if not norm_provider or not norm_subject or not norm_email:
            raise ValueError("provider, subject, and email are required")
        now = utc_now_iso()
        with self._connect() as con:
            self._begin_write_tx(con)
            row = con.execute(
                f"SELECT * FROM principals WHERE external_provider = {p} AND external_subject = {p}{self._for_update()}",
                (norm_provider, norm_subject),
            ).fetchone()
            if row is None:
                row = con.execute(
                    f"SELECT * FROM principals WHERE LOWER(email) = {p}{self._for_update()}", (norm_email,)
                ).fetchone()
            if row is not None:
                row_d = dict(row)
                try:
                    _check_oidc_link_allowed(row_d, norm_provider, norm_subject)
                except PermissionError:
                    audit_event(
                        "auth.oidc_link_rejected",
                        outcome="denied",
                        actor=row_d["slug"],
                        detail={"provider": norm_provider, "email": norm_email},
                    )
                    raise
                new_role = _compute_oidc_role(
                    row_d, norm_provider, norm_role, sync_admin_role=sync_admin_role
                )
                prev_role = str(row_d["role"])
                demoted = prev_role == "admin" and new_role != "admin"
                con.execute(
                    f"""
                    UPDATE principals
                    SET email = {p}, external_provider = {p}, external_subject = {p}, display_name = {p}, role = {p},
                        session_version = session_version + {p}
                    WHERE id = {p}
                    """,
                    (
                        norm_email,
                        norm_provider,
                        norm_subject,
                        norm_name or row_d["display_name"],
                        new_role,
                        1 if demoted else 0,
                        row_d["id"],
                    ),
                )
                if demoted:
                    con.execute(
                        f"UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, {p}) WHERE principal_id = {p} AND scopes LIKE {p}",
                        (now, row_d["id"], "%admin%"),
                    )
                    con.execute(
                        f"UPDATE oauth_refresh_tokens SET revoked_at = COALESCE(revoked_at, {p}) WHERE principal_id = {p} AND scopes LIKE {p}",
                        (now, row_d["id"], "%admin%"),
                    )
                updated = con.execute(f"SELECT * FROM principals WHERE id = {p}", (row_d["id"],)).fetchone()
                assert updated is not None
                result = _principal_dict(dict(updated))
            else:
                if not auto_provision:
                    audit_event(
                        "auth.oidc_provision_denied",
                        outcome="denied",
                        detail={"provider": norm_provider, "email": norm_email},
                    )
                    raise PermissionError(f"No principal provisioned for '{norm_email}'")

                base_slug = derive_slug_from_email(norm_email)
                slug = base_slug
                suffix = 1
                while con.execute(f"SELECT 1 FROM principals WHERE slug = {p}", (slug,)).fetchone():
                    suffix += 1
                    slug = f"{base_slug[:40]}-{suffix}"
                pid = uuid.uuid4().hex
                con.execute(
                    f"""
                    INSERT INTO principals
                        (id, slug, display_name, role, email, external_provider, external_subject, session_version, created_at, disabled_at)
                    VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, 1, {p}, NULL)
                    """,
                    (pid, slug, norm_name, norm_role, norm_email, norm_provider, norm_subject, now),
                )
                created = con.execute(f"SELECT * FROM principals WHERE id = {p}", (pid,)).fetchone()
                assert created is not None
                result = _principal_dict(dict(created))
                prev_role = ""
        audit_event(
            "auth.oidc_upserted",
            actor=result["slug"],
            detail={"provider": norm_provider, "role": result["role"], "prev_role": prev_role or None},
        )
        return result

    def register_oauth_client(
        self,
        client_name: str,
        redirect_uris: list[str],
        grant_types: list[str] | None = None,
        token_endpoint_auth_method: str = "none",
    ) -> dict[str, Any]:
        p = self._ph
        if not isinstance(redirect_uris, list) or not redirect_uris:
            raise ValueError("redirect_uris must be a non-empty list")
        validated_uris = [validate_redirect_uri(str(u)) for u in redirect_uris]
        grants = [str(g).strip() for g in (grant_types or ["authorization_code", "refresh_token"]) if str(g).strip()]
        if not grants or any(g not in _ALLOWED_OAUTH_GRANTS for g in grants):
            raise ValueError(f"Unsupported grant_types: {grants}")
        auth_method = (token_endpoint_auth_method or "none").strip()
        if auth_method not in ("none", "client_secret_post"):
            raise ValueError(f"Unsupported token_endpoint_auth_method: {auth_method}")
        name = (client_name or "").strip()[:128] or "MCP Client"
        client_id = f"avmc_{uuid.uuid4().hex}"
        client_secret: str | None = None
        secret_hash: str | None = None
        if auth_method == "client_secret_post":
            client_secret, secret_hash = generate_token(prefix="avms_")
        now = utc_now_iso()
        with self._connect() as con:
            con.execute(
                f"""
                INSERT INTO oauth_clients
                    (client_id, client_secret_hash, client_name, redirect_uris, grant_types, token_endpoint_auth_method, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p})
                """,
                (
                    client_id,
                    secret_hash,
                    name,
                    json.dumps(validated_uris),
                    json.dumps(grants),
                    auth_method,
                    now,
                ),
            )
        audit_event(
            "oauth.client_registered",
            detail={"client_id": client_id, "client_name": name, "auth_method": auth_method, "grant_types": grants},
        )
        out: dict[str, Any] = {
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": validated_uris,
            "grant_types": grants,
            "token_endpoint_auth_method": auth_method,
            "client_id_issued_at": int(datetime.now(UTC).timestamp()),
        }
        if client_secret is not None:
            out["client_secret"] = client_secret
        return out

    def get_oauth_client(self, client_id: str) -> dict[str, Any] | None:
        p = self._ph
        key = (client_id or "").strip()
        if not key:
            return None
        with self._connect() as con:
            row = con.execute(f"SELECT * FROM oauth_clients WHERE client_id = {p}", (key,)).fetchone()
            return _client_dict(dict(row)) if row is not None else None

    def verify_oauth_client_secret(self, client_id: str, client_secret: str | None) -> bool:
        client = self.get_oauth_client(client_id)
        ok = _verify_client_secret_row(client, client_secret)
        if not ok:
            audit_event("oauth.client_auth_failed", outcome="denied", detail={"client_id": client_id})
        return ok

    def create_authorization_code(
        self,
        client_id: str,
        principal_id: str,
        redirect_uri: str,
        scopes: Iterable[str],
        code_challenge: str,
        *,
        resource: str | None = None,
        ttl_seconds: int = 120,
    ) -> str:
        p = self._ph
        norm_scopes = sorted(normalize_scopes(scopes))
        code, code_hash = generate_token(prefix="avmc_")
        expires_at = format_iso_utc(datetime.now(UTC) + timedelta(seconds=max(30, int(ttl_seconds))))
        now = utc_now_iso()
        with self._connect() as con:
            con.execute(
                f"""
                INSERT INTO oauth_codes
                    (code_hash, client_id, principal_id, redirect_uri, scopes, code_challenge, code_challenge_method, resource, expires_at, used_at, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, {p}, 'S256', {p}, {p}, NULL, {p})
                """,
                (
                    code_hash,
                    client_id,
                    principal_id,
                    redirect_uri,
                    json.dumps(norm_scopes),
                    code_challenge,
                    resource,
                    expires_at,
                    now,
                ),
            )
        audit_event(
            "oauth.code_issued",
            actor=principal_id,
            detail={"client_id": client_id, "scopes": norm_scopes},
        )
        return code

    def exchange_authorization_code(
        self,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
        *,
        access_ttl_seconds: int = 3600,
        refresh_ttl_seconds: int = 30 * 24 * 3600,
        label: str | None = None,
    ) -> dict[str, Any]:
        """Atomically redeem an authorization code and issue refresh + access tokens in one txn."""
        p = self._ph
        if not code:
            raise ValueError("Missing authorization code")
        if not client_id:
            raise ValueError("Missing client_id")
        code_hash = hash_token(code)
        now_dt = datetime.now(UTC)
        now = format_iso_utc(now_dt)
        access_plain, access_hash = generate_token()
        access_id = uuid.uuid4().hex
        access_expiry = format_iso_utc(now_dt + timedelta(seconds=max(60, int(access_ttl_seconds))))
        refresh_plain, refresh_hash = generate_token(prefix="avmr_")
        refresh_id = uuid.uuid4().hex
        refresh_expiry = format_iso_utc(now_dt + timedelta(seconds=max(60, int(refresh_ttl_seconds))))
        family_id = uuid.uuid4().hex

        with self._connect() as con:
            self._begin_write_tx(con)
            row = con.execute(
                f"""
                SELECT c.*, p.slug AS principal_slug, p.role AS principal_role, p.disabled_at AS principal_disabled_at,
                       oc.client_name AS oauth_client_name, oc.grant_types AS oauth_grant_types
                FROM oauth_codes c
                JOIN principals p ON p.id = c.principal_id
                LEFT JOIN oauth_clients oc ON oc.client_id = c.client_id
                WHERE c.code_hash = {p}{self._for_update("c")}
                """,
                (code_hash,),
            ).fetchone()
            if row is None:
                raise ValueError("Invalid authorization code")
            if row["used_at"] is not None:
                raise ValueError("Authorization code already used")
            if row["client_id"] != client_id:
                raise ValueError("Authorization code client mismatch")
            if row["oauth_grant_types"] and "authorization_code" not in _decode_str_list(str(row["oauth_grant_types"])):
                raise PermissionError("Client is not authorized for authorization_code grant")
            if row["redirect_uri"] != redirect_uri:
                raise ValueError("Authorization code redirect_uri mismatch")
            if row["principal_disabled_at"] is not None:
                raise PermissionError("Principal is disabled")
            if is_expired(row["expires_at"], now=now_dt):
                raise ValueError("Authorization code expired")
            if not verify_pkce_s256(code_verifier, str(row["code_challenge"])):
                raise ValueError("Invalid PKCE code_verifier")
            cur = con.execute(
                f"UPDATE oauth_codes SET used_at = {p} WHERE code_hash = {p} AND used_at IS NULL",
                (now, code_hash),
            )
            if cur.rowcount != 1:
                raise ValueError("Authorization code already used")

            scopes_list = _decode_scopes(str(row["scopes"]))
            if "admin" in scopes_list and str(row["principal_role"]) != "admin":
                raise PermissionError("Principal is not authorized for 'admin' scope")
            scopes_json = json.dumps(scopes_list)
            tok_label = _normalize_label(label or str(row["oauth_client_name"] or client_id))

            con.execute(
                f"""
                INSERT INTO api_tokens
                    (id, principal_id, label, token_hash, scopes, family_id, expires_at, revoked_at, last_used_at, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, NULL, NULL, {p})
                """,
                (access_id, row["principal_id"], tok_label, access_hash, scopes_json, family_id, access_expiry, now),
            )
            con.execute(
                f"""
                INSERT INTO oauth_refresh_tokens
                    (id, family_id, client_id, principal_id, label, token_hash, scopes, expires_at, revoked_at, last_used_at, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, NULL, NULL, {p})
                """,
                (refresh_id, family_id, client_id, row["principal_id"], tok_label, refresh_hash, scopes_json, refresh_expiry, now),
            )
            principal_slug = str(row["principal_slug"])
            principal_id = str(row["principal_id"])
            principal_role = str(row["principal_role"])

        audit_event(
            "oauth.code_exchanged",
            actor=principal_slug,
            detail={"client_id": client_id, "family_id": family_id, "scopes": scopes_list},
        )
        return {
            "principal_id": principal_id,
            "principal_slug": principal_slug,
            "role": principal_role,
            "client_id": client_id,
            "family_id": family_id,
            "scopes": scopes_list,
            "access_token": access_plain,
            "access_token_id": access_id,
            "expires_in": max(60, int(access_ttl_seconds)),
            "refresh_token": refresh_plain,
            "refresh_token_id": refresh_id,
        }

    def create_refresh_token(
        self,
        client_id: str,
        principal_id: str,
        label: str,
        scopes: Iterable[str],
        *,
        ttl_seconds: int = 30 * 24 * 3600,
        family_id: str | None = None,
    ) -> dict[str, Any]:
        p = self._ph
        clean_label = _normalize_label(label)
        norm_scopes = sorted(normalize_scopes(scopes))
        plaintext, token_hash = generate_token(prefix="avmr_")
        tid = uuid.uuid4().hex
        fam = family_id or uuid.uuid4().hex
        now = utc_now_iso()
        expiry = format_iso_utc(datetime.now(UTC) + timedelta(seconds=max(60, int(ttl_seconds))))
        with self._connect() as con:
            con.execute(
                f"""
                INSERT INTO oauth_refresh_tokens
                    (id, family_id, client_id, principal_id, label, token_hash, scopes, expires_at, revoked_at, last_used_at, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, NULL, NULL, {p})
                """,
                (tid, fam, client_id, principal_id, clean_label, token_hash, json.dumps(norm_scopes), expiry, now),
            )
        return {
            "id": tid,
            "family_id": fam,
            "client_id": client_id,
            "principal_id": principal_id,
            "label": clean_label,
            "scopes": norm_scopes,
            "expires_at": expiry,
            "refresh_token": plaintext,
        }

    def rotate_refresh_token(
        self,
        refresh_token: str,
        client_id: str | None = None,
        *,
        ttl_seconds: int = 30 * 24 * 3600,
    ) -> dict[str, Any]:
        p = self._ph
        if not refresh_token:
            raise ValueError("Missing refresh_token")
        clean_client_id = (client_id or "").strip()
        if not clean_client_id:
            raise ValueError("Missing client_id")
        token_hash = hash_token(refresh_token)
        now_dt = datetime.now(UTC)
        now = format_iso_utc(now_dt)
        new_plain, new_hash = generate_token(prefix="avmr_")
        new_id = uuid.uuid4().hex
        new_expiry = format_iso_utc(now_dt + timedelta(seconds=max(60, int(ttl_seconds))))
        reuse_actor: str | None = None
        reuse_family: str | None = None
        with self._connect() as con:
            self._begin_write_tx(con)
            row = con.execute(
                f"""
                SELECT r.*, p.slug AS principal_slug, p.role AS principal_role, p.disabled_at AS principal_disabled_at,
                       oc.grant_types AS oauth_grant_types
                FROM oauth_refresh_tokens r
                JOIN principals p ON p.id = r.principal_id
                LEFT JOIN oauth_clients oc ON oc.client_id = r.client_id
                WHERE r.token_hash = {p}{self._for_update("r")}
                """,
                (token_hash,),
            ).fetchone()
            if row is None:
                raise ValueError("Invalid refresh token")
            row = self._lock_family_in_tx(con, row)
            if row["client_id"] != clean_client_id:
                raise ValueError("Refresh token client mismatch")
            if row["oauth_grant_types"] and "refresh_token" not in _decode_str_list(str(row["oauth_grant_types"])):
                raise PermissionError("Client is not authorized for refresh_token grant")
            if row["revoked_at"] is not None:
                self._revoke_family_in_tx(con, str(row["family_id"]), now)
                reuse_actor = str(row["principal_slug"])
                reuse_family = str(row["family_id"])
            elif row["principal_disabled_at"] is not None:
                raise PermissionError("Principal is disabled")
            elif is_expired(row["expires_at"], now=now_dt):
                raise ValueError("Refresh token expired")
            else:
                con.execute(
                    f"UPDATE oauth_refresh_tokens SET revoked_at = {p}, last_used_at = {p} WHERE id = {p}",
                    (now, now, row["id"]),
                )
                con.execute(
                    f"""
                    INSERT INTO oauth_refresh_tokens
                        (id, family_id, client_id, principal_id, label, token_hash, scopes, expires_at, revoked_at, last_used_at, created_at)
                    VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, NULL, {p}, {p})
                    """,
                    (
                        new_id,
                        row["family_id"],
                        row["client_id"],
                        row["principal_id"],
                        row["label"],
                        new_hash,
                        row["scopes"],
                        new_expiry,
                        now,
                        now,
                    ),
                )
                result = {
                    "id": new_id,
                    "family_id": str(row["family_id"]),
                    "client_id": str(row["client_id"]),
                    "principal_id": str(row["principal_id"]),
                    "principal_slug": str(row["principal_slug"]),
                    "role": str(row["principal_role"]),
                    "label": str(row["label"]),
                    "scopes": _decode_scopes(str(row["scopes"])),
                    "expires_at": new_expiry,
                    "refresh_token": new_plain,
                }
        if reuse_family is not None:
            audit_event(
                "oauth.refresh_reuse",
                outcome="reuse_detected",
                actor=reuse_actor,
                detail={"client_id": clean_client_id, "family_id": reuse_family},
            )
            raise PermissionError("Refresh token reuse detected; session family revoked")
        return result

    def rotate_refresh_and_issue_access(
        self,
        refresh_token: str,
        client_id: str,
        *,
        access_ttl_seconds: int = 3600,
        refresh_ttl_seconds: int = 30 * 24 * 3600,
    ) -> dict[str, Any]:
        """Atomically rotate a refresh token and issue a family-bound access token in one txn."""
        p = self._ph
        if not refresh_token:
            raise ValueError("Missing refresh_token")
        clean_client_id = (client_id or "").strip()
        if not clean_client_id:
            raise ValueError("Missing client_id")
        token_hash = hash_token(refresh_token)
        now_dt = datetime.now(UTC)
        now = format_iso_utc(now_dt)
        new_plain, new_hash = generate_token(prefix="avmr_")
        new_id = uuid.uuid4().hex
        new_expiry = format_iso_utc(now_dt + timedelta(seconds=max(60, int(refresh_ttl_seconds))))
        access_plain, access_hash = generate_token()
        access_id = uuid.uuid4().hex
        access_expiry = format_iso_utc(now_dt + timedelta(seconds=max(60, int(access_ttl_seconds))))
        reuse_actor: str | None = None
        reuse_family: str | None = None

        with self._connect() as con:
            self._begin_write_tx(con)
            row = con.execute(
                f"""
                SELECT r.*, p.slug AS principal_slug, p.role AS principal_role, p.disabled_at AS principal_disabled_at,
                       oc.grant_types AS oauth_grant_types
                FROM oauth_refresh_tokens r
                JOIN principals p ON p.id = r.principal_id
                LEFT JOIN oauth_clients oc ON oc.client_id = r.client_id
                WHERE r.token_hash = {p}{self._for_update("r")}
                """,
                (token_hash,),
            ).fetchone()
            if row is None:
                raise ValueError("Invalid refresh token")
            row = self._lock_family_in_tx(con, row)
            if row["client_id"] != clean_client_id:
                raise ValueError("Refresh token client mismatch")
            if row["oauth_grant_types"] and "refresh_token" not in _decode_str_list(str(row["oauth_grant_types"])):
                raise PermissionError("Client is not authorized for refresh_token grant")
            if row["revoked_at"] is not None:
                self._revoke_family_in_tx(con, str(row["family_id"]), now)
                reuse_actor = str(row["principal_slug"])
                reuse_family = str(row["family_id"])
            elif row["principal_disabled_at"] is not None:
                raise PermissionError("Principal is disabled")
            elif is_expired(row["expires_at"], now=now_dt):
                raise ValueError("Refresh token expired")
            else:
                scopes_list = _decode_scopes(str(row["scopes"]))
                if "admin" in scopes_list and str(row["principal_role"]) != "admin":
                    raise PermissionError("Principal is not authorized for 'admin' scope")
                con.execute(
                    f"UPDATE oauth_refresh_tokens SET revoked_at = {p}, last_used_at = {p} WHERE id = {p}",
                    (now, now, row["id"]),
                )
                con.execute(
                    f"""
                    INSERT INTO oauth_refresh_tokens
                        (id, family_id, client_id, principal_id, label, token_hash, scopes, expires_at, revoked_at, last_used_at, created_at)
                    VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, NULL, {p}, {p})
                    """,
                    (
                        new_id,
                        row["family_id"],
                        row["client_id"],
                        row["principal_id"],
                        row["label"],
                        new_hash,
                        row["scopes"],
                        new_expiry,
                        now,
                        now,
                    ),
                )
                con.execute(
                    f"""
                    INSERT INTO api_tokens
                        (id, principal_id, label, token_hash, scopes, family_id, expires_at, revoked_at, last_used_at, created_at)
                    VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, NULL, NULL, {p})
                    """,
                    (
                        access_id,
                        row["principal_id"],
                        row["label"],
                        access_hash,
                        row["scopes"],
                        row["family_id"],
                        access_expiry,
                        now,
                    ),
                )
                result: dict[str, Any] = {
                    "id": new_id,
                    "family_id": str(row["family_id"]),
                    "client_id": str(row["client_id"]),
                    "principal_id": str(row["principal_id"]),
                    "principal_slug": str(row["principal_slug"]),
                    "role": str(row["principal_role"]),
                    "label": str(row["label"]),
                    "scopes": scopes_list,
                    "expires_at": new_expiry,
                    "refresh_token": new_plain,
                    "access_token": access_plain,
                    "access_token_id": access_id,
                    "expires_in": max(60, int(access_ttl_seconds)),
                }
        if reuse_family is not None:
            audit_event(
                "oauth.refresh_reuse",
                outcome="reuse_detected",
                actor=reuse_actor,
                detail={"client_id": clean_client_id, "family_id": reuse_family},
            )
            raise PermissionError("Refresh token reuse detected; session family revoked")
        audit_event(
            "oauth.refresh_rotated",
            actor=result["principal_slug"],
            detail={"client_id": clean_client_id, "family_id": result["family_id"]},
        )
        return result

    def list_refresh_tokens(
        self,
        principal_slug_or_id: str | None = None,
        *,
        include_revoked: bool = True,
        include_expired: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        p = self._ph
        clauses: list[str] = []
        params: list[Any] = []
        lim, off = _clamp_limit_offset(limit, offset)
        now_iso = utc_now_iso()
        with self._connect() as con:
            if principal_slug_or_id is not None:
                principal = self._get_principal_row(con, principal_slug_or_id)
                if principal is None:
                    raise KeyError(f"Principal not found: {principal_slug_or_id}")
                clauses.append(f"r.principal_id = {p}")
                params.append(principal["id"])
            if not include_revoked:
                clauses.append("r.revoked_at IS NULL")
            if not include_expired:
                clauses.append(f"r.expires_at > {p}")
                params.append(now_iso)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = con.execute(
                f"""
                SELECT r.*, p.slug AS principal_slug
                FROM oauth_refresh_tokens r
                JOIN principals p ON p.id = r.principal_id
                {where}
                ORDER BY r.created_at DESC, r.id ASC
                LIMIT {p} OFFSET {p}
                """,
                [*params, lim, off],
            ).fetchall()
            return [_refresh_public_dict(dict(r)) for r in rows]

    def revoke_refresh_token(self, token_id: str, *, principal_id: str | None = None) -> bool:
        p = self._ph
        now = utc_now_iso()
        with self._connect() as con:
            row = con.execute(
                f"SELECT id, family_id, principal_id FROM oauth_refresh_tokens WHERE id = {p}",
                ((token_id or "").strip(),),
            ).fetchone()
            if row is None:
                return False
            if principal_id is not None and row["principal_id"] != principal_id:
                return False
            self._revoke_family_in_tx(con, str(row["family_id"]), now)
            fam = str(row["family_id"])
            pid = str(row["principal_id"])
        audit_event("oauth.refresh_family_revoked", actor=pid, detail={"family_id": fam})
        return True

    def revoke_token_by_plaintext(self, plaintext: str) -> bool:
        p = self._ph
        if not plaintext:
            return False
        digest = hash_token(plaintext)
        now = utc_now_iso()
        revoked_fam: str | None = None
        revoked_access = False
        with self._connect() as con:
            c1 = con.execute(
                f"UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, {p}) WHERE token_hash = {p}",
                (now, digest),
            )
            revoked_access = c1.rowcount > 0
            row = con.execute(
                f"SELECT family_id FROM oauth_refresh_tokens WHERE token_hash = {p}",
                (digest,),
            ).fetchone()
            if row is not None:
                revoked_fam = str(row["family_id"])
                self._revoke_family_in_tx(con, revoked_fam, now)
        if revoked_fam is not None:
            audit_event("oauth.refresh_family_revoked", detail={"family_id": revoked_fam})
            return True
        if revoked_access:
            audit_event("oauth.access_token_revoked")
        return revoked_access

    def create_device_code(
        self,
        client_id: str,
        client_name: str,
        scopes: Iterable[str] = ("read", "write"),
        *,
        ttl_seconds: int = 600,
        interval_seconds: int = 5,
    ) -> dict[str, Any]:
        p = self._ph
        norm_scopes = sorted(normalize_scopes(scopes))
        device_code, device_hash = generate_token(prefix="avmd_")
        user_code, user_hash, expires_at = generate_pairing_code(ttl_seconds=ttl_seconds)
        now = utc_now_iso()
        clean_name = (client_name or "").strip()[:128] or "CLI Device"
        clean_client = (client_id or "agent-vault-device").strip()
        with self._connect() as con:
            con.execute(
                f"""
                INSERT INTO oauth_device_codes
                    (device_code_hash, user_code_hash, client_id, client_name, scopes, status, principal_id, expires_at, interval_seconds, last_polled_at, redeemed_at, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, 'pending', NULL, {p}, {p}, NULL, NULL, {p})
                """,
                (
                    device_hash,
                    user_hash,
                    clean_client,
                    clean_name,
                    json.dumps(norm_scopes),
                    expires_at,
                    max(1, int(interval_seconds)),
                    now,
                ),
            )
        audit_event(
            "oauth.device_code_created",
            detail={"client_id": clean_client, "client_name": clean_name, "scopes": norm_scopes},
        )
        return {
            "device_code": device_code,
            "user_code": user_code,
            "expires_in": int(ttl_seconds),
            "interval": max(1, int(interval_seconds)),
            "expires_at": expires_at,
            "scopes": norm_scopes,
        }

    def get_device_code_by_user_code(self, user_code: str) -> dict[str, Any] | None:
        p = self._ph
        norm = normalize_pairing_code(user_code)
        if not norm:
            return None
        user_hash = hash_token(norm)
        with self._connect() as con:
            row = con.execute(
                f"SELECT * FROM oauth_device_codes WHERE user_code_hash = {p}", (user_hash,)
            ).fetchone()
        if row is None:
            return None
        return {
            "client_id": row["client_id"],
            "client_name": row["client_name"],
            "scopes": _decode_scopes(row["scopes"]),
            "status": row["status"],
            "expires_at": row["expires_at"],
            "expired": is_expired(row["expires_at"]),
            "redeemed_at": row["redeemed_at"],
        }

    def decide_device_code(self, user_code: str, principal_id: str, *, approve: bool) -> dict[str, Any]:
        p = self._ph
        norm = normalize_pairing_code(user_code)
        if not norm:
            raise ValueError("Invalid device code")
        user_hash = hash_token(norm)
        with self._connect() as con:
            self._begin_write_tx(con)
            row = con.execute(
                f"SELECT * FROM oauth_device_codes WHERE user_code_hash = {p}{self._for_update()}",
                (user_hash,),
            ).fetchone()
            if row is None:
                raise ValueError("Invalid device code")
            if row["status"] != "pending":
                raise ValueError(f"Device code already {row['status']}")
            if is_expired(row["expires_at"]):
                raise ValueError("Device code has expired")
            new_status = "approved" if approve else "denied"
            con.execute(
                f"UPDATE oauth_device_codes SET status = {p}, principal_id = {p} WHERE user_code_hash = {p}",
                (new_status, principal_id if approve else None, user_hash),
            )
            result = {
                "status": new_status,
                "client_name": str(row["client_name"]),
                "scopes": _decode_scopes(str(row["scopes"])),
            }
        audit_event(
            "oauth.device_code_decided",
            actor=principal_id,
            detail={"status": result["status"], "client_name": result["client_name"], "scopes": result["scopes"]},
        )
        return result

    def poll_device_code(self, device_code: str, client_id: str | None = None) -> dict[str, Any]:
        p = self._ph
        clean_client_id = (client_id or "").strip()
        if not device_code or not clean_client_id:
            return {"error": "invalid_grant"}
        device_hash = hash_token(device_code)
        now_dt = datetime.now(UTC)
        now = format_iso_utc(now_dt)

        # Fast read-only pre-check for RFC 8628 slow_down (enabled on SQLite to avoid write locks).
        if self._use_device_precheck:
            pre_err = self._device_code_precheck(device_hash, clean_client_id, now_dt)
            if pre_err is not None:
                return pre_err

        with self._connect() as con:
            self._begin_write_tx(con)
            row = con.execute(
                f"""
                SELECT d.*, p.slug AS principal_slug, p.role AS principal_role, p.disabled_at AS principal_disabled_at
                FROM oauth_device_codes d
                LEFT JOIN principals p ON p.id = d.principal_id
                WHERE d.device_code_hash = {p}{self._for_update("d")}
                """,
                (device_hash,),
            ).fetchone()
            if row is None or row["client_id"] != clean_client_id or row["redeemed_at"] is not None:
                return {"error": "invalid_grant"}
            if is_expired(row["expires_at"], now=now_dt):
                return {"error": "expired_token"}
            if row["status"] == "pending":
                if _is_poll_too_fast(row["last_polled_at"], row["interval_seconds"], now_dt):
                    return {"error": "slow_down"}
                con.execute(
                    f"UPDATE oauth_device_codes SET last_polled_at = {p} WHERE device_code_hash = {p}",
                    (now, device_hash),
                )
                return {"error": "authorization_pending"}
            if row["status"] == "denied":
                return {"error": "access_denied"}
            if row["principal_disabled_at"] is not None or not row["principal_id"]:
                return {"error": "access_denied"}
            cur = con.execute(
                f"UPDATE oauth_device_codes SET redeemed_at = {p} WHERE device_code_hash = {p} AND redeemed_at IS NULL",
                (now, device_hash),
            )
            if cur.rowcount != 1:
                return {"error": "invalid_grant"}
            return {
                "status": "approved",
                "client_id": str(row["client_id"]),
                "client_name": str(row["client_name"]),
                "principal_id": str(row["principal_id"]),
                "principal_slug": str(row["principal_slug"]),
                "role": str(row["principal_role"]),
                "scopes": _decode_scopes(str(row["scopes"])),
            }

    def exchange_device_code(
        self,
        device_code: str,
        client_id: str,
        *,
        access_ttl_seconds: int = 3600,
        refresh_ttl_seconds: int = 30 * 24 * 3600,
    ) -> dict[str, Any]:
        """Atomically poll/redeem an approved device code and issue family-bound tokens."""
        p = self._ph
        clean_client_id = (client_id or "").strip()
        if not device_code or not clean_client_id:
            return {"error": "invalid_grant"}
        device_hash = hash_token(device_code)
        now_dt = datetime.now(UTC)
        now = format_iso_utc(now_dt)

        if self._use_device_precheck:
            pre_err = self._device_code_precheck(device_hash, clean_client_id, now_dt)
            if pre_err is not None:
                return pre_err

        access_plain, access_hash = generate_token()
        access_id = uuid.uuid4().hex
        access_expiry = format_iso_utc(now_dt + timedelta(seconds=max(60, int(access_ttl_seconds))))
        refresh_plain, refresh_hash = generate_token(prefix="avmr_")
        refresh_id = uuid.uuid4().hex
        refresh_expiry = format_iso_utc(now_dt + timedelta(seconds=max(60, int(refresh_ttl_seconds))))
        family_id = uuid.uuid4().hex

        with self._connect() as con:
            self._begin_write_tx(con)
            row = con.execute(
                f"""
                SELECT d.*, p.slug AS principal_slug, p.role AS principal_role, p.disabled_at AS principal_disabled_at
                FROM oauth_device_codes d
                LEFT JOIN principals p ON p.id = d.principal_id
                WHERE d.device_code_hash = {p}{self._for_update("d")}
                """,
                (device_hash,),
            ).fetchone()
            if row is None or row["client_id"] != clean_client_id or row["redeemed_at"] is not None:
                return {"error": "invalid_grant"}
            if is_expired(row["expires_at"], now=now_dt):
                return {"error": "expired_token"}
            if row["status"] == "pending":
                if _is_poll_too_fast(row["last_polled_at"], row["interval_seconds"], now_dt):
                    return {"error": "slow_down"}
                con.execute(
                    f"UPDATE oauth_device_codes SET last_polled_at = {p} WHERE device_code_hash = {p}",
                    (now, device_hash),
                )
                return {"error": "authorization_pending"}
            if row["status"] == "denied":
                return {"error": "access_denied"}
            if row["principal_disabled_at"] is not None or not row["principal_id"]:
                return {"error": "access_denied"}
            scopes_list = _decode_scopes(str(row["scopes"]))
            if "admin" in scopes_list and str(row["principal_role"]) != "admin":
                return {"error": "access_denied"}
            cur = con.execute(
                f"UPDATE oauth_device_codes SET redeemed_at = {p} WHERE device_code_hash = {p} AND redeemed_at IS NULL",
                (now, device_hash),
            )
            if cur.rowcount != 1:
                return {"error": "invalid_grant"}
            scopes_json = json.dumps(scopes_list)
            tok_label = _normalize_label(str(row["client_name"] or clean_client_id))
            con.execute(
                f"""
                INSERT INTO api_tokens
                    (id, principal_id, label, token_hash, scopes, family_id, expires_at, revoked_at, last_used_at, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, NULL, NULL, {p})
                """,
                (access_id, row["principal_id"], tok_label, access_hash, scopes_json, family_id, access_expiry, now),
            )
            con.execute(
                f"""
                INSERT INTO oauth_refresh_tokens
                    (id, family_id, client_id, principal_id, label, token_hash, scopes, expires_at, revoked_at, last_used_at, created_at)
                VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, NULL, NULL, {p})
                """,
                (refresh_id, family_id, clean_client_id, row["principal_id"], tok_label, refresh_hash, scopes_json, refresh_expiry, now),
            )
            principal_slug = str(row["principal_slug"])
            principal_id = str(row["principal_id"])
            principal_role = str(row["principal_role"])

        audit_event(
            "oauth.device_exchanged",
            actor=principal_slug,
            detail={"client_id": clean_client_id, "family_id": family_id, "scopes": scopes_list},
        )
        return {
            "status": "approved",
            "client_id": clean_client_id,
            "client_name": tok_label,
            "principal_id": principal_id,
            "principal_slug": principal_slug,
            "role": principal_role,
            "family_id": family_id,
            "scopes": scopes_list,
            "access_token": access_plain,
            "access_token_id": access_id,
            "expires_in": max(60, int(access_ttl_seconds)),
            "refresh_token": refresh_plain,
            "refresh_token_id": refresh_id,
        }

    def prune_expired(
        self,
        now: float | None = None,
        refresh_retention_seconds: int = 86400 * 7,
    ) -> dict[str, int]:
        p = self._ph
        now_iso, retention_iso = _prune_cutoffs(now, refresh_retention_seconds)
        with self._connect() as con:
            c_codes = con.execute(f"DELETE FROM oauth_codes WHERE expires_at <= {p}", (now_iso,)).rowcount
            c_pair = con.execute(f"DELETE FROM pairing_codes WHERE expires_at <= {p}", (now_iso,)).rowcount
            c_dev = con.execute(f"DELETE FROM oauth_device_codes WHERE expires_at <= {p}", (now_iso,)).rowcount
            c_tok = con.execute(
                f"""
                DELETE FROM api_tokens
                WHERE (expires_at IS NOT NULL AND expires_at <= {p})
                   OR (revoked_at IS NOT NULL AND revoked_at <= {p})
                """,
                (now_iso, retention_iso),
            ).rowcount
            c_ref = con.execute(
                f"""
                DELETE FROM oauth_refresh_tokens
                WHERE expires_at <= {p}
                   OR (revoked_at IS NOT NULL AND revoked_at <= {p})
                """,
                (retention_iso, retention_iso),
            ).rowcount
            client_cutoff = format_iso_utc(
                datetime.fromtimestamp(now if now is not None else datetime.now(UTC).timestamp(), UTC)
                - timedelta(days=30)
            )
            c_clients = con.execute(
                f"""
                DELETE FROM oauth_clients
                WHERE created_at <= {p}
                  AND NOT EXISTS (SELECT 1 FROM oauth_codes c WHERE c.client_id = oauth_clients.client_id)
                  AND NOT EXISTS (SELECT 1 FROM oauth_refresh_tokens r WHERE r.client_id = oauth_clients.client_id)
                  AND NOT EXISTS (SELECT 1 FROM oauth_device_codes d WHERE d.client_id = oauth_clients.client_id)
                """,
                (client_cutoff,),
            ).rowcount
        counts = {
            "oauth_codes": max(0, int(c_codes)),
            "pairing_codes": max(0, int(c_pair)),
            "oauth_device_codes": max(0, int(c_dev)),
            "api_tokens": max(0, int(c_tok)),
            "oauth_refresh_tokens": max(0, int(c_ref)),
            "oauth_clients": max(0, int(c_clients)),
        }
        if any(counts.values()):
            audit_event("auth.prune_expired", detail=counts)
        return counts
