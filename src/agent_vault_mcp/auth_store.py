"""Dual-backend auth storage (SQLite auth.db and PostgreSQL) for principals, tokens, and pairing codes."""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row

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

AUTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS principals (
    id           TEXT PRIMARY KEY,
    slug         TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'agent',
    created_at   TEXT NOT NULL,
    disabled_at  TEXT
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id           TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    label        TEXT NOT NULL,
    token_hash   TEXT UNIQUE NOT NULL,
    scopes       TEXT NOT NULL,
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
"""


def _resolve_expiry(expires_at: str | None, ttl_seconds: int | None) -> str | None:
    if expires_at is not None and ttl_seconds is not None:
        raise ValueError("Provide at most one of expires_at or ttl_seconds")
    if ttl_seconds is not None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        return format_iso_utc(datetime.now(timezone.utc) + timedelta(seconds=int(ttl_seconds)))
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


class AuthStore:
    """SQLite-backed store for principals, hashed API tokens, and pairing codes."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=30.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA busy_timeout=5000")
        con.execute("PRAGMA foreign_keys=ON")
        return con

    def _init_schema(self) -> None:
        with self._connect() as con:
            con.executescript(AUTH_SCHEMA)

    def integrity_check(self) -> bool:
        try:
            with self._connect() as con:
                row = con.execute("PRAGMA integrity_check").fetchone()
                return bool(row and row[0] == "ok")
        except sqlite3.Error:
            return False

    def hot_backup(self, dest_path: Path | str) -> Path:
        dest = Path(dest_path).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as src, sqlite3.connect(str(dest)) as dst:
            src.backup(dst)
        return dest

    def _get_principal_row(self, con: sqlite3.Connection, slug_or_id: str) -> sqlite3.Row | None:
        key = (slug_or_id or "").strip()
        if not key:
            return None
        row = con.execute("SELECT * FROM principals WHERE id = ?", (key,)).fetchone()
        if row is not None:
            return row
        return con.execute("SELECT * FROM principals WHERE slug = ?", (key.lower(),)).fetchone()

    def create_principal(
        self,
        slug: str,
        display_name: str = "",
        role: str = "agent",
    ) -> dict[str, Any]:
        norm_slug = normalize_principal_slug(slug)
        norm_name = (display_name or "").strip() or norm_slug
        norm_role = _normalize_role(role)
        pid = uuid.uuid4().hex
        now = utc_now_iso()
        try:
            with self._connect() as con:
                con.execute(
                    """
                    INSERT INTO principals (id, slug, display_name, role, created_at, disabled_at)
                    VALUES (?, ?, ?, ?, ?, NULL)
                    """,
                    (pid, norm_slug, norm_name, norm_role, now),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"Principal with slug '{norm_slug}' already exists") from exc
        return {
            "id": pid,
            "slug": norm_slug,
            "display_name": norm_name,
            "role": norm_role,
            "created_at": now,
            "disabled_at": None,
        }

    def get_principal_by_slug(self, slug: str) -> dict[str, Any] | None:
        norm_slug = (slug or "").strip().lower()
        if not norm_slug:
            return None
        with self._connect() as con:
            row = con.execute("SELECT * FROM principals WHERE slug = ?", (norm_slug,)).fetchone()
            return _principal_dict(dict(row)) if row is not None else None

    def list_principals(self, *, include_disabled: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM principals"
        if not include_disabled:
            query += " WHERE disabled_at IS NULL"
        query += " ORDER BY created_at ASC, slug ASC"
        with self._connect() as con:
            return [_principal_dict(dict(r)) for r in con.execute(query).fetchall()]

    def disable_principal(self, slug_or_id: str) -> dict[str, Any]:
        now = utc_now_iso()
        with self._connect() as con:
            row = self._get_principal_row(con, slug_or_id)
            if row is None:
                raise KeyError(f"Principal not found: {slug_or_id}")
            disabled_at = row["disabled_at"] or now
            con.execute(
                "UPDATE principals SET disabled_at = ? WHERE id = ?",
                (disabled_at, row["id"]),
            )
            updated = con.execute("SELECT * FROM principals WHERE id = ?", (row["id"],)).fetchone()
            assert updated is not None
            return _principal_dict(dict(updated))

    def create_token(
        self,
        principal_slug_or_id: str,
        label: str,
        scopes: Iterable[str] = ("read", "write"),
        *,
        expires_at: str | None = None,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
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
                """
                INSERT INTO api_tokens
                    (id, principal_id, label, token_hash, scopes, expires_at, revoked_at, last_used_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?)
                """,
                (token_id, principal["id"], clean_label, token_hash, scopes_json, expiry, now),
            )
            principal_id = str(principal["id"])
            principal_slug = str(principal["slug"])

        return {
            "id": token_id,
            "principal_id": principal_id,
            "principal_slug": principal_slug,
            "label": clean_label,
            "scopes": norm_scopes,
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
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        with self._connect() as con:
            if principal_slug_or_id is not None:
                principal = self._get_principal_row(con, principal_slug_or_id)
                if principal is None:
                    raise KeyError(f"Principal not found: {principal_slug_or_id}")
                clauses.append("t.principal_id = ?")
                params.append(principal["id"])
            if not include_revoked:
                clauses.append("t.revoked_at IS NULL")
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = con.execute(
                f"""
                SELECT
                    t.id, t.principal_id, p.slug AS principal_slug,
                    t.label, t.scopes, t.expires_at, t.revoked_at, t.last_used_at, t.created_at
                FROM api_tokens t
                JOIN principals p ON p.id = t.principal_id
                {where}
                ORDER BY t.created_at DESC, t.id ASC
                """,
                params,
            ).fetchall()
            return [_token_public_dict(dict(r)) for r in rows]

    def revoke_token(self, token_id: str) -> dict[str, Any]:
        key = (token_id or "").strip()
        if not key:
            raise KeyError("Token ID must not be empty")
        now = utc_now_iso()
        with self._connect() as con:
            rows = con.execute(
                """
                SELECT
                    t.id, t.principal_id, p.slug AS principal_slug,
                    t.label, t.scopes, t.expires_at, t.revoked_at, t.last_used_at, t.created_at
                FROM api_tokens t
                JOIN principals p ON p.id = t.principal_id
                WHERE t.id = ?
                """,
                (key,),
            ).fetchall()
            if not rows:
                rows = con.execute(
                    """
                    SELECT
                        t.id, t.principal_id, p.slug AS principal_slug,
                        t.label, t.scopes, t.expires_at, t.revoked_at, t.last_used_at, t.created_at
                    FROM api_tokens t
                    JOIN principals p ON p.id = t.principal_id
                    WHERE t.id LIKE ?
                    """,
                    (f"{key}%",),
                ).fetchall()
            if not rows:
                raise KeyError(f"Token not found: {key}")
            if len(rows) > 1:
                raise ValueError(f"Ambiguous token prefix '{key}' ({len(rows)} matches)")
            row = dict(rows[0])
            revoked_at = row["revoked_at"] or now
            con.execute(
                "UPDATE api_tokens SET revoked_at = ? WHERE id = ?",
                (revoked_at, row["id"]),
            )
            row["revoked_at"] = revoked_at
            return _token_public_dict(row)

    def authenticate_token(self, plaintext: str) -> AuthContext | None:
        if not plaintext:
            return None
        token_hash = hash_token(plaintext)
        now = utc_now_iso()
        with self._connect() as con:
            row = con.execute(
                """
                SELECT
                    t.id AS token_id,
                    t.label AS token_label,
                    t.scopes,
                    t.expires_at,
                    t.revoked_at,
                    p.id AS principal_id,
                    p.slug AS principal_slug,
                    p.role AS principal_role,
                    p.disabled_at AS principal_disabled_at
                FROM api_tokens t
                JOIN principals p ON p.id = t.principal_id
                WHERE t.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            if row["revoked_at"] is not None:
                return None
            if row["principal_disabled_at"] is not None:
                return None
            if is_expired(row["expires_at"]):
                return None
            con.execute(
                "UPDATE api_tokens SET last_used_at = ? WHERE id = ?",
                (now, row["token_id"]),
            )
        scopes = frozenset(_decode_scopes(row["scopes"]))
        return AuthContext(
            principal_id=str(row["principal_id"]),
            principal_slug=str(row["principal_slug"]),
            role=str(row["principal_role"]),
            token_id=str(row["token_id"]),
            token_label=str(row["token_label"]),
            scopes=scopes,
            is_legacy=False,
        )

    def create_pairing_code(
        self,
        principal_slug_or_id: str,
        label: str,
        scopes: Iterable[str] = ("read", "write"),
        *,
        ttl_seconds: int = 600,
    ) -> dict[str, Any]:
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
                """
                INSERT INTO pairing_codes
                    (code_hash, principal_id, label, scopes, expires_at, redeemed_at, created_at)
                VALUES (?, ?, ?, ?, ?, NULL, ?)
                """,
                (code_hash, principal["id"], clean_label, scopes_json, expires_at, now),
            )
            principal_id = str(principal["id"])
            principal_slug = str(principal["slug"])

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
        normalized = normalize_pairing_code(code)
        if not normalized:
            raise ValueError("Invalid pairing code")
        code_hash = hash_token(normalized)
        now = utc_now_iso()
        plaintext, token_hash = generate_token()
        token_id = uuid.uuid4().hex

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                """
                SELECT
                    c.code_hash, c.principal_id, c.label, c.scopes, c.expires_at, c.redeemed_at,
                    p.slug AS principal_slug, p.disabled_at AS principal_disabled_at
                FROM pairing_codes c
                JOIN principals p ON p.id = c.principal_id
                WHERE c.code_hash = ?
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
                "UPDATE pairing_codes SET redeemed_at = ? WHERE code_hash = ? AND redeemed_at IS NULL",
                (now, code_hash),
            )
            if cur.rowcount != 1:
                raise ValueError("Pairing code has already been redeemed")

            final_label = _normalize_label(label) if label else str(row["label"])
            scopes_json = str(row["scopes"])
            con.execute(
                """
                INSERT INTO api_tokens
                    (id, principal_id, label, token_hash, scopes, expires_at, revoked_at, last_used_at, created_at)
                VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, ?)
                """,
                (token_id, row["principal_id"], final_label, token_hash, scopes_json, now),
            )
            con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

        return {
            "id": token_id,
            "principal_id": str(row["principal_id"]),
            "principal_slug": str(row["principal_slug"]),
            "label": final_label,
            "scopes": _decode_scopes(scopes_json),
            "expires_at": None,
            "revoked_at": None,
            "last_used_at": None,
            "created_at": now,
            "token": plaintext,
        }


class PostgresAuthStore:
    """PostgreSQL-backed store for principals, hashed API tokens, and pairing codes."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self._init_schema()

    def _connect(self) -> psycopg.Connection[dict[str, Any]]:
        return psycopg.connect(self.database_url, row_factory=dict_row)

    def _init_schema(self) -> None:
        with self._connect() as con:
            con.execute(AUTH_SCHEMA)
            con.commit()

    def integrity_check(self) -> bool:
        try:
            with self._connect() as con:
                row = con.execute("SELECT 1 AS ok").fetchone()
                return bool(row and row["ok"] == 1)
        except psycopg.Error:
            return False

    def _get_principal_row(
        self, con: psycopg.Connection[dict[str, Any]], slug_or_id: str
    ) -> dict[str, Any] | None:
        key = (slug_or_id or "").strip()
        if not key:
            return None
        row = con.execute("SELECT * FROM principals WHERE id = %s", (key,)).fetchone()
        if row is not None:
            return dict(row)
        row = con.execute("SELECT * FROM principals WHERE slug = %s", (key.lower(),)).fetchone()
        return dict(row) if row is not None else None

    def create_principal(
        self,
        slug: str,
        display_name: str = "",
        role: str = "agent",
    ) -> dict[str, Any]:
        norm_slug = normalize_principal_slug(slug)
        norm_name = (display_name or "").strip() or norm_slug
        norm_role = _normalize_role(role)
        pid = uuid.uuid4().hex
        now = utc_now_iso()
        try:
            with self._connect() as con:
                con.execute(
                    """
                    INSERT INTO principals (id, slug, display_name, role, created_at, disabled_at)
                    VALUES (%s, %s, %s, %s, %s, NULL)
                    """,
                    (pid, norm_slug, norm_name, norm_role, now),
                )
                con.commit()
        except psycopg.errors.UniqueViolation as exc:
            raise ValueError(f"Principal with slug '{norm_slug}' already exists") from exc
        return {
            "id": pid,
            "slug": norm_slug,
            "display_name": norm_name,
            "role": norm_role,
            "created_at": now,
            "disabled_at": None,
        }

    def get_principal_by_slug(self, slug: str) -> dict[str, Any] | None:
        norm_slug = (slug or "").strip().lower()
        if not norm_slug:
            return None
        with self._connect() as con:
            row = con.execute("SELECT * FROM principals WHERE slug = %s", (norm_slug,)).fetchone()
            return _principal_dict(dict(row)) if row is not None else None

    def list_principals(self, *, include_disabled: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM principals"
        if not include_disabled:
            query += " WHERE disabled_at IS NULL"
        query += " ORDER BY created_at ASC, slug ASC"
        with self._connect() as con:
            return [_principal_dict(dict(r)) for r in con.execute(query).fetchall()]

    def disable_principal(self, slug_or_id: str) -> dict[str, Any]:
        now = utc_now_iso()
        with self._connect() as con:
            row = self._get_principal_row(con, slug_or_id)
            if row is None:
                raise KeyError(f"Principal not found: {slug_or_id}")
            disabled_at = row["disabled_at"] or now
            con.execute(
                "UPDATE principals SET disabled_at = %s WHERE id = %s",
                (disabled_at, row["id"]),
            )
            updated = con.execute("SELECT * FROM principals WHERE id = %s", (row["id"],)).fetchone()
            con.commit()
            assert updated is not None
            return _principal_dict(dict(updated))

    def create_token(
        self,
        principal_slug_or_id: str,
        label: str,
        scopes: Iterable[str] = ("read", "write"),
        *,
        expires_at: str | None = None,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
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
                """
                INSERT INTO api_tokens
                    (id, principal_id, label, token_hash, scopes, expires_at, revoked_at, last_used_at, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, NULL, NULL, %s)
                """,
                (token_id, principal["id"], clean_label, token_hash, scopes_json, expiry, now),
            )
            con.commit()
            principal_id = str(principal["id"])
            principal_slug = str(principal["slug"])

        return {
            "id": token_id,
            "principal_id": principal_id,
            "principal_slug": principal_slug,
            "label": clean_label,
            "scopes": norm_scopes,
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
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        with self._connect() as con:
            if principal_slug_or_id is not None:
                principal = self._get_principal_row(con, principal_slug_or_id)
                if principal is None:
                    raise KeyError(f"Principal not found: {principal_slug_or_id}")
                clauses.append("t.principal_id = %s")
                params.append(principal["id"])
            if not include_revoked:
                clauses.append("t.revoked_at IS NULL")
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = con.execute(
                f"""
                SELECT
                    t.id, t.principal_id, p.slug AS principal_slug,
                    t.label, t.scopes, t.expires_at, t.revoked_at, t.last_used_at, t.created_at
                FROM api_tokens t
                JOIN principals p ON p.id = t.principal_id
                {where}
                ORDER BY t.created_at DESC, t.id ASC
                """,
                params,
            ).fetchall()
            return [_token_public_dict(dict(r)) for r in rows]

    def revoke_token(self, token_id: str) -> dict[str, Any]:
        key = (token_id or "").strip()
        if not key:
            raise KeyError("Token ID must not be empty")
        now = utc_now_iso()
        with self._connect() as con:
            rows = con.execute(
                """
                SELECT
                    t.id, t.principal_id, p.slug AS principal_slug,
                    t.label, t.scopes, t.expires_at, t.revoked_at, t.last_used_at, t.created_at
                FROM api_tokens t
                JOIN principals p ON p.id = t.principal_id
                WHERE t.id = %s
                """,
                (key,),
            ).fetchall()
            if not rows:
                rows = con.execute(
                    """
                    SELECT
                        t.id, t.principal_id, p.slug AS principal_slug,
                        t.label, t.scopes, t.expires_at, t.revoked_at, t.last_used_at, t.created_at
                    FROM api_tokens t
                    JOIN principals p ON p.id = t.principal_id
                    WHERE t.id LIKE %s
                    """,
                    (f"{key}%",),
                ).fetchall()
            if not rows:
                raise KeyError(f"Token not found: {key}")
            if len(rows) > 1:
                raise ValueError(f"Ambiguous token prefix '{key}' ({len(rows)} matches)")
            row = dict(rows[0])
            revoked_at = row["revoked_at"] or now
            con.execute(
                "UPDATE api_tokens SET revoked_at = %s WHERE id = %s",
                (revoked_at, row["id"]),
            )
            con.commit()
            row["revoked_at"] = revoked_at
            return _token_public_dict(row)

    def authenticate_token(self, plaintext: str) -> AuthContext | None:
        if not plaintext:
            return None
        token_hash = hash_token(plaintext)
        now = utc_now_iso()
        with self._connect() as con:
            row = con.execute(
                """
                SELECT
                    t.id AS token_id,
                    t.label AS token_label,
                    t.scopes,
                    t.expires_at,
                    t.revoked_at,
                    p.id AS principal_id,
                    p.slug AS principal_slug,
                    p.role AS principal_role,
                    p.disabled_at AS principal_disabled_at
                FROM api_tokens t
                JOIN principals p ON p.id = t.principal_id
                WHERE t.token_hash = %s
                """,
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            if row["revoked_at"] is not None:
                return None
            if row["principal_disabled_at"] is not None:
                return None
            if is_expired(row["expires_at"]):
                return None
            con.execute(
                "UPDATE api_tokens SET last_used_at = %s WHERE id = %s",
                (now, row["token_id"]),
            )
            con.commit()
        scopes = frozenset(_decode_scopes(row["scopes"]))
        return AuthContext(
            principal_id=str(row["principal_id"]),
            principal_slug=str(row["principal_slug"]),
            role=str(row["principal_role"]),
            token_id=str(row["token_id"]),
            token_label=str(row["token_label"]),
            scopes=scopes,
            is_legacy=False,
        )

    def create_pairing_code(
        self,
        principal_slug_or_id: str,
        label: str,
        scopes: Iterable[str] = ("read", "write"),
        *,
        ttl_seconds: int = 600,
    ) -> dict[str, Any]:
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
                """
                INSERT INTO pairing_codes
                    (code_hash, principal_id, label, scopes, expires_at, redeemed_at, created_at)
                VALUES (%s, %s, %s, %s, %s, NULL, %s)
                """,
                (code_hash, principal["id"], clean_label, scopes_json, expires_at, now),
            )
            con.commit()
            principal_id = str(principal["id"])
            principal_slug = str(principal["slug"])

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
        normalized = normalize_pairing_code(code)
        if not normalized:
            raise ValueError("Invalid pairing code")
        code_hash = hash_token(normalized)
        now = utc_now_iso()
        plaintext, token_hash = generate_token()
        token_id = uuid.uuid4().hex

        with self._connect() as con:
            row = con.execute(
                """
                SELECT
                    c.code_hash, c.principal_id, c.label, c.scopes, c.expires_at, c.redeemed_at,
                    p.slug AS principal_slug, p.disabled_at AS principal_disabled_at
                FROM pairing_codes c
                JOIN principals p ON p.id = c.principal_id
                WHERE c.code_hash = %s
                FOR UPDATE OF c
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
                "UPDATE pairing_codes SET redeemed_at = %s WHERE code_hash = %s AND redeemed_at IS NULL",
                (now, code_hash),
            )
            if cur.rowcount != 1:
                raise ValueError("Pairing code has already been redeemed")

            final_label = _normalize_label(label) if label else str(row["label"])
            scopes_json = str(row["scopes"])
            con.execute(
                """
                INSERT INTO api_tokens
                    (id, principal_id, label, token_hash, scopes, expires_at, revoked_at, last_used_at, created_at)
                VALUES (%s, %s, %s, %s, %s, NULL, NULL, NULL, %s)
                """,
                (token_id, row["principal_id"], final_label, token_hash, scopes_json, now),
            )
            con.commit()

        return {
            "id": token_id,
            "principal_id": str(row["principal_id"]),
            "principal_slug": str(row["principal_slug"]),
            "label": final_label,
            "scopes": _decode_scopes(scopes_json),
            "expires_at": None,
            "revoked_at": None,
            "last_used_at": None,
            "created_at": now,
            "token": plaintext,
        }
