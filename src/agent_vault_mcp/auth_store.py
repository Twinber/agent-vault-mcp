"""SQLite-backed auth store (plus PostgresAuthStore re-export for backward compatibility)."""

from __future__ import annotations

import contextlib
import logging
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .audit_log import audit_event
from .auth_store_base import (
    _ALLOWED_OAUTH_GRANTS,
    _DUMMY_SCRYPT_HASH,
    _INDEXES_SQL,
    _LAST_USED_THROTTLE_SECONDS,
    AUTH_SCHEMA,
    _BaseAuthStore,
)
from .db_pool import sqlite_conn
from .pg_auth_store import PostgresAuthStore

logger = logging.getLogger("agent_vault_mcp.auth_store")

__all__ = [
    "AUTH_SCHEMA",
    "AuthStore",
    "PostgresAuthStore",
    "_ALLOWED_OAUTH_GRANTS",
    "_DUMMY_SCRYPT_HASH",
    "_LAST_USED_THROTTLE_SECONDS",
]


class AuthStore(_BaseAuthStore):
    """SQLite-backed store for principals, hashed API tokens, pairing codes, and OAuth 2.1."""

    _ph = "?"
    _unique_errors = (sqlite3.IntegrityError,)
    _use_device_precheck = True

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with sqlite_conn(self.db_path, timeout=30.0) as con:
            yield con

    def _init_schema(self) -> None:
        with self._connect() as con:
            con.executescript(AUTH_SCHEMA)
            p_cols = {r["name"] for r in con.execute("PRAGMA table_info(principals)").fetchall()}
            for col, ddl in (
                ("email", "TEXT"),
                ("external_provider", "TEXT"),
                ("external_subject", "TEXT"),
                ("password_hash", "TEXT"),
                ("session_version", "INTEGER NOT NULL DEFAULT 1"),
            ):
                if col not in p_cols:
                    con.execute(f"ALTER TABLE principals ADD COLUMN {col} {ddl}")
            t_cols = {r["name"] for r in con.execute("PRAGMA table_info(api_tokens)").fetchall()}
            if "family_id" not in t_cols:
                con.execute("ALTER TABLE api_tokens ADD COLUMN family_id TEXT")
            for idx_sql in _INDEXES_SQL:
                con.execute(idx_sql)

    def _begin_write_tx(self, con: sqlite3.Connection) -> None:
        con.execute("BEGIN IMMEDIATE")

    def _revoke_family_in_tx(self, con: sqlite3.Connection, family_id: str, now: str) -> None:
        con.execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
            (now, family_id),
        )
        con.execute(
            "UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
            (now, family_id),
        )

    def health_ping(self) -> bool:
        try:
            with self._connect() as con:
                row = con.execute("SELECT 1 AS ok").fetchone()
                return bool(row and row[0] == 1)
        except sqlite3.Error as exc:
            logger.error("AuthStore health_ping failed: %s", exc)
            return False

    def integrity_check(self) -> bool:
        try:
            with self._connect() as con:
                row = con.execute("PRAGMA integrity_check").fetchone()
                ok = bool(row and row[0] == "ok")
                if not ok:
                    logger.error("AuthStore integrity_check failed: %r", row[0] if row else None)
                return ok
        except sqlite3.Error as exc:
            logger.error("AuthStore integrity_check error: %s", exc)
            return False

    def hot_backup(self, dest_path: Path | str) -> Path:
        dest = Path(dest_path).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as src, contextlib.closing(sqlite3.connect(str(dest))) as dst:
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

    def bump_session_version(self, principal_id: str) -> int:
        key = (principal_id or "").strip()
        if not key:
            raise KeyError("Principal ID must not be empty")
        with self._connect() as con:
            row = self._get_principal_row(con, key)
            if row is None:
                raise KeyError(f"Principal not found: {principal_id}")
            con.execute(
                "UPDATE principals SET session_version = session_version + 1 WHERE id = ?",
                (row["id"],),
            )
            updated = con.execute(
                "SELECT session_version FROM principals WHERE id = ?", (row["id"],)
            ).fetchone()
            assert updated is not None
            new_sv = int(updated["session_version"])
            slug = str(row["slug"])
        audit_event("auth.session_version_bumped", actor=slug, detail={"session_version": new_sv})
        return new_sv
