"""PostgreSQL-backed auth store for principals, tokens, pairing codes, and OAuth 2.1."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg_pool import ConnectionPool

from .audit_log import audit_event
from .auth_store_base import (
    _PG_MIGRATION_SQL,
    AUTH_SCHEMA,
    _BaseAuthStore,
)
from .db_pool import pg_conn

logger = logging.getLogger("agent_vault_mcp.auth_store")


class PostgresAuthStore(_BaseAuthStore):
    """PostgreSQL-backed store for principals, hashed API tokens, pairing codes, and OAuth 2.1."""

    _ph = "%s"
    _unique_errors = (psycopg.errors.UniqueViolation,)
    _use_device_precheck = False

    def __init__(
        self,
        database_url: str,
        *,
        pool: ConnectionPool[Any] | None = None,
    ) -> None:
        self.database_url = database_url
        self._pool = pool
        self._init_schema()

    @contextmanager
    def _connect(self, *, autocommit: bool = False) -> Iterator[psycopg.Connection[dict[str, Any]]]:
        with pg_conn(
            self.database_url,
            pool=self._pool,
            register_pgvector=False,
            autocommit=autocommit,
        ) as con:
            yield con

    def _init_schema(self) -> None:
        with self._connect() as con:
            con.execute(AUTH_SCHEMA)
            con.execute(_PG_MIGRATION_SQL)

    def _for_update(self, alias: str = "") -> str:
        return f" FOR UPDATE OF {alias}" if alias else " FOR UPDATE"

    def _lock_family_in_tx(self, con: psycopg.Connection[dict[str, Any]], row: Any) -> dict[str, Any]:
        # Serialize all rotations and revocations on the same token family under READ COMMITTED.
        con.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (str(row["family_id"]),))
        refreshed = con.execute(
            "SELECT revoked_at FROM oauth_refresh_tokens WHERE id = %s",
            (row["id"],),
        ).fetchone()
        if refreshed is not None:
            return {**dict(row), "revoked_at": refreshed["revoked_at"]}
        return dict(row)

    def _revoke_family_in_tx(self, con: psycopg.Connection[dict[str, Any]], family_id: str, now: str) -> None:
        con.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (family_id,))
        con.execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = COALESCE(revoked_at, %s) WHERE family_id = %s",
            (now, family_id),
        )
        con.execute(
            "UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, %s) WHERE family_id = %s",
            (now, family_id),
        )

    def health_ping(self) -> bool:
        try:
            with self._connect(autocommit=True) as con:
                row = con.execute("SELECT 1 AS ok").fetchone()
                return bool(row and row["ok"] == 1)
        except psycopg.Error as exc:
            logger.error("PostgresAuthStore health_ping failed: %s", exc)
            return False

    def integrity_check(self) -> bool:
        try:
            with self._connect(autocommit=True) as con:
                row = con.execute("SELECT 1 AS ok").fetchone()
                ok = bool(row and row["ok"] == 1)
                if not ok:
                    logger.error("PostgresAuthStore integrity_check returned unexpected row: %r", row)
                return ok
        except psycopg.Error as exc:
            logger.error("PostgresAuthStore integrity_check error: %s", exc)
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

    def bump_session_version(self, principal_id: str) -> int:
        key = (principal_id or "").strip()
        if not key:
            raise KeyError("Principal ID must not be empty")
        with self._connect() as con:
            row = self._get_principal_row(con, key)
            if row is None:
                raise KeyError(f"Principal not found: {principal_id}")
            updated = con.execute(
                "UPDATE principals SET session_version = session_version + 1 WHERE id = %s RETURNING session_version",
                (row["id"],),
            ).fetchone()
            assert updated is not None
            new_sv = int(updated["session_version"])
            slug = str(row["slug"])
        audit_event("auth.session_version_bumped", actor=slug, detail={"session_version": new_sv})
        return new_sv
