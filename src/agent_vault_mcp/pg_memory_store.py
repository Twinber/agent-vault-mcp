"""PostgreSQL + pgvector episodic memory store with RRF hybrid search, semantic graph & privacy."""

from __future__ import annotations

import hashlib
import logging
import random
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

import psycopg
from psycopg_pool import ConnectionPool

from .db_pool import pg_conn, pg_repeatable_read_conn
from .embeddings import EmbeddingError, EmbeddingProvider, normalize_vector
from .hybrid import fuse_rrf
from .memory_store import DUPLICATE_POLICIES, SEARCH_MODES, _escape_like, _snippet
from .multiuser import (
    DEFAULT_OWNER_ID,
    can_read,
    can_write,
    normalize_permission,
    normalize_resource_type,
    normalize_visibility,
)
from .taxonomy import (
    DEFAULT_USER_SCOPES,
    MEMORY_ASSET_ROLES,
    normalize_scope_name,
    normalize_tag,
    normalize_tags,
    normalize_ts_utc,
    suggest_similar_tags,
)

logger = logging.getLogger(__name__)


def _memory_schema_sql(dim: int) -> str:
    return f"""
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS memory (
    id                BIGSERIAL PRIMARY KEY,
    uid               TEXT UNIQUE NOT NULL,
    ts                TEXT NOT NULL,
    scope             TEXT NOT NULL,
    title             TEXT NOT NULL,
    body              TEXT NOT NULL,
    sha256            TEXT NOT NULL,
    idempotency_key   TEXT,
    src               TEXT NOT NULL DEFAULT 'mcp',
    created_at        TEXT NOT NULL,
    tsv               TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('simple', coalesce(title, '')), 'A') ||
        setweight(to_tsvector('simple', coalesce(body, '')), 'B')
    ) STORED,
    embedding         vector({int(dim)}),
    embedding_model   TEXT,
    status            TEXT NOT NULL DEFAULT 'active',
    supersedes_uid    TEXT,
    superseded_by_uid TEXT,
    owner_id          TEXT NOT NULL DEFAULT 'default',
    visibility        TEXT NOT NULL DEFAULT 'private',
    UNIQUE (owner_id, sha256),
    UNIQUE (owner_id, idempotency_key)
);

ALTER TABLE memory ADD COLUMN IF NOT EXISTS embedding_model TEXT;
ALTER TABLE memory ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE memory ADD COLUMN IF NOT EXISTS supersedes_uid TEXT;
ALTER TABLE memory ADD COLUMN IF NOT EXISTS superseded_by_uid TEXT;
ALTER TABLE memory ADD COLUMN IF NOT EXISTS owner_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE memory ADD COLUMN IF NOT EXISTS visibility TEXT NOT NULL DEFAULT 'private';

CREATE INDEX IF NOT EXISTS idx_pg_memory_ts ON memory(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_pg_memory_uid_prefix ON memory(uid text_pattern_ops);
CREATE INDEX IF NOT EXISTS idx_pg_memory_scope ON memory(scope);
CREATE INDEX IF NOT EXISTS idx_pg_memory_status ON memory(status);
CREATE INDEX IF NOT EXISTS idx_pg_memory_owner ON memory(owner_id);
CREATE INDEX IF NOT EXISTS idx_pg_memory_visibility ON memory(visibility);
CREATE INDEX IF NOT EXISTS idx_pg_memory_owner_active_ts ON memory(owner_id, ts DESC, id DESC) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_pg_memory_tsv ON memory USING GIN(tsv);
CREATE INDEX IF NOT EXISTS idx_pg_memory_embedding ON memory USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS memory_link (
    src_id      BIGINT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    dst_id      BIGINT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    similarity  REAL NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'semantic',
    created_at  TEXT NOT NULL,
    PRIMARY KEY (src_id, dst_id)
);

CREATE INDEX IF NOT EXISTS idx_pg_memory_link_src ON memory_link(src_id, similarity DESC);
CREATE INDEX IF NOT EXISTS idx_pg_memory_link_dst ON memory_link(dst_id);

CREATE TABLE IF NOT EXISTS memory_asset (
    memory_uid TEXT NOT NULL REFERENCES memory(uid) ON DELETE CASCADE,
    asset_uid  TEXT NOT NULL,
    role       TEXT NOT NULL DEFAULT 'attachment',
    created_at TEXT NOT NULL,
    PRIMARY KEY (memory_uid, asset_uid)
);

CREATE INDEX IF NOT EXISTS idx_pg_memory_asset_asset ON memory_asset(asset_uid);

CREATE TABLE IF NOT EXISTS user_scope (
    owner_id    TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    PRIMARY KEY (owner_id, name)
);

CREATE TABLE IF NOT EXISTS user_tag (
    owner_id    TEXT NOT NULL,
    tag         TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    PRIMARY KEY (owner_id, tag)
);

CREATE TABLE IF NOT EXISTS memory_tag (
    memory_uid TEXT NOT NULL REFERENCES memory(uid) ON DELETE CASCADE,
    tag        TEXT NOT NULL,
    PRIMARY KEY (memory_uid, tag)
);

CREATE INDEX IF NOT EXISTS idx_pg_memory_tag_tag ON memory_tag(tag);

CREATE TABLE IF NOT EXISTS resource_grant (
    resource_type        TEXT NOT NULL,
    resource_uid         TEXT NOT NULL,
    grantee_principal_id TEXT NOT NULL,
    permission           TEXT NOT NULL DEFAULT 'read',
    created_at           TEXT NOT NULL,
    PRIMARY KEY (resource_type, resource_uid, grantee_principal_id)
);

CREATE INDEX IF NOT EXISTS idx_pg_resource_grant_grantee ON resource_grant(grantee_principal_id);
CREATE INDEX IF NOT EXISTS idx_pg_resource_grant_resource ON resource_grant(resource_type, resource_uid);
"""


_VECTOR_DIM_RE = re.compile(r"^vector\((\d+)\)$")


class PostgresMemoryStore:
    """Episodic memory repository backed by PostgreSQL + pgvector."""

    def __init__(
        self,
        database_url: str,
        embedder: EmbeddingProvider | None = None,
        embedding_dim: int = 256,
        dedup_threshold: float = 0.85,
        max_tags: int = 8,
        pool: ConnectionPool[Any] | None = None,
    ) -> None:
        self.database_url = database_url
        self._pool = pool
        self.embedder = embedder
        self.embedding_dim = int(embedder.dim if (embedder and embedder.dim > 0) else embedding_dim)
        self._supports_iterative_scan: bool | None = None
        self.dedup_threshold = max(0.0, min(float(dedup_threshold), 1.0))
        self.max_tags = max(1, int(max_tags))

        with pg_conn(self.database_url, pool=self._pool, register_pgvector=False, autocommit=True) as con:
            con.execute("CREATE EXTENSION IF NOT EXISTS vector")
        with self._connect() as con:
            con.execute(_memory_schema_sql(self.embedding_dim))
            self._migrate_unique_constraints(con)
            self._check_embedding_dim(con)

    def _check_embedding_dim(self, con: psycopg.Connection[dict[str, Any]]) -> None:
        """Detect embedding column dimension changes and migrate safely when empty or raise clearly."""
        row = con.execute(
            """
            SELECT format_type(a.atttypid, a.atttypmod) AS col_type
            FROM pg_attribute a
            WHERE a.attrelid = 'memory'::regclass
              AND a.attname = 'embedding'
              AND NOT a.attisdropped
            """
        ).fetchone()
        if not row:
            return
        match = _VECTOR_DIM_RE.match(str(row["col_type"] or "").strip())
        if not match:
            return
        db_dim = int(match.group(1))
        if db_dim == self.embedding_dim:
            return
        non_null_row = con.execute("SELECT COUNT(*) AS c FROM memory WHERE embedding IS NOT NULL").fetchone()
        non_null = int(non_null_row["c"]) if non_null_row else 0
        if non_null == 0:
            logger.warning(
                "Migrating empty memory.embedding column from vector(%d) to vector(%d)",
                db_dim,
                self.embedding_dim,
            )
            con.execute("DROP INDEX IF EXISTS idx_pg_memory_embedding")
            con.execute(f"ALTER TABLE memory ALTER COLUMN embedding TYPE vector({int(self.embedding_dim)})")
            con.execute(
                "CREATE INDEX IF NOT EXISTS idx_pg_memory_embedding "
                "ON memory USING hnsw (embedding vector_cosine_ops)"
            )
            return
        logger.error(
            "Embedding dimension mismatch: memory.embedding is vector(%d), configured dim=%d (%d rows embedded)",
            db_dim,
            self.embedding_dim,
            non_null,
        )
        raise ValueError(
            f"Embedding dimension mismatch: database column memory.embedding is vector({db_dim}), "
            f"but configured embedding_dim is {self.embedding_dim} with {non_null} embedded row(s). "
            "Clear or re-migrate embeddings before changing dimension."
        )

    def _migrate_unique_constraints(self, con: psycopg.Connection[dict[str, Any]]) -> None:
        """Migrate legacy single-column UNIQUE(sha256)/UNIQUE(idempotency_key) to composite per-owner keys."""
        constraints = con.execute(
            """
            SELECT c.conname,
                   ARRAY_AGG(a.attname ORDER BY u.ord) AS cols
            FROM pg_constraint c
            JOIN LATERAL UNNEST(c.conkey) WITH ORDINALITY AS u(attnum, ord) ON true
            JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = u.attnum
            WHERE c.conrelid = 'memory'::regclass
              AND c.contype = 'u'
            GROUP BY c.conname
            """
        ).fetchall()
        existing_unique_cols: list[list[str]] = []
        for row in constraints:
            cols = [str(c) for c in row["cols"]]
            if cols in (["sha256"], ["idempotency_key"]):
                conname = str(row["conname"]).replace('"', '""')
                con.execute(f'ALTER TABLE memory DROP CONSTRAINT IF EXISTS "{conname}"')
            else:
                existing_unique_cols.append(cols)

        standalone_idxs = con.execute(
            """
            SELECT ic.relname AS idxname,
                   ARRAY_AGG(a.attname ORDER BY u.ord) AS cols
            FROM pg_index ix
            JOIN pg_class ic ON ic.oid = ix.indexrelid
            JOIN LATERAL UNNEST(ix.indkey::int2[]) WITH ORDINALITY AS u(attnum, ord) ON true
            JOIN pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = u.attnum
            WHERE ix.indrelid = 'memory'::regclass
              AND ix.indisunique
              AND NOT ix.indisprimary
              AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid = ix.indexrelid)
            GROUP BY ic.relname
            """
        ).fetchall()
        for row in standalone_idxs:
            cols = [str(c) for c in row["cols"]]
            if cols in (["sha256"], ["idempotency_key"]):
                idxname = str(row["idxname"]).replace('"', '""')
                con.execute(f'DROP INDEX IF EXISTS "{idxname}"')
            else:
                existing_unique_cols.append(cols)

        # Normalize legacy mixed-case scopes for SARGable queries.
        con.execute("UPDATE memory SET scope = LOWER(scope) WHERE scope != LOWER(scope)")

        # Add composite unique indexes only when not already backed by a table constraint/index.
        if ["owner_id", "sha256"] not in existing_unique_cols:
            con.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_memory_owner_sha256 ON memory(owner_id, sha256)"
            )
        if ["owner_id", "idempotency_key"] not in existing_unique_cols:
            con.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_memory_owner_idempotency "
                "ON memory(owner_id, idempotency_key)"
            )

        # Partial unique index preventing forked active supersede chains.
        fork = con.execute(
            """
            SELECT supersedes_uid FROM memory
            WHERE supersedes_uid IS NOT NULL
            GROUP BY supersedes_uid HAVING COUNT(*) > 1
            LIMIT 1
            """
        ).fetchone()
        if fork is not None:
            logger.warning(
                "Cannot create unique supersede-chain index due to existing fork on '%s'",
                fork["supersedes_uid"],
            )
        else:
            con.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_memory_supersedes_unique "
                "ON memory(supersedes_uid) WHERE supersedes_uid IS NOT NULL"
            )

    @contextmanager
    def _connect(
        self,
        *,
        register_pgvector: bool = True,
        autocommit: bool = False,
    ) -> Iterator[psycopg.Connection[dict[str, Any]]]:
        with pg_conn(
            self.database_url,
            pool=self._pool,
            register_pgvector=register_pgvector,
            autocommit=autocommit,
        ) as con:
            yield con

    def _enable_hnsw_iterative_scan(self, con: psycopg.Connection[dict[str, Any]]) -> None:
        """Enable pgvector >=0.8 HNSW iterative scan for filtered queries; fallback gracefully."""
        if self._supports_iterative_scan is False:
            return
        try:
            with con.transaction():
                con.execute("SET LOCAL hnsw.iterative_scan = relaxed_order")
            self._supports_iterative_scan = True
        except psycopg.Error as exc:
            self._supports_iterative_scan = False
            logger.debug("hnsw.iterative_scan unavailable on this pgvector build: %s", exc)

    def _status_sql(self, include_superseded: bool, alias: str = "") -> str:
        if include_superseded:
            return ""
        col = f"{alias}.status" if alias else "status"
        return f" AND {col} = 'active'"

    def _visibility_sql(
        self,
        principal_id: str | None = None,
        is_admin: bool = False,
        alias: str = "",
    ) -> tuple[str, list[Any]]:
        if is_admin:
            return "", []
        if principal_id is None:
            return "", []
        if not str(principal_id).strip():
            return " AND 1 = 0", []
        prefix = f"{alias}." if alias else ""
        sql = (
            f" AND ({prefix}owner_id = %s OR {prefix}visibility = 'public'"
            f" OR ({prefix}visibility = 'shared' AND EXISTS ("
            f"SELECT 1 FROM resource_grant rg"
            f" WHERE rg.resource_type = 'memory'"
            f" AND rg.resource_uid = {prefix}uid"
            f" AND rg.grantee_principal_id = %s"
            f")))"
        )
        return sql, [principal_id, principal_id]

    def _grants_for_resource(
        self,
        con: psycopg.Connection[dict[str, Any]],
        resource_type: str,
        resource_uid: str,
    ) -> dict[str, str]:
        rows = con.execute(
            """
            SELECT grantee_principal_id, permission
            FROM resource_grant
            WHERE resource_type = %s AND resource_uid = %s
            """,
            (resource_type, resource_uid),
        ).fetchall()
        return {str(r["grantee_principal_id"]): str(r["permission"]) for r in rows}

    def _ensure_read_access(
        self,
        con: psycopg.Connection[dict[str, Any]],
        row: dict[str, Any],
        principal_id: str | None,
        is_admin: bool,
    ) -> None:
        if is_admin or not principal_id:
            return
        grants = self._grants_for_resource(con, "memory", str(row["uid"]))
        if not can_read(
            str(row["owner_id"]),
            str(row["visibility"]),
            principal_id,
            grants,
            is_admin=is_admin,
        ):
            raise PermissionError("Access denied to memory")

    def _ensure_write_access(
        self,
        con: psycopg.Connection[dict[str, Any]],
        row: dict[str, Any],
        principal_id: str | None,
        is_admin: bool,
    ) -> None:
        if is_admin or not principal_id:
            return
        grants = self._grants_for_resource(con, "memory", str(row["uid"]))
        if not can_write(
            str(row["owner_id"]),
            str(row["visibility"]),
            principal_id,
            grants,
            is_admin=is_admin,
        ):
            raise PermissionError("Write access denied to memory")

    def _result_item(self, row: dict[str, Any], tags: list[str] | None = None) -> dict[str, Any]:
        return {
            "uid": row["uid"],
            "ts": row["ts"],
            "scope": row["scope"],
            "status": row.get("status", "active"),
            "owner_id": row.get("owner_id", DEFAULT_OWNER_ID),
            "visibility": row.get("visibility", "private"),
            "title": row["title"],
            "snippet": _snippet(row["body"]),
            "tags": list(tags) if tags is not None else [],
        }

    def _tags_for_uids(
        self, con: psycopg.Connection[dict[str, Any]], uids: list[str]
    ) -> dict[str, list[str]]:
        if not uids:
            return {}
        rows = con.execute(
            "SELECT memory_uid, tag FROM memory_tag WHERE memory_uid = ANY(%s) ORDER BY tag ASC",
            (uids,),
        ).fetchall()
        out: dict[str, list[str]] = {}
        for r in rows:
            out.setdefault(r["memory_uid"], []).append(r["tag"])
        return out

    def _asset_links_for_uid(
        self, con: psycopg.Connection[dict[str, Any]], memory_uid: str
    ) -> list[dict[str, Any]]:
        return con.execute(
            """
            SELECT asset_uid, role, created_at
            FROM memory_asset
            WHERE memory_uid = %s
            ORDER BY created_at ASC, asset_uid ASC
            """,
            (memory_uid,),
        ).fetchall()

    def _allocate_uid(self, con: psycopg.Connection[dict[str, Any]], digest_hex: str) -> str:
        uid_len = 10
        uid = digest_hex[:uid_len]
        while con.execute("SELECT 1 FROM memory WHERE uid = %s", (uid,)).fetchone():
            uid_len += 2
            uid = digest_hex[:uid_len] if uid_len <= len(digest_hex) else f"{digest_hex[:10]}{uid_len}"
        return uid

    def _insert_memory_tags(
        self, con: psycopg.Connection[dict[str, Any]], memory_uid: str, tags: list[str]
    ) -> None:
        for tag in tags:
            con.execute(
                "INSERT INTO memory_tag (memory_uid, tag) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (memory_uid, tag),
            )

    def _ensure_owner_scopes(self, con: psycopg.Connection[dict[str, Any]], owner_id: str) -> None:
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        cnt_row = con.execute(
            "SELECT COUNT(*) AS c FROM user_scope WHERE owner_id = %s",
            (clean_owner,),
        ).fetchone()
        if cnt_row is not None and int(cnt_row["c"]) > 0:
            return
        now = normalize_ts_utc(None)
        with con.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO user_scope (owner_id, name, description, created_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (owner_id, name) DO NOTHING
                """,
                [(clean_owner, name, desc, now) for name, desc in DEFAULT_USER_SCOPES.items()],
            )

    def _validate_scope_in_con(
        self, con: psycopg.Connection[dict[str, Any]], owner_id: str, raw_scope: str
    ) -> str:
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        self._ensure_owner_scopes(con, clean_owner)
        clean_scope = normalize_scope_name(raw_scope)
        exists = con.execute(
            "SELECT 1 FROM user_scope WHERE owner_id = %s AND name = %s",
            (clean_owner, clean_scope),
        ).fetchone()
        if exists is not None:
            return clean_scope
        rows = con.execute(
            "SELECT name, description FROM user_scope WHERE owner_id = %s ORDER BY name ASC",
            (clean_owner,),
        ).fetchall()
        allowed_desc = "; ".join(
            f"{r['name']} ({r['description']})" if r["description"] else str(r["name"])
            for r in rows
        )
        raise ValueError(
            f"Unknown scope '{clean_scope}'. Allowed scopes for this account: {allowed_desc}. "
            "Ask the user for confirmation before creating a new scope."
        )

    def _validate_tags_in_con(
        self,
        con: psycopg.Connection[dict[str, Any]],
        owner_id: str,
        raw_tags: list[str] | None,
    ) -> tuple[list[str], bool]:
        normalized, truncated = normalize_tags(raw_tags, max_tags=self.max_tags)
        if not normalized:
            return [], truncated
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        rows = con.execute(
            "SELECT tag FROM user_tag WHERE owner_id = %s ORDER BY tag ASC",
            (clean_owner,),
        ).fetchall()
        allowed_list = [str(r["tag"]) for r in rows]
        allowed_set = set(allowed_list)
        missing = [t for t in normalized if t not in allowed_set]
        if missing:
            details: list[str] = []
            for t in missing:
                sugg = suggest_similar_tags(t, allowed_list, limit=3)
                if sugg:
                    details.append(f"'{t}' (did you mean: {', '.join(sugg)}?)")
                else:
                    details.append(f"'{t}'")
            sample = ", ".join(allowed_list[:20]) if allowed_list else "(none yet)"
            raise ValueError(
                f"Unknown tag(s): {'; '.join(details)}. "
                f"Allowed tags for this account: {sample}. "
                "Ask the user for confirmation before creating a new tag."
            )
        return normalized, truncated

    def validate_tags(
        self,
        raw_tags: list[str] | None,
        *,
        owner_id: str = DEFAULT_OWNER_ID,
    ) -> list[str]:
        """Validate normalized tags strictly against the owner's user_tag allowlist."""
        with self._connect() as con:
            tags, _ = self._validate_tags_in_con(con, owner_id, raw_tags)
            con.commit()
        return tags

    def list_scopes(self, owner_id: str = DEFAULT_OWNER_ID) -> dict[str, Any]:
        """List scopes configured for owner_id (seeding defaults on first use)."""
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        with self._connect() as con:
            self._ensure_owner_scopes(con, clean_owner)
            rows = con.execute(
                """
                SELECT s.name, s.description, s.created_at,
                       (SELECT COUNT(*) FROM memory m
                        WHERE m.owner_id = s.owner_id AND m.scope = s.name AND m.status = 'active') AS memory_count
                FROM user_scope s
                WHERE s.owner_id = %s
                ORDER BY s.name ASC
                """,
                (clean_owner,),
            ).fetchall()
            con.commit()
        scopes = [
            {
                "name": str(r["name"]),
                "description": str(r["description"]),
                "memory_count": int(r["memory_count"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]
        return {"count": len(scopes), "scopes": scopes}

    def create_scope(
        self,
        owner_id: str,
        name: str,
        description: str = "",
    ) -> dict[str, Any]:
        """Create a new scope for owner_id."""
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        clean_name = normalize_scope_name(name)
        clean_desc = (description or "").strip()
        now = normalize_ts_utc(None)
        with self._connect() as con:
            self._ensure_owner_scopes(con, clean_owner)
            if con.execute(
                "SELECT 1 FROM user_scope WHERE owner_id = %s AND name = %s",
                (clean_owner, clean_name),
            ).fetchone():
                raise ValueError(f"Scope '{clean_name}' already exists for this account")
            con.execute(
                """
                INSERT INTO user_scope (owner_id, name, description, created_at)
                VALUES (%s, %s, %s, %s)
                """,
                (clean_owner, clean_name, clean_desc, now),
            )
            con.commit()
        return {
            "created": True,
            "name": clean_name,
            "description": clean_desc,
            "created_at": now,
        }

    def update_scope(
        self,
        owner_id: str,
        name: str,
        description: str,
    ) -> dict[str, Any]:
        """Update the description of an existing scope for owner_id."""
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        clean_name = normalize_scope_name(name)
        clean_desc = (description or "").strip()
        with self._connect() as con:
            self._ensure_owner_scopes(con, clean_owner)
            cur = con.execute(
                "UPDATE user_scope SET description = %s WHERE owner_id = %s AND name = %s",
                (clean_desc, clean_owner, clean_name),
            )
            if cur.rowcount == 0:
                raise ValueError(f"Scope '{clean_name}' not found for this account")
            con.commit()
        return {
            "updated": True,
            "name": clean_name,
            "description": clean_desc,
        }

    def merge_scope(
        self,
        owner_id: str,
        source_name: str,
        target_name: str,
    ) -> dict[str, Any]:
        """Merge source_name into existing target_name across all memories owned by owner_id."""
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        src = normalize_scope_name(source_name)
        dst = normalize_scope_name(target_name)
        if src == dst:
            raise ValueError("source_name and target_name must be different")
        with self._connect() as con:
            self._ensure_owner_scopes(con, clean_owner)
            if con.execute(
                "SELECT 1 FROM user_scope WHERE owner_id = %s AND name = %s",
                (clean_owner, dst),
            ).fetchone() is None:
                raise ValueError(f"Target scope '{dst}' does not exist for this account")
            cur = con.execute(
                "UPDATE memory SET scope = %s WHERE owner_id = %s AND scope = %s",
                (dst, clean_owner, src),
            )
            updated = int(cur.rowcount)
            con.execute(
                "DELETE FROM user_scope WHERE owner_id = %s AND name = %s",
                (clean_owner, src),
            )
            con.commit()
        return {
            "source_scope": src,
            "target_scope": dst,
            "memories_updated": updated,
        }

    def delete_scope(self, owner_id: str, name: str) -> dict[str, Any]:
        """Delete an unused scope for owner_id (refuses if any memory still uses it)."""
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        clean_name = normalize_scope_name(name)
        with self._connect() as con:
            self._ensure_owner_scopes(con, clean_owner)
            cnt_row = con.execute(
                "SELECT COUNT(*) AS c FROM memory WHERE owner_id = %s AND scope = %s",
                (clean_owner, clean_name),
            ).fetchone()
            in_use = int(cnt_row["c"]) if cnt_row else 0
            if in_use > 0:
                raise ValueError(
                    f"Cannot delete scope '{clean_name}': {in_use} memory row(s) still reference it. "
                    "Merge it into another scope first."
                )
            cur = con.execute(
                "DELETE FROM user_scope WHERE owner_id = %s AND name = %s",
                (clean_owner, clean_name),
            )
            if cur.rowcount == 0:
                raise ValueError(f"Scope '{clean_name}' not found for this account")
            con.commit()
        return {"deleted": True, "name": clean_name}

    def _safe_embed_one(self, title: str, body: str) -> list[float] | None:
        if self.embedder is None:
            return None
        try:
            raw = self.embedder.embed_documents([f"{title}\n\n{body}"])[0]
            return normalize_vector(raw)
        except Exception as exc:
            logger.warning("Embedding unavailable during PostgreSQL write: %s", exc)
            return None

    def _resolve_uid_row(
        self,
        con: psycopg.Connection[dict[str, Any]],
        uid_prefix: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
        require_write: bool = False,
        for_update: bool = False,
    ) -> dict[str, Any]:
        clean = uid_prefix.strip()
        if not clean:
            raise ValueError("uid must not be empty")
        lock_sql = " FOR UPDATE" if for_update else ""
        exact = con.execute(
            f"""
            SELECT id, uid, ts, scope, title, body, sha256, src, created_at,
                   status, supersedes_uid, superseded_by_uid, owner_id, visibility
            FROM memory
            WHERE uid = %s{lock_sql}
            """,
            (clean,),
        ).fetchone()
        if exact is not None:
            if require_write:
                self._ensure_write_access(con, exact, principal_id, is_admin)
            else:
                self._ensure_read_access(con, exact, principal_id, is_admin)
            return exact
        vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="m")
        matches = con.execute(
            f"""
            SELECT m.id, m.uid, m.ts, m.scope, m.title, m.body, m.sha256, m.src, m.created_at,
                   m.status, m.supersedes_uid, m.superseded_by_uid, m.owner_id, m.visibility
            FROM memory m
            WHERE m.uid LIKE %s ESCAPE '\\'{vis_sql}
            LIMIT 5{lock_sql}
            """,
            [f"{_escape_like(clean)}%", *vis_params],
        ).fetchall()
        if not matches:
            raise ValueError(f"Memory not found for uid '{clean}'")
        if len(matches) > 1:
            raise ValueError(f"Ambiguous uid prefix '{clean}' ({len(matches)}+ matches)")
        row = matches[0]
        if require_write:
            self._ensure_write_access(con, row, principal_id, is_admin)
        return row

    def _auto_weave_one(
        self,
        con: psycopg.Connection[dict[str, Any]],
        memory_id: int,
        vec: list[float],
        max_links: int = 3,
        min_similarity: float = 0.45,
        owner_id: str | None = None,
    ) -> None:
        if self.embedder is None:
            return
        self._enable_hnsw_iterative_scan(con)
        owner_clause = " AND owner_id = %s" if owner_id is not None else ""
        params: list[Any] = [vec, memory_id, self.embedder.model_name]
        if owner_id is not None:
            params.append(owner_id)
        params.extend([vec, max_links])
        neighbors = con.execute(
            f"""
            SELECT id, 1.0 - (embedding <=> %s::vector) AS similarity
            FROM memory
            WHERE embedding IS NOT NULL AND id != %s AND status = 'active'
              AND embedding_model = %s{owner_clause}
            ORDER BY embedding <=> %s::vector ASC
            LIMIT %s
            """,
            params,
        ).fetchall()
        now = datetime.now(UTC).isoformat(timespec="seconds")
        edges: list[tuple[int, int, float, str]] = []
        for r in neighbors:
            sim = float(r["similarity"])
            if sim < min_similarity:
                continue
            other_id = int(r["id"])
            sim_val = round(sim, 4)
            edges.append((memory_id, other_id, sim_val, now))
            edges.append((other_id, memory_id, sim_val, now))
        if edges:
            with con.cursor() as cur:
                cur.executemany(
                    """
                    INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at)
                    VALUES (%s, %s, %s, 'semantic', %s)
                    ON CONFLICT (src_id, dst_id) DO UPDATE SET
                        similarity = GREATEST(memory_link.similarity, EXCLUDED.similarity),
                        created_at = EXCLUDED.created_at
                    """,
                    edges,
                )

    def _existing_idempotent_row(
        self,
        con: psycopg.Connection[dict[str, Any]],
        clean_owner: str,
        clean_idem: str | None,
        digest_hex: str,
    ) -> dict[str, Any] | None:
        if clean_idem is not None:
            existing = con.execute(
                """
                SELECT uid, ts, scope, title, status, owner_id, visibility
                FROM memory
                WHERE owner_id = %s AND idempotency_key = %s
                """,
                (clean_owner, clean_idem),
            ).fetchone()
            if existing is not None:
                existing_tags = self._tags_for_uids(con, [str(existing["uid"])]).get(
                    str(existing["uid"]), []
                )
                return {
                    "created": False,
                    "reason": "idempotency_key",
                    **dict(existing),
                    "tags": existing_tags,
                }
        existing_hash = con.execute(
            """
            SELECT uid, ts, scope, title, status, owner_id, visibility
            FROM memory
            WHERE owner_id = %s AND sha256 = %s
            """,
            (clean_owner, digest_hex),
        ).fetchone()
        if existing_hash is not None:
            existing_tags = self._tags_for_uids(con, [str(existing_hash["uid"])]).get(
                str(existing_hash["uid"]), []
            )
            return {
                "created": False,
                "reason": "sha256",
                **dict(existing_hash),
                "tags": existing_tags,
            }
        return None

    def append(
        self,
        title: str,
        body: str,
        scope: str = "journal",
        ts: str | None = None,
        idempotency_key: str | None = None,
        src: str = "mcp",
        dedup_threshold: float | None = None,
        on_duplicate: str = "warn",
        tags: list[str] | None = None,
        owner_id: str = DEFAULT_OWNER_ID,
        visibility: str = "private",
    ) -> dict[str, Any]:
        """Insert a memory entry idempotently with strict per-owner scope/tag checks, UTC ts, resilient embedding & semantic dedup."""
        clean_title = title.strip()
        clean_body = body.strip()
        if not clean_title or not clean_body:
            raise ValueError("title and body must not be empty")

        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        clean_visibility = normalize_visibility(visibility)

        dup_policy = (on_duplicate or "warn").strip().lower()
        if dup_policy not in DUPLICATE_POLICIES:
            raise ValueError(f"on_duplicate must be one of: {', '.join(DUPLICATE_POLICIES)}")
        eff_threshold = self.dedup_threshold if dedup_threshold is None else float(dedup_threshold)

        now_utc = datetime.now(UTC)
        entry_ts = normalize_ts_utc(ts)
        created_at = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        clean_idem = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None

        with self._connect() as con:
            clean_scope = self._validate_scope_in_con(con, clean_owner, scope)
            final_tags, tags_truncated = self._validate_tags_in_con(con, clean_owner, tags)
            digest_hex = hashlib.sha256(
                f"{clean_scope}\n{clean_title}\n{clean_body}".encode()
            ).hexdigest()
            hit = self._existing_idempotent_row(con, clean_owner, clean_idem, digest_hex)
            if hit is not None:
                return hit
            con.commit()

        # Compute embedding outside DB connection to avoid holding pool slots during HTTP calls.
        vec = self._safe_embed_one(clean_title, clean_body)
        similar_memories: list[dict[str, Any]] = []
        uid_seed = digest_hex if clean_owner == DEFAULT_OWNER_ID else hashlib.sha256(
            f"{clean_owner}\n{digest_hex}".encode()
        ).hexdigest()

        # Reuse a single pooled connection for dedup check, row commit, and post-commit vector write.
        with self._connect() as con:
            if vec is not None and self.embedder is not None and eff_threshold > 0.0 and dup_policy in ("warn", "skip"):
                self._enable_hnsw_iterative_scan(con)
                cands = con.execute(
                    """
                    SELECT uid, ts, scope, title,
                           1.0 - (embedding <=> %s::vector) AS similarity
                    FROM memory
                    WHERE embedding IS NOT NULL AND status = 'active'
                      AND owner_id = %s AND embedding_model = %s
                    ORDER BY embedding <=> %s::vector ASC
                    LIMIT 3
                    """,
                    (vec, clean_owner, self.embedder.model_name, vec),
                ).fetchall()
                for r in cands:
                    sim = float(r["similarity"])
                    if sim >= eff_threshold:
                        similar_memories.append(
                            {
                                "uid": r["uid"],
                                "ts": r["ts"],
                                "scope": r["scope"],
                                "title": r["title"],
                                "similarity": round(sim, 4),
                            }
                        )
                if similar_memories and dup_policy == "skip":
                    return {
                        "created": False,
                        "reason": "semantic_duplicate",
                        "uid": similar_memories[0]["uid"],
                        "title": similar_memories[0]["title"],
                        "similar_memories": similar_memories,
                    }

            # Commit the memory row first so an embedder failure never loses a write.
            uid = self._allocate_uid(con, uid_seed)
            try:
                with con.transaction():
                    row = con.execute(
                        """
                        INSERT INTO memory (
                            uid, ts, scope, title, body, sha256, idempotency_key, src,
                            created_at, status, owner_id, visibility
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'active', %s, %s)
                        RETURNING id
                        """,
                        (
                            uid,
                            entry_ts,
                            clean_scope,
                            clean_title,
                            clean_body,
                            digest_hex,
                            clean_idem,
                            src,
                            created_at,
                            clean_owner,
                            clean_visibility,
                        ),
                    ).fetchone()
                    assert row is not None
                    memory_id = int(row["id"])
                    self._insert_memory_tags(con, uid, final_tags)
                con.commit()
            except psycopg.errors.UniqueViolation:
                con.rollback()
                retry_hit = self._existing_idempotent_row(con, clean_owner, clean_idem, digest_hex)
                if retry_hit is not None:
                    return retry_hit
                raise

            embedded = False
            if vec is not None and self.embedder is not None:
                try:
                    con.execute(
                        "UPDATE memory SET embedding = %s, embedding_model = %s WHERE id = %s",
                        (vec, self.embedder.model_name, memory_id),
                    )
                    self._auto_weave_one(con, memory_id, vec, owner_id=clean_owner)
                    con.commit()
                    embedded = True
                except Exception as exc:
                    con.rollback()
                    logger.warning("Post-commit pgvector update failed for %s: %s", uid, exc)

        result: dict[str, Any] = {
            "created": True,
            "uid": uid,
            "ts": entry_ts,
            "scope": clean_scope,
            "status": "active",
            "owner_id": clean_owner,
            "visibility": clean_visibility,
            "title": clean_title,
            "tags": final_tags,
            "sha256": digest_hex,
            "embedded": embedded,
        }
        if similar_memories:
            result["similar_memories"] = similar_memories
        if tags_truncated:
            result["tags_truncated"] = True
        return result

    def supersede(
        self,
        target_uid: str,
        title: str | None = None,
        body: str | None = None,
        scope: str | None = None,
        ts: str | None = None,
        tags: list[str] | None = None,
        attach_asset_uids: list[str] | None = None,
        detach_asset_uids: list[str] | None = None,
        replace_assets: bool = False,
        src: str = "mcp",
        visibility: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Create a new active memory that supersedes target_uid while preserving immutable history."""
        now_utc = datetime.now(UTC)
        created_at = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

        with self._connect() as con:
            target = self._resolve_uid_row(
                con,
                target_uid,
                principal_id=principal_id,
                is_admin=is_admin,
                require_write=True,
                for_update=True,
            )
            if target["status"] == "superseded":
                raise ValueError(
                    f"Memory '{target['uid']}' is already superseded by '{target['superseded_by_uid']}'."
                )

            target_owner = str(target["owner_id"])
            target_visibility = str(target["visibility"])
            new_visibility = (
                target_visibility
                if visibility is None
                else normalize_visibility(visibility)
            )
            if (
                new_visibility != target_visibility
                and principal_id
                and not is_admin
                and target_owner != principal_id
            ):
                raise PermissionError("Only the owner or an admin can change memory visibility.")

            new_title = target["title"] if title is None else title.strip()
            new_body = target["body"] if body is None else body.strip()
            if not new_title or not new_body:
                raise ValueError("title and body must not be empty")

            if scope is None:
                clean_scope = str(target["scope"])
            else:
                try:
                    clean_scope = self._validate_scope_in_con(con, target_owner, scope)
                except ValueError:
                    if principal_id is not None and not is_admin and principal_id != target_owner:
                        raise ValueError("Invalid scope for target memory owner") from None
                    raise
            entry_ts = normalize_ts_utc(str(target["ts"]) if (ts is None or not ts.strip()) else ts.strip())

            if tags is None:
                final_tags = self._tags_for_uids(con, [target["uid"]]).get(target["uid"], [])
                tags_truncated = False
            else:
                try:
                    final_tags, tags_truncated = self._validate_tags_in_con(con, target_owner, tags)
                except ValueError:
                    if principal_id is not None and not is_admin and principal_id != target_owner:
                        raise ValueError("Invalid tags for target memory owner") from None
                    raise

            digest_hex = hashlib.sha256(
                f"{clean_scope}\n{new_title}\n{new_body}".encode()
            ).hexdigest()
            if con.execute(
                "SELECT 1 FROM memory WHERE owner_id = %s AND sha256 = %s",
                (target_owner, digest_hex),
            ).fetchone():
                digest_hex = hashlib.sha256(
                    f"{digest_hex}\nsupersedes:{target['uid']}".encode()
                ).hexdigest()
                salt = 1
                while con.execute(
                    "SELECT 1 FROM memory WHERE owner_id = %s AND sha256 = %s",
                    (target_owner, digest_hex),
                ).fetchone():
                    salt += 1
                    digest_hex = hashlib.sha256(
                        f"{digest_hex}\n{salt}".encode()
                    ).hexdigest()

            new_uid = self._allocate_uid(con, digest_hex)
            try:
                with con.transaction():
                    row = con.execute(
                        """
                        INSERT INTO memory (
                            uid, ts, scope, title, body, sha256, idempotency_key, src, created_at,
                            status, supersedes_uid, superseded_by_uid, owner_id, visibility
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, NULL, %s, %s, 'active', %s, NULL, %s, %s)
                        RETURNING id
                        """,
                        (
                            new_uid,
                            entry_ts,
                            clean_scope,
                            new_title,
                            new_body,
                            digest_hex,
                            src,
                            created_at,
                            target["uid"],
                            target_owner,
                            new_visibility,
                        ),
                    ).fetchone()
                    assert row is not None
                    new_id = int(row["id"])

                    con.execute(
                        "UPDATE memory SET status = 'superseded', superseded_by_uid = %s WHERE id = %s",
                        (new_uid, target["id"]),
                    )
                    self._insert_memory_tags(con, new_uid, final_tags)
            except psycopg.errors.UniqueViolation as exc:
                raise ValueError(
                    f"Memory '{target['uid']}' is already superseded (concurrent update)."
                ) from exc

            # Inherit resource grants on supersede so sharing stays intact.
            con.execute(
                """
                INSERT INTO resource_grant
                    (resource_type, resource_uid, grantee_principal_id, permission, created_at)
                SELECT 'memory', %s, grantee_principal_id, permission, %s
                FROM resource_grant
                WHERE resource_type = 'memory' AND resource_uid = %s
                ON CONFLICT (resource_type, resource_uid, grantee_principal_id) DO NOTHING
                """,
                (new_uid, created_at, target["uid"]),
            )

            if not replace_assets:
                con.execute(
                    """
                    INSERT INTO memory_asset (memory_uid, asset_uid, role, created_at)
                    SELECT %s, asset_uid, role, %s
                    FROM memory_asset
                    WHERE memory_uid = %s
                    ON CONFLICT (memory_uid, asset_uid) DO NOTHING
                    """,
                    (new_uid, created_at, target["uid"]),
                )

            detach_list = [u.strip() for u in (detach_asset_uids or []) if u and u.strip()]
            if detach_list:
                con.execute(
                    "DELETE FROM memory_asset WHERE memory_uid = %s AND asset_uid = ANY(%s)",
                    (new_uid, detach_list),
                )

            for a_uid in attach_asset_uids or []:
                clean_a = a_uid.strip() if isinstance(a_uid, str) else ""
                if not clean_a:
                    continue
                con.execute(
                    """
                    INSERT INTO memory_asset (memory_uid, asset_uid, role, created_at)
                    VALUES (%s, %s, 'attachment', %s)
                    ON CONFLICT (memory_uid, asset_uid) DO NOTHING
                    """,
                    (new_uid, clean_a, created_at),
                )

            final_asset_uids = [
                r["asset_uid"]
                for r in con.execute(
                    "SELECT asset_uid FROM memory_asset WHERE memory_uid = %s ORDER BY created_at ASC, asset_uid ASC",
                    (new_uid,),
                ).fetchall()
            ]
            con.commit()

        vec = self._safe_embed_one(new_title, new_body)
        embedded = False
        if vec is not None and self.embedder is not None:
            try:
                with self._connect() as con:
                    con.execute(
                        "UPDATE memory SET embedding = %s, embedding_model = %s WHERE id = %s",
                        (vec, self.embedder.model_name, new_id),
                    )
                    self._auto_weave_one(con, new_id, vec, owner_id=target_owner)
                    con.commit()
                embedded = True
            except Exception as exc:
                logger.warning("Post-commit pgvector update failed for superseded %s: %s", new_uid, exc)

        result: dict[str, Any] = {
            "created": True,
            "uid": new_uid,
            "supersedes_uid": target["uid"],
            "ts": entry_ts,
            "scope": clean_scope,
            "status": "active",
            "owner_id": target_owner,
            "visibility": new_visibility,
            "title": new_title,
            "tags": final_tags,
            "asset_uids": final_asset_uids,
            "sha256": digest_hex,
            "embedded": embedded,
        }
        if tags_truncated:
            result["tags_truncated"] = True
        return result

    def search(
        self,
        query: str,
        limit: int = 8,
        mode: str = "relevant",
        scope: str | None = None,
        include_superseded: bool = False,
        tag: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Search memories using hybrid RRF (tsvector + pgvector), semantic, lexical, or recent mode."""
        clean_mode = (mode or "relevant").strip().lower()
        if clean_mode not in SEARCH_MODES:
            raise ValueError(f"mode must be one of: {', '.join(SEARCH_MODES)}")
        clean_query = query.strip()
        if not clean_query:
            raise ValueError("query must not be empty")
        clamped_limit = max(1, min(int(limit), 25))

        strategy = clean_mode
        if clean_mode == "relevant":
            strategy = "hybrid" if self.embedder is not None else "lexical"
        if strategy in ("semantic", "hybrid") and self.embedder is None:
            raise ValueError(f"mode '{clean_mode}' requires an embeddings provider")

        scope_sql = " AND scope = %s" if (scope and scope.strip()) else ""
        scope_params: list[Any] = [scope.strip().lower()] if (scope and scope.strip()) else []
        status_sql = self._status_sql(include_superseded, alias="")
        vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="memory")
        raw_tag = tag.strip() if tag else ""
        has_tag_filter = bool(raw_tag)
        norm_tag = normalize_tag(raw_tag) if has_tag_filter else ""
        if has_tag_filter and not norm_tag:
            if strategy == "recent":
                return {"query": clean_query, "mode": clean_mode, "count": 0, "results": []}
            return {"query": clean_query, "mode": clean_mode, "strategy": strategy, "count": 0, "results": []}
        tag_sql = (
            " AND EXISTS (SELECT 1 FROM memory_tag mt WHERE mt.memory_uid = memory.uid AND mt.tag = %s)"
            if norm_tag
            else ""
        )
        tag_params: list[Any] = [norm_tag] if norm_tag else []

        filter_sql = scope_sql + status_sql + tag_sql + vis_sql
        filter_params = [*scope_params, *tag_params, *vis_params]
        cand_limit = max(clamped_limit * 5, 50)

        if strategy == "recent":
            with self._connect() as con:
                rows = con.execute(
                    f"""
                    SELECT uid, ts, scope, status, owner_id, visibility, title, body
                    FROM memory
                    WHERE tsv @@ plainto_tsquery('simple', %s){filter_sql}
                    ORDER BY ts DESC, id DESC
                    LIMIT %s
                    """,
                    [clean_query, *filter_params, clamped_limit],
                ).fetchall()
                tag_map = self._tags_for_uids(con, [r["uid"] for r in rows])
            results = [
                {**self._result_item(r, tag_map.get(r["uid"], [])), "matched_by": ["lexical"]}
                for r in rows
            ]
            return {"query": clean_query, "mode": clean_mode, "count": len(results), "results": results}

        # Compute query embedding outside DB connection to avoid holding pool slots during HTTP calls.
        q_vec: list[float] | None = None
        degraded: str | None = None
        if strategy in ("hybrid", "semantic") and self.embedder is not None:
            try:
                q_vec = normalize_vector(self.embedder.embed_query(clean_query))
            except Exception as exc:
                if strategy == "semantic":
                    if isinstance(exc, EmbeddingError):
                        raise
                    raise EmbeddingError(str(exc)) from exc
                logger.warning("Semantic branch unavailable, falling back to lexical: %s", exc)
                degraded = f"semantic search unavailable, lexical only: {exc}"

        lex_rows: list[dict[str, Any]] = []
        vec_rows: list[dict[str, Any]] = []
        with self._connect() as con:
            if strategy in ("hybrid", "lexical"):
                raw_lex = con.execute(
                    f"""
                    SELECT uid, ts, scope, status, owner_id, visibility, title, body,
                           ts_rank_cd(tsv, plainto_tsquery('simple', %s)) AS lex_rank
                    FROM memory
                    WHERE tsv @@ plainto_tsquery('simple', %s){filter_sql}
                    ORDER BY lex_rank DESC, ts DESC, id DESC
                    LIMIT %s
                    """,
                    [clean_query, clean_query, *filter_params, cand_limit],
                ).fetchall()
                lex_rows = [self._result_item(r) for r in raw_lex]

            if q_vec is not None and self.embedder is not None:
                try:
                    self._enable_hnsw_iterative_scan(con)
                    raw_vec = con.execute(
                        f"""
                        SELECT uid, ts, scope, status, owner_id, visibility, title, body,
                               1.0 - (embedding <=> %s::vector) AS similarity
                        FROM memory
                        WHERE embedding IS NOT NULL AND embedding_model = %s{filter_sql}
                        ORDER BY embedding <=> %s::vector ASC, ts DESC
                        LIMIT %s
                        """,
                        [q_vec, self.embedder.model_name, *filter_params, q_vec, cand_limit],
                    ).fetchall()
                    vec_rows = [
                        {
                            **self._result_item(r),
                            "vector_similarity": round(float(r["similarity"]), 4),
                        }
                        for r in raw_vec
                    ]
                except Exception as exc:
                    if strategy == "semantic":
                        if isinstance(exc, EmbeddingError):
                            raise
                        raise EmbeddingError(str(exc)) from exc
                    logger.warning("Semantic branch unavailable, falling back to lexical: %s", exc)
                    degraded = f"semantic search unavailable, lexical only: {exc}"

            if strategy == "lexical":
                results = [{**r, "matched_by": ["lexical"]} for r in lex_rows[:clamped_limit]]
            elif strategy == "semantic":
                results = [{**r, "matched_by": ["vector"]} for r in vec_rows[:clamped_limit]]
            else:
                results = fuse_rrf(lex_rows, vec_rows, limit=clamped_limit)

            if results:
                tag_map = self._tags_for_uids(con, [r["uid"] for r in results])
                for item in results:
                    item["tags"] = tag_map.get(item["uid"], [])

        response: dict[str, Any] = {
            "query": clean_query,
            "mode": clean_mode,
            "strategy": strategy,
            "count": len(results),
            "results": results,
        }
        if degraded is not None:
            response["degraded"] = degraded
        return response

    def get(
        self,
        uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Return the complete memory entry for a uid or unique prefix."""
        with self._connect() as con:
            row = self._resolve_uid_row(con, uid, principal_id=principal_id, is_admin=is_admin)
            tags = self._tags_for_uids(con, [row["uid"]]).get(row["uid"], [])
            asset_links = self._asset_links_for_uid(con, row["uid"])
        return {
            "uid": row["uid"],
            "ts": row["ts"],
            "scope": row["scope"],
            "status": row["status"],
            "supersedes_uid": row["supersedes_uid"],
            "superseded_by_uid": row["superseded_by_uid"],
            "owner_id": row["owner_id"],
            "visibility": row["visibility"],
            "title": row["title"],
            "body": row["body"],
            "tags": tags,
            "asset_links": asset_links,
            "sha256": row["sha256"],
            "src": row["src"],
            "created_at": row["created_at"],
        }

    def index(
        self,
        limit: int = 30,
        offset: int = 0,
        scope: str | None = None,
        include_superseded: bool = False,
        tag: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
        include_facets: bool = True,
    ) -> dict[str, Any]:
        """Return a compact low-token overview (total, scopes, top_tags, and titles only)."""
        clamped_limit = max(1, min(int(limit), 100))
        clamped_offset = max(0, int(offset))
        clean_scope = scope.strip().lower() if (scope and scope.strip()) else None

        status_sql = self._status_sql(include_superseded, alias="memory")
        vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="memory")
        base_where = f"WHERE 1=1{status_sql}{vis_sql}"
        base_params = list(vis_params)

        where_parts = ["1=1"]
        params: list[Any] = []
        if not include_superseded:
            where_parts.append("memory.status = 'active'")
        if clean_scope:
            where_parts.append("memory.scope = %s")
            params.append(clean_scope)
        raw_tag = tag.strip() if tag else ""
        has_tag_filter = bool(raw_tag)
        norm_tag = normalize_tag(raw_tag) if has_tag_filter else ""
        if has_tag_filter and not norm_tag:
            where_parts.append("FALSE")
        elif norm_tag:
            where_parts.append(
                "EXISTS (SELECT 1 FROM memory_tag mt WHERE mt.memory_uid = memory.uid AND mt.tag = %s)"
            )
            params.append(norm_tag)
        if vis_sql:
            where_parts.append(vis_sql.removeprefix(" AND "))
            params.extend(vis_params)

        status_sql_m = self._status_sql(include_superseded, alias="m")
        vis_sql_m, vis_params_m = self._visibility_sql(principal_id, is_admin, alias="m")

        with self._connect() as con:
            total_row = con.execute(f"SELECT COUNT(*) AS c FROM memory {base_where}", base_params).fetchone()
            total = int(total_row["c"]) if total_row else 0
            scopes_dict: dict[str, int] = {}
            top_tags: list[dict[str, Any]] = []
            if include_facets:
                scope_rows = con.execute(
                    f"SELECT scope, COUNT(*) AS cnt FROM memory {base_where} GROUP BY scope ORDER BY cnt DESC, scope ASC",
                    base_params,
                ).fetchall()
                scopes_dict = {r["scope"]: int(r["cnt"]) for r in scope_rows}

                top_tag_where = f"WHERE 1=1{status_sql_m}{vis_sql_m}"
                top_tag_params: list[Any] = list(vis_params_m)
                if clean_scope:
                    top_tag_where += " AND m.scope = %s"
                    top_tag_params.append(clean_scope)
                top_tag_rows = con.execute(
                    f"""
                    SELECT mt.tag, COUNT(*) AS cnt
                    FROM memory_tag mt
                    JOIN memory m ON m.uid = mt.memory_uid
                    {top_tag_where}
                    GROUP BY mt.tag
                    ORDER BY cnt DESC, mt.tag ASC
                    LIMIT 15
                    """,
                    top_tag_params,
                ).fetchall()
                top_tags = [{"tag": r["tag"], "count": int(r["cnt"])} for r in top_tag_rows]

            params.extend([clamped_limit, clamped_offset])
            rows = con.execute(
                f"""
                SELECT uid, ts, scope, status, owner_id, visibility, title
                FROM memory
                WHERE {' AND '.join(where_parts)}
                ORDER BY ts DESC, id DESC
                LIMIT %s OFFSET %s
                """,
                params,
            ).fetchall()
            tag_map = self._tags_for_uids(con, [r["uid"] for r in rows])

        entries = [
            {**r, "tags": tag_map.get(r["uid"], [])}
            for r in rows
        ]
        return {
            "total": total,
            "scopes": scopes_dict,
            "top_tags": top_tags,
            "count": len(entries),
            "offset": clamped_offset,
            "entries": entries,
        }

    def around(
        self,
        uid: str,
        window: int = 2,
        include_superseded: bool = False,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Return chronological context entries before and after a target memory via bounded keyset queries."""
        clamped_window = max(1, min(int(window), 10))
        with self._connect() as con:
            target = self._resolve_uid_row(con, uid, principal_id=principal_id, is_admin=is_admin)
            status_sql = self._status_sql(include_superseded, alias="memory")
            vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="memory")
            t_ts = target["ts"]
            t_id = int(target["id"])

            before = con.execute(
                f"""
                SELECT id, uid, ts, scope, status, owner_id, visibility, title, body
                FROM memory
                WHERE (ts, id) < (%s, %s){status_sql}{vis_sql}
                ORDER BY ts DESC, id DESC
                LIMIT %s
                """,
                [t_ts, t_id, *vis_params, clamped_window],
            ).fetchall()
            before.reverse()

            after = con.execute(
                f"""
                SELECT id, uid, ts, scope, status, owner_id, visibility, title, body
                FROM memory
                WHERE (ts, id) > (%s, %s){status_sql}{vis_sql}
                ORDER BY ts ASC, id ASC
                LIMIT %s
                """,
                [t_ts, t_id, *vis_params, clamped_window],
            ).fetchall()

            slice_rows = [*before, target, *after]
            tag_map = self._tags_for_uids(con, [r["uid"] for r in slice_rows])

        items = [
            {
                **self._result_item(r, tag_map.get(r["uid"], [])),
                "is_target": int(r["id"]) == t_id,
            }
            for r in slice_rows
        ]
        return {"target_uid": target["uid"], "window": clamped_window, "entries": items}

    def digest(
        self,
        budget: int = 400,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Return 1 random older active memory (serendipity) + up to 3 recent active memories within char budget."""
        clamped_budget = max(100, min(int(budget), 1500))
        char_limit = clamped_budget * 4

        vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="memory")
        with self._connect() as con:
            recent_rows = con.execute(
                f"""
                SELECT id, uid, ts, scope, status, owner_id, visibility, title, body
                FROM memory
                WHERE status = 'active'{vis_sql}
                ORDER BY ts DESC, id DESC
                LIMIT 3
                """,
                vis_params,
            ).fetchall()
            recent_ids = [r["id"] for r in recent_rows]
            serendipity = None
            if recent_ids:
                cnt_row = con.execute(
                    f"""
                    SELECT COUNT(*) AS c
                    FROM memory
                    WHERE status = 'active' AND NOT (id = ANY(%s)){vis_sql}
                    """,
                    [recent_ids, *vis_params],
                ).fetchone()
                older_count = int(cnt_row["c"]) if cnt_row else 0
                if older_count > 0:
                    rand_offset = random.randrange(older_count)
                    serendipity = con.execute(
                        f"""
                        SELECT id, uid, ts, scope, status, owner_id, visibility, title, body
                        FROM memory
                        WHERE status = 'active' AND NOT (id = ANY(%s)){vis_sql}
                        ORDER BY id ASC
                        LIMIT 1 OFFSET %s
                        """,
                        [recent_ids, *vis_params, rand_offset],
                    ).fetchone()

            uids = [r["uid"] for r in recent_rows]
            if serendipity is not None:
                uids.append(serendipity["uid"])
            tag_map = self._tags_for_uids(con, uids)

        items: list[dict[str, Any]] = []
        used_chars = 0

        def _append_item(row: dict[str, Any], role: str) -> None:
            nonlocal used_chars
            text = _snippet(row["body"], max_words=35)
            entry = {
                "role": role,
                "uid": row["uid"],
                "ts": row["ts"],
                "scope": row["scope"],
                "owner_id": row["owner_id"],
                "visibility": row["visibility"],
                "title": row["title"],
                "snippet": text,
                "tags": tag_map.get(row["uid"], []),
            }
            cost = len(row["title"]) + len(text) + 32
            if not items or used_chars + cost <= char_limit:
                items.append(entry)
                used_chars += cost

        if serendipity is not None:
            _append_item(serendipity, "serendipity")
        for row in recent_rows:
            _append_item(row, "recent")

        return {"budget": clamped_budget, "count": len(items), "digest": items}

    def link_asset(
        self,
        memory_uid: str,
        asset_uid: str,
        role: str = "attachment",
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Link a memory and an asset by stable UIDs."""
        clean_asset_uid = (asset_uid or "").strip()
        if not clean_asset_uid:
            raise ValueError("asset_uid must not be empty")
        clean_role = (role or "attachment").strip().lower()
        if clean_role not in MEMORY_ASSET_ROLES:
            raise ValueError(f"role must be one of: {', '.join(MEMORY_ASSET_ROLES)}")
        now = datetime.now(UTC).isoformat(timespec="seconds")

        with self._connect() as con:
            mem = self._resolve_uid_row(
                con, memory_uid, principal_id=principal_id, is_admin=is_admin, require_write=True
            )
            con.execute(
                """
                INSERT INTO memory_asset (memory_uid, asset_uid, role, created_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (memory_uid, asset_uid) DO UPDATE SET
                    role = EXCLUDED.role,
                    created_at = EXCLUDED.created_at
                """,
                (mem["uid"], clean_asset_uid, clean_role, now),
            )
            con.commit()
        return {
            "linked": True,
            "memory_uid": mem["uid"],
            "asset_uid": clean_asset_uid,
            "role": clean_role,
            "created_at": now,
        }

    def unlink_asset(
        self,
        memory_uid: str,
        asset_uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Remove a memory-to-asset link."""
        clean_asset_uid = (asset_uid or "").strip()
        if not clean_asset_uid:
            raise ValueError("asset_uid must not be empty")
        with self._connect() as con:
            mem = self._resolve_uid_row(
                con, memory_uid, principal_id=principal_id, is_admin=is_admin, require_write=True
            )
            cur = con.execute(
                "DELETE FROM memory_asset WHERE memory_uid = %s AND asset_uid = %s",
                (mem["uid"], clean_asset_uid),
            )
            con.commit()
        return {
            "unlinked": bool(cur.rowcount and cur.rowcount > 0),
            "memory_uid": mem["uid"],
            "asset_uid": clean_asset_uid,
        }

    def get_asset_links(
        self,
        memory_uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> list[dict[str, Any]]:
        """Return asset links for a memory UID or unique prefix."""
        with self._connect() as con:
            mem = self._resolve_uid_row(con, memory_uid, principal_id=principal_id, is_admin=is_admin)
            return self._asset_links_for_uid(con, mem["uid"])

    def get_memory_links_for_asset(
        self,
        asset_uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> list[dict[str, Any]]:
        """Return all memories linked to a given asset UID."""
        clean_asset_uid = (asset_uid or "").strip()
        if not clean_asset_uid:
            return []
        vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="m")
        with self._connect() as con:
            rows = con.execute(
                f"""
                SELECT m.uid, m.scope, m.title, m.ts, ma.role, m.status, m.owner_id, m.visibility
                FROM memory_asset ma
                JOIN memory m ON m.uid = ma.memory_uid
                WHERE ma.asset_uid = %s{vis_sql}
                ORDER BY m.ts DESC, m.id DESC
                """,
                [clean_asset_uid, *vis_params],
            ).fetchall()
        return [dict(r) for r in rows]

    def grant_access(
        self,
        resource_type: str,
        resource_uid: str,
        grantee_principal_id: str,
        permission: str = "read",
    ) -> dict[str, Any]:
        """Grant read or write access on a resource UID to a principal ID."""
        rtype = normalize_resource_type(resource_type)
        perm = normalize_permission(permission)
        grantee = (grantee_principal_id or "").strip()
        if not grantee:
            raise ValueError("grantee_principal_id must not be empty")
        now = datetime.now(UTC).isoformat(timespec="seconds")
        with self._connect() as con:
            uid = resource_uid.strip()
            if not uid:
                raise ValueError("resource_uid must not be empty")
            if rtype == "memory":
                row = self._resolve_uid_row(con, uid, is_admin=True)
                uid = str(row["uid"])
            con.execute(
                """
                INSERT INTO resource_grant
                    (resource_type, resource_uid, grantee_principal_id, permission, created_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (resource_type, resource_uid, grantee_principal_id) DO UPDATE SET
                    permission = EXCLUDED.permission,
                    created_at = EXCLUDED.created_at
                """,
                (rtype, uid, grantee, perm, now),
            )
            con.commit()
        return {
            "granted": True,
            "resource_type": rtype,
            "resource_uid": uid,
            "grantee_principal_id": grantee,
            "permission": perm,
            "created_at": now,
        }

    def revoke_access(
        self,
        resource_type: str,
        resource_uid: str,
        grantee_principal_id: str,
    ) -> dict[str, Any]:
        """Revoke a principal's explicit grant on a resource UID."""
        rtype = normalize_resource_type(resource_type)
        grantee = (grantee_principal_id or "").strip()
        if not grantee:
            raise ValueError("grantee_principal_id must not be empty")
        with self._connect() as con:
            uid = resource_uid.strip()
            if not uid:
                raise ValueError("resource_uid must not be empty")
            if rtype == "memory":
                row = self._resolve_uid_row(con, uid, is_admin=True)
                uid = str(row["uid"])
            cur = con.execute(
                """
                DELETE FROM resource_grant
                WHERE resource_type = %s AND resource_uid = %s AND grantee_principal_id = %s
                """,
                (rtype, uid, grantee),
            )
            con.commit()
        return {
            "revoked": bool(cur.rowcount and cur.rowcount > 0),
            "resource_type": rtype,
            "resource_uid": uid,
            "grantee_principal_id": grantee,
        }

    def list_grants(
        self,
        resource_type: str,
        resource_uid: str,
    ) -> list[dict[str, Any]]:
        """List explicit grants attached to a resource UID."""
        rtype = normalize_resource_type(resource_type)
        with self._connect() as con:
            uid = resource_uid.strip()
            if not uid:
                raise ValueError("resource_uid must not be empty")
            if rtype == "memory":
                row = self._resolve_uid_row(con, uid, is_admin=True)
                uid = str(row["uid"])
            rows = con.execute(
                """
                SELECT resource_type, resource_uid, grantee_principal_id, permission, created_at
                FROM resource_grant
                WHERE resource_type = %s AND resource_uid = %s
                ORDER BY created_at ASC, grantee_principal_id ASC
                """,
                (rtype, uid),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_linked_asset_uids(self) -> set[str]:
        """Return the set of distinct asset UIDs linked to any memory."""
        with self._connect() as con:
            rows = con.execute("SELECT DISTINCT asset_uid FROM memory_asset").fetchall()
        return {r["asset_uid"] for r in rows}

    def list_tags(
        self,
        limit: int = 50,
        *,
        owner_id: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
        extra_tag_counts: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """List per-owner tags with active memory counts and asset counts."""
        clamped_limit = max(1, min(int(limit), 500))
        eff_owner = (owner_id or "").strip()

        with self._connect() as con:
            if eff_owner:
                tag_rows = con.execute(
                    "SELECT tag, description, created_at FROM user_tag WHERE owner_id = %s",
                    (eff_owner,),
                ).fetchall()
                mem_rows = con.execute(
                    """
                    SELECT mt.tag, COUNT(*) AS cnt
                    FROM memory_tag mt
                    JOIN memory m ON m.uid = mt.memory_uid
                    WHERE m.status = 'active' AND m.owner_id = %s
                    GROUP BY mt.tag
                    """,
                    (eff_owner,),
                ).fetchall()
            else:
                if principal_id is not None and not is_admin:
                    tag_rows = con.execute(
                        "SELECT tag, description, created_at FROM user_tag WHERE owner_id = %s",
                        (principal_id,),
                    ).fetchall()
                else:
                    tag_rows = con.execute(
                        """
                        SELECT tag, MAX(description) AS description, MIN(created_at) AS created_at
                        FROM user_tag
                        GROUP BY tag
                        """
                    ).fetchall()
                vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="m")
                mem_rows = con.execute(
                    f"""
                    SELECT mt.tag, COUNT(*) AS cnt
                    FROM memory_tag mt
                    JOIN memory m ON m.uid = mt.memory_uid
                    WHERE m.status = 'active'{vis_sql}
                    GROUP BY mt.tag
                    """,
                    vis_params,
                ).fetchall()

        mem_counts = {str(r["tag"]): int(r["cnt"]) for r in mem_rows}
        asset_counts: dict[str, int] = {}
        for raw_t, cnt in (extra_tag_counts or {}).items():
            nt = normalize_tag(raw_t)
            if nt:
                asset_counts[nt] = asset_counts.get(nt, 0) + int(cnt)

        merged: dict[str, dict[str, Any]] = {}
        for r in tag_rows:
            t = str(r["tag"])
            mc = mem_counts.get(t, 0)
            ac = asset_counts.get(t, 0)
            merged[t] = {
                "tag": t,
                "description": str(r["description"]),
                "memory_count": mc,
                "asset_count": ac,
                "total_count": mc + ac,
                "created_at": str(r["created_at"]),
            }
        for t in set(mem_counts.keys()) | set(asset_counts.keys()):
            if t not in merged:
                mc = mem_counts.get(t, 0)
                ac = asset_counts.get(t, 0)
                merged[t] = {
                    "tag": t,
                    "description": "",
                    "memory_count": mc,
                    "asset_count": ac,
                    "total_count": mc + ac,
                    "created_at": "",
                }

        items = list(merged.values())
        items.sort(key=lambda item: (-int(item["total_count"]), str(item["tag"])))
        items = items[:clamped_limit]
        return {"count": len(items), "tags": items}

    def create_tag(
        self,
        owner_id: str,
        tag: str,
        description: str = "",
    ) -> dict[str, Any]:
        """Create a new allowed tag for owner_id."""
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        clean_tag = normalize_tag(tag)
        if not clean_tag:
            raise ValueError("tag must not be empty")
        clean_desc = (description or "").strip()
        now = normalize_ts_utc(None)
        with self._connect() as con:
            if con.execute(
                "SELECT 1 FROM user_tag WHERE owner_id = %s AND tag = %s",
                (clean_owner, clean_tag),
            ).fetchone():
                raise ValueError(f"Tag '{clean_tag}' already exists for this account")
            con.execute(
                """
                INSERT INTO user_tag (owner_id, tag, description, created_at)
                VALUES (%s, %s, %s, %s)
                """,
                (clean_owner, clean_tag, clean_desc, now),
            )
            con.commit()
        return {
            "created": True,
            "tag": clean_tag,
            "description": clean_desc,
            "created_at": now,
        }

    def update_tag(
        self,
        owner_id: str,
        tag: str,
        description: str,
    ) -> dict[str, Any]:
        """Update the description of an existing tag for owner_id."""
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        clean_tag = normalize_tag(tag)
        if not clean_tag:
            raise ValueError("tag must not be empty")
        clean_desc = (description or "").strip()
        with self._connect() as con:
            cur = con.execute(
                "UPDATE user_tag SET description = %s WHERE owner_id = %s AND tag = %s",
                (clean_desc, clean_owner, clean_tag),
            )
            if cur.rowcount == 0:
                raise ValueError(f"Tag '{clean_tag}' not found for this account")
            con.commit()
        return {
            "updated": True,
            "tag": clean_tag,
            "description": clean_desc,
        }

    def merge_tag(
        self,
        owner_id: str,
        old_tag: str,
        new_tag: str,
    ) -> dict[str, Any]:
        """Merge old_tag into existing new_tag across memories owned by owner_id."""
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        old = normalize_tag(old_tag)
        new = normalize_tag(new_tag)
        if not old or not new:
            raise ValueError("old_tag and new_tag must not be empty")
        if old == new:
            raise ValueError("old_tag and new_tag must be different")

        with self._connect() as con:
            if con.execute(
                "SELECT 1 FROM user_tag WHERE owner_id = %s AND tag = %s",
                (clean_owner, new),
            ).fetchone() is None:
                raise ValueError(f"Target tag '{new}' does not exist for this account")
            cnt_row = con.execute(
                """
                SELECT COUNT(*) AS c
                FROM memory_tag mt
                JOIN memory m ON m.uid = mt.memory_uid
                WHERE mt.tag = %s AND m.owner_id = %s
                """,
                (old, clean_owner),
            ).fetchone()
            memories_updated = int(cnt_row["c"]) if cnt_row else 0
            if memories_updated > 0:
                con.execute(
                    """
                    INSERT INTO memory_tag (memory_uid, tag)
                    SELECT mt.memory_uid, %s
                    FROM memory_tag mt
                    JOIN memory m ON m.uid = mt.memory_uid
                    WHERE mt.tag = %s AND m.owner_id = %s
                    ON CONFLICT DO NOTHING
                    """,
                    (new, old, clean_owner),
                )
                con.execute(
                    """
                    DELETE FROM memory_tag
                    WHERE tag = %s AND memory_uid IN (
                        SELECT uid FROM memory WHERE owner_id = %s
                    )
                    """,
                    (old, clean_owner),
                )
            con.execute(
                "DELETE FROM user_tag WHERE owner_id = %s AND tag = %s",
                (clean_owner, old),
            )
            con.commit()

        return {"old_tag": old, "new_tag": new, "memories_updated": memories_updated}

    def delete_tag(self, owner_id: str, tag: str) -> dict[str, Any]:
        """Remove a tag from owner_id's user_tag allowlist and detach it from owner_id's memories."""
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        clean_tag = normalize_tag(tag)
        if not clean_tag:
            raise ValueError("tag must not be empty")
        with self._connect() as con:
            cur_links = con.execute(
                """
                DELETE FROM memory_tag
                WHERE tag = %s AND memory_uid IN (
                    SELECT uid FROM memory WHERE owner_id = %s
                )
                """,
                (clean_tag, clean_owner),
            )
            memories_updated = int(cur_links.rowcount)
            con.execute(
                "DELETE FROM user_tag WHERE owner_id = %s AND tag = %s",
                (clean_owner, clean_tag),
            )
            con.commit()
        return {"tag": clean_tag, "memories_updated": memories_updated}

    def import_rows(self, rows: list[dict[str, Any]]) -> dict[str, int]:
        """Idempotently import raw memory rows (used for SQLite -> PostgreSQL migration)."""
        inserted = 0
        skipped = 0
        with self._connect() as con:
            for r in rows:
                status = str(r.get("status") or "active").strip().lower()
                if status not in ("active", "superseded"):
                    status = "active"
                owner_id = str(r.get("owner_id") or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
                visibility = normalize_visibility(r.get("visibility"), default="private")
                clean_scope = str(r["scope"]).strip().lower()
                cur = con.execute(
                    """
                    INSERT INTO memory (
                        uid, ts, scope, title, body, sha256, idempotency_key, src, created_at,
                        status, supersedes_uid, superseded_by_uid, owner_id, visibility
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        r["uid"],
                        r["ts"],
                        clean_scope,
                        r["title"],
                        r["body"],
                        r["sha256"],
                        r.get("idempotency_key"),
                        r.get("src", "migration"),
                        r["created_at"],
                        status,
                        r.get("supersedes_uid"),
                        r.get("superseded_by_uid"),
                        owner_id,
                        visibility,
                    ),
                )
                if cur.rowcount:
                    inserted += 1
                    raw_tags = r.get("tags") or []
                    if isinstance(raw_tags, list):
                        tag_pairs = [
                            (r["uid"], norm)
                            for raw_tag in raw_tags
                            if isinstance(raw_tag, str)
                            and (norm := normalize_tag(raw_tag))
                        ]
                        if tag_pairs:
                            with con.cursor() as tcur:
                                tcur.executemany(
                                    "INSERT INTO memory_tag (memory_uid, tag) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                                    tag_pairs,
                                )
                    raw_assets = r.get("asset_links") or []
                    if isinstance(raw_assets, list):
                        asset_rows = [
                            (
                                r["uid"],
                                str(a["asset_uid"]).strip(),
                                str(a.get("role") or "attachment").strip().lower(),
                                str(a.get("created_at") or r["created_at"]),
                            )
                            for a in raw_assets
                            if isinstance(a, dict) and str(a.get("asset_uid") or "").strip()
                        ]
                        if asset_rows:
                            with con.cursor() as acur:
                                acur.executemany(
                                    """
                                    INSERT INTO memory_asset (memory_uid, asset_uid, role, created_at)
                                    VALUES (%s, %s, %s, %s)
                                    ON CONFLICT (memory_uid, asset_uid) DO NOTHING
                                    """,
                                    asset_rows,
                                )
                else:
                    skipped += 1
            con.commit()
        return {"inserted": inserted, "skipped": skipped}

    def import_metadata(self, metadata: dict[str, list[dict[str, Any]]]) -> dict[str, int]:
        """Idempotently import user_scope, user_tag, memory_asset, memory_link, and resource_grant metadata."""
        counts = {"user_scope": 0, "user_tag": 0, "memory_asset": 0, "memory_link": 0, "resource_grant": 0}
        with self._connect() as con:
            scope_items = metadata.get("user_scope") or []
            if scope_items:
                with con.cursor() as cur:
                    cur.executemany(
                        """
                        INSERT INTO user_scope (owner_id, name, description, created_at)
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (owner_id, name) DO NOTHING
                        """,
                        [
                            (
                                str(s["owner_id"]),
                                str(s["name"]),
                                str(s.get("description") or ""),
                                str(s.get("created_at") or ""),
                            )
                            for s in scope_items
                            if s.get("owner_id") and s.get("name")
                        ],
                    )
                    counts["user_scope"] = len(scope_items)

            tag_items = metadata.get("user_tag") or []
            if tag_items:
                with con.cursor() as cur:
                    cur.executemany(
                        """
                        INSERT INTO user_tag (owner_id, tag, description, created_at)
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (owner_id, tag) DO NOTHING
                        """,
                        [
                            (
                                str(t["owner_id"]),
                                str(t["tag"]),
                                str(t.get("description") or ""),
                                str(t.get("created_at") or ""),
                            )
                            for t in tag_items
                            if t.get("owner_id") and t.get("tag")
                        ],
                    )
                    counts["user_tag"] = len(tag_items)

            asset_items = metadata.get("memory_asset") or []
            if asset_items:
                existing_uids = {
                    str(r["uid"])
                    for r in con.execute(
                        "SELECT uid FROM memory WHERE uid = ANY(%s)",
                        (list({str(a["memory_uid"]) for a in asset_items if a.get("memory_uid")}),),
                    ).fetchall()
                }
                valid_assets = [
                    (
                        str(a["memory_uid"]),
                        str(a["asset_uid"]),
                        str(a.get("role") or "attachment"),
                        str(a.get("created_at") or ""),
                    )
                    for a in asset_items
                    if str(a.get("memory_uid") or "") in existing_uids and a.get("asset_uid")
                ]
                if valid_assets:
                    with con.cursor() as cur:
                        cur.executemany(
                            """
                            INSERT INTO memory_asset (memory_uid, asset_uid, role, created_at)
                            VALUES (%s, %s, %s, %s)
                            ON CONFLICT (memory_uid, asset_uid) DO NOTHING
                            """,
                            valid_assets,
                        )
                    counts["memory_asset"] = len(valid_assets)

            link_items = metadata.get("memory_link") or []
            if link_items:
                link_uids = list(
                    {
                        str(u)
                        for lk in link_items
                        for u in (lk.get("src_uid"), lk.get("dst_uid"))
                        if u
                    }
                )
                uid_to_id = {
                    str(r["uid"]): int(r["id"])
                    for r in con.execute(
                        "SELECT uid, id FROM memory WHERE uid = ANY(%s)", (link_uids,)
                    ).fetchall()
                }
                valid_links = [
                    (
                        uid_to_id[str(lk["src_uid"])],
                        uid_to_id[str(lk["dst_uid"])],
                        float(lk.get("similarity", 0.0)),
                        str(lk.get("kind") or "semantic"),
                        str(lk.get("created_at") or ""),
                    )
                    for lk in link_items
                    if str(lk.get("src_uid") or "") in uid_to_id
                    and str(lk.get("dst_uid") or "") in uid_to_id
                ]
                if valid_links:
                    with con.cursor() as cur:
                        cur.executemany(
                            """
                            INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at)
                            VALUES (%s, %s, %s, %s, %s)
                            ON CONFLICT (src_id, dst_id) DO NOTHING
                            """,
                            valid_links,
                        )
                    counts["memory_link"] = len(valid_links)

            grant_items = metadata.get("resource_grant") or []
            if grant_items:
                with con.cursor() as cur:
                    cur.executemany(
                        """
                        INSERT INTO resource_grant
                            (resource_type, resource_uid, grantee_principal_id, permission, created_at)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT (resource_type, resource_uid, grantee_principal_id) DO NOTHING
                        """,
                        [
                            (
                                str(g["resource_type"]),
                                str(g["resource_uid"]),
                                str(g["grantee_principal_id"]),
                                str(g.get("permission") or "read"),
                                str(g.get("created_at") or ""),
                            )
                            for g in grant_items
                            if g.get("resource_type") and g.get("resource_uid") and g.get("grantee_principal_id")
                        ],
                    )
                    counts["resource_grant"] = len(grant_items)
            con.commit()
        return counts

    def pending_embeddings(self) -> int:
        """Count rows lacking an embedding or embedded by a different model."""
        with self._connect() as con:
            if self.embedder is None:
                row = con.execute("SELECT COUNT(*) AS c FROM memory WHERE embedding IS NULL").fetchone()
            else:
                row = con.execute(
                    "SELECT COUNT(*) AS c FROM memory WHERE embedding IS NULL OR embedding_model IS DISTINCT FROM %s",
                    (self.embedder.model_name,),
                ).fetchone()
        return int(row["c"]) if row else 0

    def reindex(
        self,
        batch_size: int = 32,
        limit: int | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Embed rows lacking a vector or embedded with another model; stops cleanly on first failure."""
        if self.embedder is None:
            raise ValueError("reindex requires an embeddings provider")
        clamped_batch = max(1, min(int(batch_size), 256))
        with self._connect() as con:
            if force:
                sql = "SELECT id, title, body FROM memory ORDER BY id ASC"
                params: list[Any] = []
            else:
                sql = "SELECT id, title, body FROM memory WHERE embedding IS NULL OR embedding_model IS DISTINCT FROM %s ORDER BY id ASC"
                params = [self.embedder.model_name]
            if limit is not None:
                sql += " LIMIT %s"
                params.append(max(1, int(limit)))
            todo = con.execute(sql, params).fetchall()

        embedded = 0
        error: str | None = None
        for start in range(0, len(todo), clamped_batch):
            chunk = todo[start : start + clamped_batch]
            texts = [f"{r['title']}\n\n{r['body']}" for r in chunk]
            try:
                vectors = [normalize_vector(v) for v in self.embedder.embed_documents(texts)]
            except EmbeddingError as exc:
                error = str(exc)
                logger.warning("Reindex stopped after %d memories: %s", embedded, exc)
                break
            except Exception as exc:
                error = str(exc)
                logger.warning("Reindex stopped after %d memories: %s", embedded, exc)
                break

            if len(vectors) != len(chunk):
                error = f"Expected {len(chunk)} embeddings, got {len(vectors)}"
                logger.warning("Reindex stopped after %d memories: %s", embedded, error)
                break

            with self._connect() as con:
                with con.cursor() as cur:
                    cur.executemany(
                        "UPDATE memory SET embedding = %s, embedding_model = %s WHERE id = %s",
                        [(vec, self.embedder.model_name, row["id"]) for row, vec in zip(chunk, vectors, strict=True)],
                    )
                embedded += len(chunk)
                con.commit()

        report: dict[str, Any] = {
            "model": self.embedder.model_name,
            "embedded": embedded,
            "pending": self.pending_embeddings(),
        }
        if error is not None:
            report["error"] = error
        return report

    def backfill_embeddings(self, force: bool = False, batch_size: int = 32) -> int:
        """Compute and persist embeddings for rows missing them (or all rows if force=True)."""
        if self.embedder is None:
            return 0
        report = self.reindex(batch_size=batch_size, force=force)
        return int(report["embedded"])

    def weave(self, top_k: int = 5, min_similarity: float = 0.45) -> dict[str, Any]:
        """Compute top-k semantic links across active embedded memories via pgvector with owner-batched upserts."""
        clamped_k = max(1, min(int(top_k), 20))
        thresh = max(0.0, min(float(min_similarity), 1.0))

        model_filter = " AND embedding_model = %s" if self.embedder is not None else ""
        model_params: tuple[Any, ...] = (self.embedder.model_name,) if self.embedder is not None else ()
        now = datetime.now(UTC).isoformat(timespec="seconds")
        scanned = 0

        with self._connect() as con:
            rows = con.execute(
                f"""
                SELECT id, owner_id, embedding, embedding_model
                FROM memory
                WHERE embedding IS NOT NULL AND status = 'active'{model_filter}
                ORDER BY owner_id ASC, id ASC
                """,
                model_params,
            ).fetchall()
            con.execute("DELETE FROM memory_link WHERE kind = 'semantic'")

            by_owner: dict[str, list[dict[str, Any]]] = {}
            for r in rows:
                by_owner.setdefault(str(r["owner_id"]), []).append(r)

            for src_owner, owner_rows in by_owner.items():
                self._enable_hnsw_iterative_scan(con)
                edges: list[tuple[int, int, float, str]] = []
                for src in owner_rows:
                    src_id = int(src["id"])
                    src_model = src.get("embedding_model")
                    if src_model:
                        neighbors = con.execute(
                            """
                            SELECT id, 1.0 - (embedding <=> %s::vector) AS similarity
                            FROM memory
                            WHERE embedding IS NOT NULL AND id != %s AND status = 'active'
                              AND owner_id = %s AND embedding_model = %s
                            ORDER BY embedding <=> %s::vector ASC
                            LIMIT %s
                            """,
                            (src["embedding"], src_id, src_owner, src_model, src["embedding"], clamped_k),
                        ).fetchall()
                    else:
                        neighbors = con.execute(
                            """
                            SELECT id, 1.0 - (embedding <=> %s::vector) AS similarity
                            FROM memory
                            WHERE embedding IS NOT NULL AND id != %s AND status = 'active'
                              AND owner_id = %s AND embedding_model IS NULL
                            ORDER BY embedding <=> %s::vector ASC
                            LIMIT %s
                            """,
                            (src["embedding"], src_id, src_owner, src["embedding"], clamped_k),
                        ).fetchall()
                    for n in neighbors:
                        sim = float(n["similarity"])
                        if sim < thresh:
                            continue
                        dst_id = int(n["id"])
                        sim_val = round(sim, 4)
                        edges.append((src_id, dst_id, sim_val, now))
                        edges.append((dst_id, src_id, sim_val, now))
                if edges:
                    with con.cursor() as cur:
                        cur.executemany(
                            """
                            INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at)
                            VALUES (%s, %s, %s, 'semantic', %s)
                            ON CONFLICT (src_id, dst_id) DO UPDATE SET
                                similarity = GREATEST(memory_link.similarity, EXCLUDED.similarity),
                                created_at = EXCLUDED.created_at
                            """,
                            edges,
                        )
                con.commit()
                scanned += len(owner_rows)

            total_links_row = con.execute("SELECT COUNT(*) AS c FROM memory_link").fetchone()
            total_links = int(total_links_row["c"]) if total_links_row else 0

        return {
            "memories_scanned": scanned,
            "links_total": total_links,
            "top_k": clamped_k,
            "min_similarity": thresh,
        }

    def related(
        self,
        uid: str,
        limit: int = 5,
        min_similarity: float = 0.35,
        include_superseded: bool = False,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Return semantically linked memories from memory_link, falling back to live pgvector kNN."""
        clamped_limit = max(1, min(int(limit), 20))
        thresh = max(0.0, min(float(min_similarity), 1.0))

        with self._connect() as con:
            target = self._resolve_uid_row(con, uid, principal_id=principal_id, is_admin=is_admin)
            status_sql = self._status_sql(include_superseded, alias="m")
            vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="m")
            rows = con.execute(
                f"""
                SELECT m.uid, m.ts, m.scope, m.status, m.owner_id, m.visibility, m.title, m.body, l.similarity, l.kind
                FROM memory_link l
                JOIN memory m ON m.id = l.dst_id
                WHERE l.src_id = %s AND l.similarity >= %s{status_sql}{vis_sql}
                ORDER BY l.similarity DESC, m.ts DESC
                LIMIT %s
                """,
                [target["id"], thresh, *vis_params, clamped_limit],
            ).fetchall()

            source = "graph"
            items = [
                {
                    **self._result_item(r),
                    "similarity": round(float(r["similarity"]), 4),
                    "kind": r["kind"],
                }
                for r in rows
            ]

            if not items:
                emb_row = con.execute(
                    "SELECT embedding, embedding_model FROM memory WHERE id = %s", (target["id"],)
                ).fetchone()
                model_name = (
                    self.embedder.model_name
                    if self.embedder is not None
                    else (emb_row["embedding_model"] if emb_row else None)
                )
                if (
                    emb_row
                    and emb_row["embedding"] is not None
                    and model_name is not None
                    and emb_row["embedding_model"] == model_name
                ):
                    self._enable_hnsw_iterative_scan(con)
                    live_rows = con.execute(
                        f"""
                        SELECT m.uid, m.ts, m.scope, m.status, m.owner_id, m.visibility, m.title, m.body,
                               1.0 - (m.embedding <=> %s::vector) AS similarity
                        FROM memory m
                        WHERE m.embedding IS NOT NULL AND m.embedding_model = %s
                          AND m.id != %s{status_sql}{vis_sql}
                        ORDER BY m.embedding <=> %s::vector ASC
                        LIMIT %s
                        """,
                        [
                            emb_row["embedding"],
                            model_name,
                            target["id"],
                            *vis_params,
                            emb_row["embedding"],
                            clamped_limit,
                        ],
                    ).fetchall()
                    items = [
                        {
                            **self._result_item(r),
                            "similarity": round(float(r["similarity"]), 4),
                            "kind": "live_knn",
                        }
                        for r in live_rows
                        if float(r["similarity"]) >= thresh
                    ]
                    source = "live_knn" if items else "empty"
                else:
                    source = "empty"

            if items:
                tag_map = self._tags_for_uids(con, [item["uid"] for item in items])
                for item in items:
                    item["tags"] = tag_map.get(item["uid"], [])

        return {
            "target_uid": target["uid"],
            "target_title": target["title"],
            "source": source,
            "count": len(items),
            "related": items,
        }

    def stats(self) -> dict[str, Any]:
        """Return total, active, superseded, embedded, pending, link, and asset_link counts."""
        model = self.embedder.model_name if self.embedder is not None else None
        with self._connect() as con:
            if model is not None:
                row = con.execute(
                    """
                    SELECT COUNT(*) AS total,
                           COUNT(*) FILTER (WHERE embedding IS NOT NULL AND embedding_model = %s) AS embedded,
                           COUNT(*) FILTER (WHERE status = 'active') AS active,
                           COUNT(*) FILTER (WHERE status = 'superseded') AS superseded
                    FROM memory
                    """,
                    (model,),
                ).fetchone()
            else:
                row = con.execute(
                    """
                    SELECT COUNT(*) AS total,
                           COUNT(embedding) AS embedded,
                           COUNT(*) FILTER (WHERE status = 'active') AS active,
                           COUNT(*) FILTER (WHERE status = 'superseded') AS superseded
                    FROM memory
                    """
                ).fetchone()
            links_row = con.execute("SELECT COUNT(*) AS links FROM memory_link").fetchone()
            asset_links_row = con.execute("SELECT COUNT(*) AS c FROM memory_asset").fetchone()
        total = int(row["total"]) if row else 0
        embedded = int(row["embedded"]) if row else 0
        return {
            "total": total,
            "active": int(row["active"]) if row else 0,
            "superseded": int(row["superseded"]) if row else 0,
            "embedded": embedded,
            "pending": max(0, total - embedded),
            "links": int(links_row["links"]) if links_row else 0,
            "asset_links": int(asset_links_row["c"]) if asset_links_row else 0,
            "embedding_model": model,
        }

    def export_snapshot(self) -> list[dict[str, Any]]:
        """Export memory rows (including status, chain, tags, and asset_links) inside a REPEATABLE READ transaction."""
        with pg_repeatable_read_conn(self.database_url, pool=self._pool) as con:
            rows = con.execute(
                """
                SELECT uid, ts, scope, title, body, sha256, idempotency_key, src, created_at,
                       status, supersedes_uid, superseded_by_uid, owner_id, visibility
                FROM memory
                ORDER BY ts ASC, id ASC
                """
            ).fetchall()
            uids = [r["uid"] for r in rows]
            tag_map: dict[str, list[str]] = {}
            asset_map: dict[str, list[dict[str, Any]]] = {}
            if uids:
                tag_rows = con.execute(
                    "SELECT memory_uid, tag FROM memory_tag WHERE memory_uid = ANY(%s) ORDER BY tag ASC",
                    (uids,),
                ).fetchall()
                for t in tag_rows:
                    tag_map.setdefault(t["memory_uid"], []).append(t["tag"])
                asset_rows = con.execute(
                    """
                    SELECT memory_uid, asset_uid, role, created_at
                    FROM memory_asset
                    WHERE memory_uid = ANY(%s)
                    ORDER BY created_at ASC, asset_uid ASC
                    """,
                    (uids,),
                ).fetchall()
                for a in asset_rows:
                    muid = a.pop("memory_uid")
                    asset_map.setdefault(muid, []).append(a)

        for r in rows:
            r["tags"] = tag_map.get(r["uid"], [])
            r["asset_links"] = asset_map.get(r["uid"], [])
        return rows

    def export_metadata(self) -> dict[str, list[dict[str, Any]]]:
        """Export user_scope, user_tag, memory_asset, memory_link, and resource_grant metadata in REPEATABLE READ."""
        with pg_repeatable_read_conn(self.database_url, pool=self._pool) as con:
            user_scope = con.execute(
                "SELECT owner_id, name, description, created_at FROM user_scope ORDER BY owner_id ASC, name ASC"
            ).fetchall()
            user_tag = con.execute(
                "SELECT owner_id, tag, description, created_at FROM user_tag ORDER BY owner_id ASC, tag ASC"
            ).fetchall()
            memory_asset = con.execute(
                "SELECT memory_uid, asset_uid, role, created_at FROM memory_asset ORDER BY memory_uid ASC, asset_uid ASC"
            ).fetchall()
            memory_link = con.execute(
                """
                SELECT s.uid AS src_uid, d.uid AS dst_uid, l.similarity, l.kind, l.created_at
                FROM memory_link l
                JOIN memory s ON s.id = l.src_id
                JOIN memory d ON d.id = l.dst_id
                ORDER BY s.uid ASC, d.uid ASC
                """
            ).fetchall()
            resource_grant = con.execute(
                """
                SELECT resource_type, resource_uid, grantee_principal_id, permission, created_at
                FROM resource_grant
                WHERE resource_type = 'memory'
                ORDER BY resource_uid ASC, grantee_principal_id ASC
                """
            ).fetchall()
        return {
            "user_scope": user_scope,
            "user_tag": user_tag,
            "memory_asset": memory_asset,
            "memory_link": memory_link,
            "resource_grant": resource_grant,
        }

    def graph(
        self,
        *,
        scope: str | None = None,
        limit: int = 300,
        min_similarity: float = 0.45,
        max_edges_per_node: int = 4,
        include_superseded: bool = False,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Return visible memory nodes and deduplicated semantic edges in a single query."""
        clamped_limit = max(1, min(int(limit), 500))
        clamped_per_node = max(1, min(int(max_edges_per_node), 12))
        thresh = max(0.0, min(float(min_similarity), 1.0))
        clean_scope = scope.strip().lower() if scope and scope.strip() and scope.strip().lower() != "all" else None

        with self._connect() as con:
            status_sql = self._status_sql(include_superseded, alias="m")
            vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="m")
            where = [f"1=1{status_sql}{vis_sql}"]
            params: list[Any] = list(vis_params)
            if clean_scope:
                where.append("m.scope = %s")
                params.append(clean_scope)
            params.append(clamped_limit)
            rows = con.execute(
                f"""
                SELECT m.id, m.uid, m.ts, m.scope, m.status, m.owner_id, m.visibility, m.title
                FROM memory m
                WHERE {' AND '.join(where)}
                ORDER BY m.ts DESC, m.id DESC
                LIMIT %s
                """,
                params,
            ).fetchall()

            nodes: list[dict[str, Any]] = []
            uid_by_id: dict[int, str] = {}
            for r in rows:
                mid = int(r["id"])
                uid = str(r["uid"])
                uid_by_id[mid] = uid
                nodes.append(
                    {
                        "uid": uid,
                        "ts": str(r["ts"]),
                        "scope": str(r["scope"]),
                        "title": str(r["title"]),
                        "status": str(r["status"]),
                        "owner_id": str(r["owner_id"]),
                        "visibility": str(r["visibility"]),
                    }
                )

            edges: list[dict[str, Any]] = []
            if uid_by_id:
                ids = list(uid_by_id.keys())
                link_rows = con.execute(
                    """
                    SELECT src_id, dst_id, similarity
                    FROM memory_link
                    WHERE similarity >= %s
                      AND src_id = ANY(%s)
                      AND dst_id = ANY(%s)
                    ORDER BY similarity DESC
                    """,
                    (thresh, ids, ids),
                ).fetchall()
                per_src_count: dict[int, int] = {}
                edge_map: dict[tuple[str, str], float] = {}
                for lr in link_rows:
                    src_id = int(lr["src_id"])
                    dst_id = int(lr["dst_id"])
                    if src_id == dst_id:
                        continue
                    cnt = per_src_count.get(src_id, 0)
                    if cnt >= clamped_per_node:
                        continue
                    per_src_count[src_id] = cnt + 1
                    u = uid_by_id.get(src_id)
                    v = uid_by_id.get(dst_id)
                    if not u or not v:
                        continue
                    pair = (u, v) if u < v else (v, u)
                    sim = round(float(lr["similarity"] or 0.0), 4)
                    if sim > edge_map.get(pair, 0.0):
                        edge_map[pair] = sim
                edges = [
                    {"source": a, "target": b, "similarity": sim}
                    for (a, b), sim in sorted(edge_map.items(), key=lambda kv: -kv[1])
                ]

        return {
            "nodes": nodes,
            "edges": edges,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "has_semantic_graph": bool(edges),
        }

    def reassign_owner(
        self,
        from_owner_id: str,
        to_owner_id: str,
        *,
        dry_run: bool = False,
    ) -> dict[str, int]:
        """Atomically reassign memories from one owner_id to another without splitting supersede chains."""
        src = (from_owner_id or "").strip()
        dst = (to_owner_id or "").strip()
        if not src or not dst:
            raise ValueError("from_owner_id and to_owner_id must not be empty")
        lock_sql = "" if (dry_run or src == dst) else " FOR UPDATE"
        with self._connect() as con:
            rows = con.execute(
                f"""
                SELECT id, uid, sha256, idempotency_key, supersedes_uid, superseded_by_uid
                FROM memory
                WHERE owner_id = %s
                ORDER BY id ASC{lock_sql}
                """,
                (src,),
            ).fetchall()
            matched = len(rows)
            if src == dst or matched == 0:
                return {"matched": matched, "updated": 0, "skipped_conflicts": 0}

            src_hashes = list({str(r["sha256"]) for r in rows})
            existing_dst_hashes = {
                str(dr["sha256"])
                for dr in con.execute(
                    "SELECT sha256 FROM memory WHERE owner_id = %s AND sha256 = ANY(%s)",
                    (dst, src_hashes),
                ).fetchall()
            }
            src_idemp = list({str(r["idempotency_key"]) for r in rows if r["idempotency_key"]})
            existing_dst_idemp: set[str] = set()
            if src_idemp:
                existing_dst_idemp = {
                    str(dr["idempotency_key"])
                    for dr in con.execute(
                        "SELECT idempotency_key FROM memory WHERE owner_id = %s AND idempotency_key = ANY(%s)",
                        (dst, src_idemp),
                    ).fetchall()
                }

            neighbors: dict[str, set[str]] = {}
            by_uid: dict[str, dict[str, Any]] = {}
            blocked_uids: set[str] = set()
            for r in rows:
                uid = str(r["uid"])
                by_uid[uid] = r
                if str(r["sha256"]) in existing_dst_hashes:
                    blocked_uids.add(uid)
                if r["idempotency_key"] and str(r["idempotency_key"]) in existing_dst_idemp:
                    blocked_uids.add(uid)
                for rel in (r["supersedes_uid"], r["superseded_by_uid"]):
                    if rel:
                        rel_s = str(rel)
                        neighbors.setdefault(uid, set()).add(rel_s)
                        neighbors.setdefault(rel_s, set()).add(uid)

            stack = list(blocked_uids)
            while stack:
                cur = stack.pop()
                for nxt in neighbors.get(cur, ()):
                    if nxt in by_uid and nxt not in blocked_uids:
                        blocked_uids.add(nxt)
                        stack.append(nxt)

            to_update = [int(r["id"]) for r in rows if str(r["uid"]) not in blocked_uids]
            conflicts = matched - len(to_update)
            if dry_run or not to_update:
                return {"matched": matched, "updated": 0, "skipped_conflicts": conflicts}
            con.execute(
                "UPDATE memory SET owner_id = %s WHERE owner_id = %s AND id = ANY(%s)",
                (dst, src, to_update),
            )
            con.execute(
                """
                INSERT INTO user_scope (owner_id, name, description, created_at)
                SELECT %s, name, description, created_at FROM user_scope WHERE owner_id = %s
                ON CONFLICT (owner_id, name) DO NOTHING
                """,
                (dst, src),
            )
            con.execute(
                """
                INSERT INTO user_tag (owner_id, tag, description, created_at)
                SELECT %s, tag, description, created_at FROM user_tag WHERE owner_id = %s
                ON CONFLICT (owner_id, tag) DO NOTHING
                """,
                (dst, src),
            )
            con.commit()
            return {"matched": matched, "updated": len(to_update), "skipped_conflicts": conflicts}

    def normalize_timestamps(self, *, dry_run: bool = False) -> dict[str, int]:
        """Normalize legacy memory.ts values to UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)."""
        with self._connect() as con:
            rows = con.execute("SELECT id, ts FROM memory").fetchall()
            updates: list[tuple[str, int]] = []
            for r in rows:
                raw = str(r["ts"])
                norm = normalize_ts_utc(raw)
                if norm != raw:
                    updates.append((norm, int(r["id"])))
            if dry_run or not updates:
                return {"scanned": len(rows), "updated": 0, "pending": len(updates)}
            with con.cursor() as cur:
                cur.executemany("UPDATE memory SET ts = %s WHERE id = %s", updates)
            con.commit()
            return {"scanned": len(rows), "updated": len(updates), "pending": 0}

    def purge_asset_origin_memories(self, *, dry_run: bool = False) -> dict[str, int]:
        """Remove legacy synthetic asset-origin memories (src='asset-origin' or scope='asset')."""
        with self._connect() as con:
            rows = con.execute(
                "SELECT id, uid FROM memory WHERE src = 'asset-origin' OR scope = 'asset'"
            ).fetchall()
            if dry_run or not rows:
                return {"matched": len(rows), "deleted": 0}
            ids = [int(r["id"]) for r in rows]
            uids = [str(r["uid"]) for r in rows]
            con.execute(
                "DELETE FROM resource_grant WHERE resource_type = 'memory' AND resource_uid = ANY(%s)",
                (uids,),
            )
            con.execute("DELETE FROM memory WHERE id = ANY(%s)", (ids,))
            con.commit()
            return {"matched": len(rows), "deleted": len(rows)}

    def health_ping(self) -> bool:
        """Fast PostgreSQL liveness check including pgvector extension availability."""
        try:
            with self._connect(register_pgvector=False, autocommit=True) as con:
                row = con.execute(
                    "SELECT 1 AS ok, EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') AS has_vector"
                ).fetchone()
            ok = bool(row and row["ok"] == 1 and row["has_vector"])
            if not ok:
                logger.warning("PostgreSQL memory health_ping failed: %r", row)
            return ok
        except Exception as exc:
            logger.warning("PostgreSQL memory health_ping raised error: %s", exc)
            return False

    def integrity_check(self) -> bool:
        """Verify PostgreSQL connectivity and pgvector extension presence with error logging."""
        try:
            with self._connect(register_pgvector=False, autocommit=True) as con:
                row = con.execute(
                    "SELECT 1 AS ok, EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') AS has_vector"
                ).fetchone()
            ok = bool(row and row["ok"] == 1 and row["has_vector"])
            if not ok:
                logger.error("PostgreSQL memory integrity_check failed: %r", row)
            return ok
        except Exception as exc:
            logger.error("PostgreSQL memory integrity_check raised error: %s", exc)
            return False
