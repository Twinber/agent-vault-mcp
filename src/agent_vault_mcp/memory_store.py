"""SQLite FTS5 + optional vector hybrid episodic memory store with semantic graph & privacy."""

from __future__ import annotations

import contextlib
import hashlib
import logging
import random
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np

from .db_pool import sqlite_conn
from .embeddings import (
    EmbeddingError,
    EmbeddingProvider,
    normalize_vector,
    pack_vector,
)
from .hybrid import fuse_rrf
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

SEARCH_MODES = ("relevant", "recent", "lexical", "semantic", "hybrid")
DUPLICATE_POLICIES = ("warn", "skip", "allow")

MEMORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS memory (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    uid               TEXT UNIQUE NOT NULL,
    ts                TEXT NOT NULL,
    scope             TEXT NOT NULL,
    title             TEXT NOT NULL,
    body              TEXT NOT NULL,
    sha256            TEXT NOT NULL,
    idempotency_key   TEXT,
    src               TEXT NOT NULL DEFAULT 'mcp',
    status            TEXT NOT NULL DEFAULT 'active',
    supersedes_uid    TEXT,
    superseded_by_uid TEXT,
    owner_id          TEXT NOT NULL DEFAULT 'default',
    visibility        TEXT NOT NULL DEFAULT 'private',
    created_at        TEXT NOT NULL,
    UNIQUE (owner_id, sha256),
    UNIQUE (owner_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_memory_ts_id ON memory(ts, id);
CREATE INDEX IF NOT EXISTS idx_memory_scope ON memory(scope);
CREATE INDEX IF NOT EXISTS idx_memory_uid ON memory(uid);

CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
    title,
    body,
    content='memory',
    content_rowid='id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS memory_ai AFTER INSERT ON memory BEGIN
    INSERT INTO memory_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
END;

CREATE TRIGGER IF NOT EXISTS memory_ad AFTER DELETE ON memory BEGIN
    INSERT INTO memory_fts(memory_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
END;

CREATE TRIGGER IF NOT EXISTS memory_au AFTER UPDATE OF title, body ON memory BEGIN
    INSERT INTO memory_fts(memory_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
    INSERT INTO memory_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
END;

CREATE TABLE IF NOT EXISTS memory_vec (
    memory_id   INTEGER PRIMARY KEY REFERENCES memory(id) ON DELETE CASCADE,
    model       TEXT NOT NULL,
    dim         INTEGER NOT NULL,
    vec         BLOB NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_vec_model ON memory_vec(model);

CREATE TABLE IF NOT EXISTS memory_link (
    src_id      INTEGER NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    dst_id      INTEGER NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    similarity  REAL NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'semantic',
    created_at  TEXT NOT NULL,
    PRIMARY KEY (src_id, dst_id)
);

CREATE INDEX IF NOT EXISTS idx_memory_link_src ON memory_link(src_id, similarity DESC);
CREATE INDEX IF NOT EXISTS idx_memory_link_dst ON memory_link(dst_id);

CREATE TABLE IF NOT EXISTS memory_asset (
    memory_uid  TEXT NOT NULL REFERENCES memory(uid) ON DELETE CASCADE,
    asset_uid   TEXT NOT NULL,
    role        TEXT NOT NULL DEFAULT 'attachment',
    created_at  TEXT NOT NULL,
    PRIMARY KEY (memory_uid, asset_uid)
);

CREATE INDEX IF NOT EXISTS idx_memory_asset_asset ON memory_asset(asset_uid);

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
    memory_uid  TEXT NOT NULL REFERENCES memory(uid) ON DELETE CASCADE,
    tag         TEXT NOT NULL,
    PRIMARY KEY (memory_uid, tag)
);

CREATE INDEX IF NOT EXISTS idx_memory_tag_tag ON memory_tag(tag);

CREATE TABLE IF NOT EXISTS resource_grant (
    resource_type        TEXT NOT NULL,
    resource_uid         TEXT NOT NULL,
    grantee_principal_id TEXT NOT NULL,
    permission           TEXT NOT NULL DEFAULT 'read',
    created_at           TEXT NOT NULL,
    PRIMARY KEY (resource_type, resource_uid, grantee_principal_id)
);

CREATE INDEX IF NOT EXISTS idx_resource_grant_grantee ON resource_grant(grantee_principal_id);
CREATE INDEX IF NOT EXISTS idx_resource_grant_resource ON resource_grant(resource_type, resource_uid);
"""


def _escape_like(value: str) -> str:
    """Escape SQL LIKE wildcards (%, _, \\) using backslash as the ESCAPE character."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _sanitize_fts_query(raw: str) -> str:
    """Convert user search text into a safe FTS5 match expression."""
    tokens = re.findall(r"[^\W_]+", raw, flags=re.UNICODE)
    if not tokens:
        return ""
    parts: list[str] = []
    for tok in tokens[:16]:
        if tok == "OR" and parts and parts[-1] != "OR":
            parts.append("OR")
        else:
            parts.append(f'"{tok}"')
    if parts and parts[-1] == "OR":
        parts.pop()
    return " ".join(parts)


def _snippet(text: str, max_words: int = 28) -> str:
    words = text.split()
    if len(words) <= max_words:
        return " ".join(words)
    return " ".join(words[:max_words]) + "..."


def _embedding_text(title: str, body: str) -> str:
    return f"{title}\n\n{body}"


class MemoryStore:
    """Episodic memory repository backed by SQLite FTS5 with optional vector RRF hybrid search."""

    def __init__(
        self,
        db_path: Path,
        embedder: EmbeddingProvider | None = None,
        dedup_threshold: float = 0.85,
        max_tags: int = 8,
    ) -> None:
        self.db_path = Path(db_path)
        self.embedder = embedder
        self.dedup_threshold = max(0.0, min(float(dedup_threshold), 1.0))
        self.max_tags = max(1, int(max_tags))

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.executescript(MEMORY_SCHEMA)
            self._migrate_schema(con)
        self._maybe_rebuild_sha256_unique()

    def _index_col_sets(self, con: sqlite3.Connection) -> list[tuple[str, list[str], bool]]:
        out: list[tuple[str, list[str], bool]] = []
        for idx in con.execute("PRAGMA index_list(memory)").fetchall():
            name = str(idx["name"])
            info = con.execute(f'PRAGMA index_info("{name}")').fetchall()
            cols = [str(r["name"]) for r in sorted(info, key=lambda r: int(r["seqno"]))]
            out.append((name, cols, bool(idx["unique"])))
        return out

    def _migrate_schema(self, con: sqlite3.Connection) -> None:
        """Apply idempotent v0.4.0/v0.6.x schema migrations on existing SQLite databases."""
        cols = {str(r["name"]) for r in con.execute("PRAGMA table_info(memory)").fetchall()}
        if "status" not in cols:
            con.execute("ALTER TABLE memory ADD COLUMN status TEXT NOT NULL DEFAULT 'active'")
        if "supersedes_uid" not in cols:
            con.execute("ALTER TABLE memory ADD COLUMN supersedes_uid TEXT")
        if "superseded_by_uid" not in cols:
            con.execute("ALTER TABLE memory ADD COLUMN superseded_by_uid TEXT")
        if "owner_id" not in cols:
            con.execute("ALTER TABLE memory ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'default'")
        if "visibility" not in cols:
            con.execute("ALTER TABLE memory ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private'")

        # Normalize legacy mixed-case scopes without triggering FTS deletes on unindexed legacy DBs.
        if con.execute("SELECT 1 FROM memory WHERE scope != LOWER(scope) LIMIT 1").fetchone() is not None:
            has_au = (
                con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'memory_au'"
                ).fetchone()
                is not None
            )
            if has_au:
                con.execute("DROP TRIGGER memory_au")
            con.execute("UPDATE memory SET scope = LOWER(scope) WHERE scope != LOWER(scope)")
            if has_au:
                con.execute(
                    """
                    CREATE TRIGGER memory_au AFTER UPDATE ON memory BEGIN
                        INSERT INTO memory_fts(memory_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
                        INSERT INTO memory_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
                    END
                    """
                )

        con.execute("DROP INDEX IF EXISTS idx_memory_ts")
        con.execute("CREATE INDEX IF NOT EXISTS idx_memory_ts_id ON memory(ts, id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_memory_status ON memory(status)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_memory_owner ON memory(owner_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_memory_visibility ON memory(visibility)")
        con.execute(
            "CREATE INDEX IF NOT EXISTS idx_memory_owner_active_ts "
            "ON memory(owner_id, ts DESC, id DESC) WHERE status = 'active'"
        )
        con.execute("CREATE INDEX IF NOT EXISTS idx_memory_link_dst ON memory_link(dst_id)")

        # Create composite unique indexes only if no autoindex/index already covers them.
        unique_col_lists = [c for _, c, is_u in self._index_col_sets(con) if is_u]
        if ["owner_id", "sha256"] not in unique_col_lists:
            con.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_owner_sha256 ON memory(owner_id, sha256)"
            )
        if ["owner_id", "idempotency_key"] not in unique_col_lists and ["idempotency_key"] not in unique_col_lists:
            con.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_owner_idempotency "
                "ON memory(owner_id, idempotency_key)"
            )

        # Partial unique index preventing forked supersede chains (skip cleanly with warning if legacy fork exists).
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
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_supersedes_unique "
                "ON memory(supersedes_uid) WHERE supersedes_uid IS NOT NULL"
            )

    def _has_legacy_single_unique(self, con: sqlite3.Connection) -> bool:
        for _, cols, is_u in self._index_col_sets(con):
            if is_u and cols in (["sha256"], ["idempotency_key"]):
                return True
        return False

    def _maybe_rebuild_sha256_unique(self) -> None:
        """Rebuild SQLite memory table if a single-column UNIQUE(sha256) or UNIQUE(idempotency_key) exists."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        con.row_factory = sqlite3.Row
        try:
            con.execute("PRAGMA busy_timeout=15000")
            if not self._has_legacy_single_unique(con):
                return
            con.execute("PRAGMA foreign_keys=OFF")
            con.execute("BEGIN IMMEDIATE")
            try:
                con.execute("DROP TRIGGER IF EXISTS memory_ai")
                con.execute("DROP TRIGGER IF EXISTS memory_ad")
                con.execute("DROP TRIGGER IF EXISTS memory_au")
                con.execute("DROP TABLE IF EXISTS memory_new")
                con.execute(
                    """
                    CREATE TABLE memory_new (
                        id                INTEGER PRIMARY KEY AUTOINCREMENT,
                        uid               TEXT UNIQUE NOT NULL,
                        ts                TEXT NOT NULL,
                        scope             TEXT NOT NULL,
                        title             TEXT NOT NULL,
                        body              TEXT NOT NULL,
                        sha256            TEXT NOT NULL,
                        idempotency_key   TEXT,
                        src               TEXT NOT NULL DEFAULT 'mcp',
                        status            TEXT NOT NULL DEFAULT 'active',
                        supersedes_uid    TEXT,
                        superseded_by_uid TEXT,
                        owner_id          TEXT NOT NULL DEFAULT 'default',
                        visibility        TEXT NOT NULL DEFAULT 'private',
                        created_at        TEXT NOT NULL,
                        UNIQUE (owner_id, sha256),
                        UNIQUE (owner_id, idempotency_key)
                    )
                    """
                )
                con.execute(
                    """
                    INSERT INTO memory_new (
                        id, uid, ts, scope, title, body, sha256, idempotency_key, src,
                        status, supersedes_uid, superseded_by_uid, owner_id, visibility, created_at
                    )
                    SELECT
                        id, uid, ts, LOWER(scope), title, body, sha256, idempotency_key, src,
                        status, supersedes_uid, superseded_by_uid, owner_id, visibility, created_at
                    FROM memory
                    ORDER BY id ASC
                    """
                )
                con.execute("DROP TABLE memory")
                con.execute("ALTER TABLE memory_new RENAME TO memory")
                con.execute("CREATE INDEX IF NOT EXISTS idx_memory_ts_id ON memory(ts, id)")
                con.execute("CREATE INDEX IF NOT EXISTS idx_memory_scope ON memory(scope)")
                con.execute("CREATE INDEX IF NOT EXISTS idx_memory_uid ON memory(uid)")
                con.execute("CREATE INDEX IF NOT EXISTS idx_memory_status ON memory(status)")
                con.execute("CREATE INDEX IF NOT EXISTS idx_memory_owner ON memory(owner_id)")
                con.execute("CREATE INDEX IF NOT EXISTS idx_memory_visibility ON memory(visibility)")
                con.execute(
                    "CREATE INDEX IF NOT EXISTS idx_memory_owner_active_ts "
                    "ON memory(owner_id, ts DESC, id DESC) WHERE status = 'active'"
                )
                fork = con.execute(
                    """
                    SELECT supersedes_uid FROM memory
                    WHERE supersedes_uid IS NOT NULL
                    GROUP BY supersedes_uid HAVING COUNT(*) > 1
                    LIMIT 1
                    """
                ).fetchone()
                if fork is None:
                    con.execute(
                        "CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_supersedes_unique "
                        "ON memory(supersedes_uid) WHERE supersedes_uid IS NOT NULL"
                    )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS memory_ai AFTER INSERT ON memory BEGIN
                        INSERT INTO memory_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
                    END
                    """
                )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS memory_ad AFTER DELETE ON memory BEGIN
                        INSERT INTO memory_fts(memory_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
                    END
                    """
                )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS memory_au AFTER UPDATE OF title, body ON memory BEGIN
                        INSERT INTO memory_fts(memory_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
                        INSERT INTO memory_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
                    END
                    """
                )
                con.execute("INSERT INTO memory_fts(memory_fts) VALUES('rebuild')")
                con.execute("COMMIT")
            except Exception:
                con.execute("ROLLBACK")
                raise
            finally:
                con.execute("PRAGMA foreign_keys=ON")
        finally:
            con.close()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite_conn(self.db_path, timeout=15.0) as con:
            con.execute("PRAGMA synchronous=NORMAL")
            yield con

    def _active_sql_clause(self, include_superseded: bool, alias: str = "m") -> str:
        if include_superseded:
            return ""
        col = f"{alias}.status" if alias else "status"
        return f" AND {col} = 'active'"

    def _visibility_sql_clause(
        self,
        principal_id: str | None = None,
        is_admin: bool = False,
        alias: str = "m",
    ) -> tuple[str, list[Any]]:
        if is_admin:
            return "", []
        if principal_id is None:
            return "", []
        if not str(principal_id).strip():
            return " AND 1 = 0", []
        prefix = f"{alias}." if alias else ""
        sql = (
            f" AND ({prefix}owner_id = ? OR {prefix}visibility = 'public'"
            f" OR ({prefix}visibility = 'shared' AND EXISTS ("
            f"SELECT 1 FROM resource_grant rg"
            f" WHERE rg.resource_type = 'memory'"
            f" AND rg.resource_uid = {prefix}uid"
            f" AND rg.grantee_principal_id = ?"
            f")))"
        )
        return sql, [principal_id, principal_id]

    def _grants_for_resource(
        self,
        con: sqlite3.Connection,
        resource_type: str,
        resource_uid: str,
    ) -> dict[str, str]:
        rows = con.execute(
            """
            SELECT grantee_principal_id, permission
            FROM resource_grant
            WHERE resource_type = ? AND resource_uid = ?
            """,
            (resource_type, resource_uid),
        ).fetchall()
        return {str(r["grantee_principal_id"]): str(r["permission"]) for r in rows}

    def _ensure_read_access(
        self,
        con: sqlite3.Connection,
        row: sqlite3.Row,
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
        con: sqlite3.Connection,
        row: sqlite3.Row,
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

    def _fetch_tags_map(self, con: sqlite3.Connection, uids: list[str]) -> dict[str, list[str]]:
        if not uids:
            return {}
        unique_uids = list(dict.fromkeys(uids))
        tags_map: dict[str, list[str]] = {u: [] for u in unique_uids}
        for start in range(0, len(unique_uids), 500):
            chunk = unique_uids[start : start + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = con.execute(
                f"SELECT memory_uid, tag FROM memory_tag WHERE memory_uid IN ({placeholders}) ORDER BY tag ASC",
                chunk,
            ).fetchall()
            for r in rows:
                tags_map.setdefault(str(r["memory_uid"]), []).append(str(r["tag"]))
        return tags_map

    def _result_item(self, row: sqlite3.Row, tags: list[str] | None = None) -> dict[str, Any]:
        keys = row.keys()
        return {
            "uid": row["uid"],
            "ts": row["ts"],
            "scope": row["scope"],
            "status": row["status"] if "status" in keys else "active",
            "owner_id": row["owner_id"] if "owner_id" in keys else DEFAULT_OWNER_ID,
            "visibility": row["visibility"] if "visibility" in keys else "private",
            "title": row["title"],
            "snippet": _snippet(row["body"]),
            "tags": list(tags) if tags is not None else [],
        }

    def _ensure_owner_scopes(self, con: sqlite3.Connection, owner_id: str) -> None:
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        cnt_row = con.execute(
            "SELECT COUNT(*) FROM user_scope WHERE owner_id = ?",
            (clean_owner,),
        ).fetchone()
        if cnt_row is not None and int(cnt_row[0]) > 0:
            return
        now = normalize_ts_utc(None)
        con.executemany(
            """
            INSERT OR IGNORE INTO user_scope (owner_id, name, description, created_at)
            VALUES (?, ?, ?, ?)
            """,
            [(clean_owner, name, desc, now) for name, desc in DEFAULT_USER_SCOPES.items()],
        )

    def _validate_scope_in_con(self, con: sqlite3.Connection, owner_id: str, raw_scope: str) -> str:
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        self._ensure_owner_scopes(con, clean_owner)
        clean_scope = normalize_scope_name(raw_scope)
        exists = con.execute(
            "SELECT 1 FROM user_scope WHERE owner_id = ? AND name = ?",
            (clean_owner, clean_scope),
        ).fetchone()
        if exists is not None:
            return clean_scope
        rows = con.execute(
            "SELECT name, description FROM user_scope WHERE owner_id = ? ORDER BY name ASC",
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
        con: sqlite3.Connection,
        owner_id: str,
        raw_tags: list[str] | None,
    ) -> tuple[list[str], bool]:
        normalized, truncated = normalize_tags(raw_tags, max_tags=self.max_tags)
        if not normalized:
            return [], truncated
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        rows = con.execute(
            "SELECT tag FROM user_tag WHERE owner_id = ? ORDER BY tag ASC",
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
                WHERE s.owner_id = ?
                ORDER BY s.name ASC
                """,
                (clean_owner,),
            ).fetchall()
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
                "SELECT 1 FROM user_scope WHERE owner_id = ? AND name = ?",
                (clean_owner, clean_name),
            ).fetchone():
                raise ValueError(f"Scope '{clean_name}' already exists for this account")
            con.execute(
                """
                INSERT INTO user_scope (owner_id, name, description, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (clean_owner, clean_name, clean_desc, now),
            )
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
                "UPDATE user_scope SET description = ? WHERE owner_id = ? AND name = ?",
                (clean_desc, clean_owner, clean_name),
            )
            if cur.rowcount == 0:
                raise ValueError(f"Scope '{clean_name}' not found for this account")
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
                "SELECT 1 FROM user_scope WHERE owner_id = ? AND name = ?",
                (clean_owner, dst),
            ).fetchone() is None:
                raise ValueError(f"Target scope '{dst}' does not exist for this account")
            has_au = (
                con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'memory_au'"
                ).fetchone()
                is not None
            )
            if has_au:
                con.execute("DROP TRIGGER memory_au")
            try:
                cur = con.execute(
                    "UPDATE memory SET scope = ? WHERE owner_id = ? AND scope = ?",
                    (dst, clean_owner, src),
                )
                updated = int(cur.rowcount)
            finally:
                if has_au:
                    con.execute(
                        """
                        CREATE TRIGGER memory_au AFTER UPDATE ON memory BEGIN
                            INSERT INTO memory_fts(memory_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
                            INSERT INTO memory_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
                        END
                        """
                    )
            con.execute(
                "DELETE FROM user_scope WHERE owner_id = ? AND name = ?",
                (clean_owner, src),
            )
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
            in_use = int(
                con.execute(
                    "SELECT COUNT(*) FROM memory WHERE owner_id = ? AND scope = ?",
                    (clean_owner, clean_name),
                ).fetchone()[0]
            )
            if in_use > 0:
                raise ValueError(
                    f"Cannot delete scope '{clean_name}': {in_use} memory row(s) still reference it. "
                    "Merge it into another scope first."
                )
            cur = con.execute(
                "DELETE FROM user_scope WHERE owner_id = ? AND name = ?",
                (clean_owner, clean_name),
            )
            if cur.rowcount == 0:
                raise ValueError(f"Scope '{clean_name}' not found for this account")
        return {"deleted": True, "name": clean_name}

    def _resolve_uid_row(
        self,
        con: sqlite3.Connection,
        uid_prefix: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
        require_write: bool = False,
    ) -> sqlite3.Row:
        clean = uid_prefix.strip()
        if not clean:
            raise ValueError("uid must not be empty")
        exact = con.execute("SELECT * FROM memory WHERE uid = ?", (clean,)).fetchone()
        if exact is not None:
            if require_write:
                self._ensure_write_access(con, exact, principal_id, is_admin)
            else:
                self._ensure_read_access(con, exact, principal_id, is_admin)
            return exact
        vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="m")
        matches = con.execute(
            f"SELECT m.* FROM memory m WHERE m.uid LIKE ? ESCAPE '\\'{vis_sql} LIMIT 5",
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

    def _safe_embed_one(self, text: str) -> list[float] | None:
        if self.embedder is None:
            return None
        try:
            raw = self.embedder.embed_documents([text])[0]
            return normalize_vector(raw)
        except Exception as exc:
            logger.warning("Embedding unavailable during memory write: %s", exc)
            return None

    def _semantic_candidates_for_vec(
        self,
        con: sqlite3.Connection,
        q_vec: list[float],
        limit: int,
        scope: str | None = None,
        exclude_id: int | None = None,
        include_superseded: bool = False,
        tag: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
        owner_id_only: str | None = None,
    ) -> list[tuple[float, sqlite3.Row]]:
        if self.embedder is None or limit <= 0:
            return []
        join_tag = ""
        where_parts = ["v.model = ?"]
        params: list[Any] = [self.embedder.model_name]
        if not include_superseded:
            where_parts.append("m.status = 'active'")
        if tag:
            join_tag = "JOIN memory_tag mt ON mt.memory_uid = m.uid"
            where_parts.append("mt.tag = ?")
            params.append(tag)
        if scope:
            where_parts.append("m.scope = ?")
            params.append(scope.strip().lower())
        if exclude_id is not None:
            where_parts.append("m.id != ?")
            params.append(exclude_id)
        if owner_id_only is not None:
            where_parts.append("m.owner_id = ?")
            params.append(owner_id_only)
        else:
            vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="m")
            if vis_sql:
                where_parts.append(vis_sql.removeprefix(" AND "))
                params.extend(vis_params)

        # Fetch only (memory_id, vec) for scoring; load title/body only for top-k winners.
        vec_rows = con.execute(
            f"""
            SELECT v.memory_id, v.vec
            FROM memory_vec v
            JOIN memory m ON m.id = v.memory_id
            {join_tag}
            WHERE {' AND '.join(where_parts)}
            """,
            params,
        ).fetchall()
        if not vec_rows:
            return []

        q_arr = np.asarray(q_vec, dtype=np.float32)
        q_dim = q_arr.shape[0]
        ids: list[int] = []
        vecs: list[np.ndarray] = []
        for r in vec_rows:
            arr = np.frombuffer(r["vec"], dtype=np.float32)
            if arr.shape[0] != q_dim:
                raise ValueError(
                    f"Vector dimension mismatch for memory_id={r['memory_id']}: "
                    f"stored={arr.shape[0]} query={q_dim}"
                )
            ids.append(int(r["memory_id"]))
            vecs.append(arr)

        matrix = np.ascontiguousarray(np.vstack(vecs), dtype=np.float32)
        sims = matrix @ q_arr
        n = sims.shape[0]
        if n <= limit:
            top_indices = np.argsort(sims)[::-1]
        else:
            cand_idx = np.argpartition(sims, -limit)[-limit:]
            top_indices = cand_idx[np.argsort(sims[cand_idx])[::-1]]

        # Tie-break deterministically by (sim DESC, id DESC) to match previous behavior.
        ranked_pairs = sorted(
            [(float(sims[i]), ids[i]) for i in top_indices],
            key=lambda item: (item[0], item[1]),
            reverse=True,
        )
        top_ids = [mid for _, mid in ranked_pairs]
        placeholders = ",".join("?" for _ in top_ids)
        detail_rows = con.execute(
            f"""
            SELECT id, uid, ts, scope, status, owner_id, visibility, title, body
            FROM memory
            WHERE id IN ({placeholders})
            """,
            top_ids,
        ).fetchall()
        by_id = {int(r["id"]): r for r in detail_rows}
        return [(sim, by_id[mid]) for sim, mid in ranked_pairs if mid in by_id]

    def _store_vectors(self, items: list[tuple[int, str]]) -> int:
        if self.embedder is None or not items:
            return 0
        try:
            vectors = self.embedder.embed_documents([text for _, text in items])
        except EmbeddingError:
            raise
        except Exception as exc:
            raise EmbeddingError(str(exc)) from exc
        if len(vectors) != len(items):
            raise EmbeddingError(f"Expected {len(items)} embeddings, got {len(vectors)}")

        now = datetime.now(UTC).isoformat(timespec="seconds")
        rows: list[tuple[int, str, int, bytes, str]] = []
        for (memory_id, _), vec in zip(items, vectors, strict=True):
            unit = normalize_vector(vec)
            rows.append((memory_id, self.embedder.model_name, len(unit), pack_vector(unit), now))

        with self._connect() as con:
            con.executemany(
                """
                INSERT OR REPLACE INTO memory_vec (memory_id, model, dim, vec, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def _auto_weave_one(
        self,
        con: sqlite3.Connection,
        memory_id: int,
        vec: list[float],
        max_links: int = 3,
        min_similarity: float = 0.45,
        owner_id: str | None = None,
    ) -> None:
        neighbors = self._semantic_candidates_for_vec(
            con,
            vec,
            limit=max_links,
            exclude_id=memory_id,
            owner_id_only=owner_id,
        )
        now = datetime.now(UTC).isoformat(timespec="seconds")
        for sim, row in neighbors:
            if sim < min_similarity:
                continue
            other_id = int(row["id"])
            sim_val = round(float(sim), 4)
            con.execute(
                """
                INSERT OR REPLACE INTO memory_link (src_id, dst_id, similarity, kind, created_at)
                VALUES (?, ?, ?, 'semantic', ?)
                """,
                (memory_id, other_id, sim_val, now),
            )
            con.execute(
                """
                INSERT OR REPLACE INTO memory_link (src_id, dst_id, similarity, kind, created_at)
                VALUES (?, ?, ?, 'semantic', ?)
                """,
                (other_id, memory_id, sim_val, now),
            )

    def _existing_idempotent_row(
        self,
        con: sqlite3.Connection,
        clean_owner: str,
        clean_idem: str | None,
        digest_hex: str,
    ) -> dict[str, Any] | None:
        if clean_idem is not None:
            existing = con.execute(
                """
                SELECT uid, ts, scope, title, status, owner_id, visibility
                FROM memory
                WHERE owner_id = ? AND idempotency_key = ?
                """,
                (clean_owner, clean_idem),
            ).fetchone()
            if existing is not None:
                existing_tags = self._fetch_tags_map(con, [str(existing["uid"])]).get(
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
            WHERE owner_id = ? AND sha256 = ?
            """,
            (clean_owner, digest_hex),
        ).fetchone()
        if existing_hash is not None:
            existing_tags = self._fetch_tags_map(con, [str(existing_hash["uid"])]).get(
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
        """Insert a memory entry idempotently, with strict per-owner scope/tag checks, UTC ts, non-blocking embedding, and semantic dedup."""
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

        # Pre-check semantic similarity non-blockingly against active memories of the same owner.
        vec = self._safe_embed_one(_embedding_text(clean_title, clean_body))
        similar_memories: list[dict[str, Any]] = []
        if vec is not None and eff_threshold > 0.0 and dup_policy in ("warn", "skip"):
            with self._connect() as con:
                cands = self._semantic_candidates_for_vec(
                    con,
                    vec,
                    limit=3,
                    include_superseded=False,
                    owner_id_only=clean_owner,
                )
            for sim, row in cands:
                if sim >= eff_threshold:
                    similar_memories.append(
                        {
                            "uid": row["uid"],
                            "ts": row["ts"],
                            "scope": row["scope"],
                            "title": row["title"],
                            "similarity": round(float(sim), 4),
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
        uid_seed = digest_hex if clean_owner == DEFAULT_OWNER_ID else hashlib.sha256(
            f"{clean_owner}\n{digest_hex}".encode()
        ).hexdigest()
        uid = ""
        memory_id = 0
        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            hit = self._existing_idempotent_row(con, clean_owner, clean_idem, digest_hex)
            if hit is not None:
                return hit
            uid_len = 10
            uid = uid_seed[:uid_len]
            while con.execute("SELECT 1 FROM memory WHERE uid = ?", (uid,)).fetchone():
                uid_len += 2
                uid = uid_seed[:uid_len] if uid_len <= len(uid_seed) else f"{uid_seed[:10]}{uid_len}"

            try:
                cur = con.execute(
                    """
                    INSERT INTO memory (
                        uid, ts, scope, title, body, sha256, idempotency_key, src,
                        status, owner_id, visibility, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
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
                        clean_owner,
                        clean_visibility,
                        created_at,
                    ),
                )
            except sqlite3.IntegrityError:
                con.rollback()
                retry_hit = self._existing_idempotent_row(con, clean_owner, clean_idem, digest_hex)
                if retry_hit is not None:
                    return retry_hit
                raise

            assert cur.lastrowid is not None
            memory_id = int(cur.lastrowid)
            if final_tags:
                con.executemany(
                    "INSERT OR IGNORE INTO memory_tag (memory_uid, tag) VALUES (?, ?)",
                    [(uid, t) for t in final_tags],
                )

        embedded = False
        if vec is not None and self.embedder is not None:
            try:
                now = normalize_ts_utc(None)
                with self._connect() as con:
                    con.execute(
                        """
                        INSERT OR REPLACE INTO memory_vec (memory_id, model, dim, vec, created_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (memory_id, self.embedder.model_name, len(vec), pack_vector(vec), now),
                    )
                    self._auto_weave_one(con, memory_id, vec, owner_id=clean_owner)
                embedded = True
            except Exception as exc:
                logger.warning("Post-commit vector persist failed for %s: %s", uid, exc)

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
        """Create a new active memory that supersedes target_uid, preserving history and links."""
        with self._connect() as con:
            target = self._resolve_uid_row(
                con,
                target_uid,
                principal_id=principal_id,
                is_admin=is_admin,
                require_write=True,
            )
            if target["status"] == "superseded":
                raise ValueError(
                    f"Memory '{target['uid']}' is already superseded by '{target['superseded_by_uid']}'"
                )
            inherited_tags = self._fetch_tags_map(con, [str(target["uid"])]).get(str(target["uid"]), [])

        target_owner = str(target["owner_id"])
        target_visibility = str(target["visibility"])
        new_visibility = (
            target_visibility if visibility is None else normalize_visibility(visibility)
        )
        if (
            new_visibility != target_visibility
            and principal_id
            and not is_admin
            and target_owner != principal_id
        ):
            raise PermissionError("Only the owner or an admin can change memory visibility.")

        new_title = (target["title"] if title is None else title).strip()
        new_body = (target["body"] if body is None else body).strip()
        if not new_title or not new_body:
            raise ValueError("title and body must not be empty")

        now_utc = datetime.now(UTC)
        entry_ts = normalize_ts_utc(ts if (ts is not None and ts.strip()) else str(target["ts"]))
        created_at = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

        with self._connect() as con:
            if scope is None:
                clean_scope = str(target["scope"])
            else:
                try:
                    clean_scope = self._validate_scope_in_con(con, target_owner, scope)
                except ValueError:
                    if principal_id is not None and not is_admin and principal_id != target_owner:
                        raise ValueError("Invalid scope for target memory owner") from None
                    raise
            if tags is None:
                final_tags = list(inherited_tags)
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

        vec = self._safe_embed_one(_embedding_text(new_title, new_body))

        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            if scope is not None:
                try:
                    clean_scope = self._validate_scope_in_con(con, target_owner, scope)
                except ValueError:
                    if principal_id is not None and not is_admin and principal_id != target_owner:
                        raise ValueError("Invalid scope for target memory owner") from None
                    raise
            if tags is not None:
                try:
                    final_tags, tags_truncated = self._validate_tags_in_con(con, target_owner, tags)
                except ValueError:
                    if principal_id is not None and not is_admin and principal_id != target_owner:
                        raise ValueError("Invalid tags for target memory owner") from None
                    raise

            cur_target = con.execute(
                "SELECT id, uid, status, superseded_by_uid, owner_id, visibility FROM memory WHERE id = ?",
                (target["id"],),
            ).fetchone()
            if cur_target is None:
                raise ValueError(f"Memory not found for uid '{target['uid']}'")
            self._ensure_write_access(con, cur_target, principal_id, is_admin)
            if (
                new_visibility != str(cur_target["visibility"] or "private")
                and principal_id
                and not is_admin
                and str(cur_target["owner_id"]) != principal_id
            ):
                raise PermissionError("Only the owner or an admin can change memory visibility.")
            if cur_target["status"] == "superseded":
                raise ValueError(
                    f"Memory '{cur_target['uid']}' is already superseded by '{cur_target['superseded_by_uid']}'"
                )

            if con.execute(
                "SELECT 1 FROM memory WHERE owner_id = ? AND sha256 = ?",
                (target_owner, digest_hex),
            ).fetchone():
                digest_hex = hashlib.sha256(
                    f"{digest_hex}\nsupersedes:{cur_target['uid']}".encode()
                ).hexdigest()
                salt = 1
                while con.execute(
                    "SELECT 1 FROM memory WHERE owner_id = ? AND sha256 = ?",
                    (target_owner, digest_hex),
                ).fetchone():
                    digest_hex = hashlib.sha256(
                        f"{digest_hex}\n{salt}".encode()
                    ).hexdigest()
                    salt += 1

            uid_len = 10
            new_uid = digest_hex[:uid_len]
            while con.execute("SELECT 1 FROM memory WHERE uid = ?", (new_uid,)).fetchone():
                uid_len += 2
                new_uid = digest_hex[:uid_len] if uid_len <= len(digest_hex) else f"{digest_hex[:10]}{uid_len}"

            try:
                cur = con.execute(
                    """
                    INSERT INTO memory (
                        uid, ts, scope, title, body, sha256, idempotency_key, src,
                        status, supersedes_uid, superseded_by_uid, owner_id, visibility, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, NULL, ?, 'active', ?, NULL, ?, ?, ?)
                    """,
                    (
                        new_uid,
                        entry_ts,
                        clean_scope,
                        new_title,
                        new_body,
                        digest_hex,
                        src,
                        cur_target["uid"],
                        target_owner,
                        new_visibility,
                        created_at,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(
                    f"Memory '{cur_target['uid']}' is already superseded (concurrent update)."
                ) from exc
            assert cur.lastrowid is not None
            memory_id = int(cur.lastrowid)

            con.execute(
                "UPDATE memory SET status = 'superseded', superseded_by_uid = ? WHERE id = ?",
                (new_uid, cur_target["id"]),
            )

            if final_tags:
                con.executemany(
                    "INSERT OR IGNORE INTO memory_tag (memory_uid, tag) VALUES (?, ?)",
                    [(new_uid, t) for t in final_tags],
                )

            # Inherit resource grants on supersede so sharing stays intact.
            prior_grants = con.execute(
                """
                SELECT grantee_principal_id, permission
                FROM resource_grant
                WHERE resource_type = 'memory' AND resource_uid = ?
                """,
                (cur_target["uid"],),
            ).fetchall()
            if prior_grants:
                con.executemany(
                    """
                    INSERT OR IGNORE INTO resource_grant
                        (resource_type, resource_uid, grantee_principal_id, permission, created_at)
                    VALUES ('memory', ?, ?, ?, ?)
                    """,
                    [
                        (new_uid, str(g["grantee_principal_id"]), str(g["permission"]), created_at)
                        for g in prior_grants
                    ],
                )

            asset_links: dict[str, str] = {}
            if not replace_assets:
                prior_links = con.execute(
                    "SELECT asset_uid, role FROM memory_asset WHERE memory_uid = ?",
                    (cur_target["uid"],),
                ).fetchall()
                for row in prior_links:
                    asset_links[str(row["asset_uid"])] = str(row["role"])

            for au in detach_asset_uids or []:
                clean_au = str(au).strip()
                if clean_au:
                    asset_links.pop(clean_au, None)

            for au in attach_asset_uids or []:
                clean_au = str(au).strip()
                if clean_au:
                    asset_links.setdefault(clean_au, "attachment")

            if asset_links:
                con.executemany(
                    """
                    INSERT OR REPLACE INTO memory_asset (memory_uid, asset_uid, role, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    [(new_uid, au, role, created_at) for au, role in sorted(asset_links.items())],
                )
            final_asset_uids = sorted(asset_links.keys())

        embedded = False
        if vec is not None and self.embedder is not None:
            try:
                now = datetime.now(UTC).isoformat(timespec="seconds")
                with self._connect() as con:
                    con.execute(
                        """
                        INSERT OR REPLACE INTO memory_vec (memory_id, model, dim, vec, created_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (memory_id, self.embedder.model_name, len(vec), pack_vector(vec), now),
                    )
                    self._auto_weave_one(con, memory_id, vec, owner_id=target_owner)
                embedded = True
            except Exception as exc:
                logger.warning("Post-commit vector persist failed for %s: %s", new_uid, exc)

        result: dict[str, Any] = {
            "created": True,
            "uid": new_uid,
            "supersedes_uid": cur_target["uid"],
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

    def _lexical_rows(
        self,
        con: sqlite3.Connection,
        fts_expr: str,
        limit: int,
        recent: bool,
        scope: str | None,
        include_superseded: bool = False,
        tag: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> list[sqlite3.Row]:
        order_clause = "m.ts DESC, m.id DESC" if recent else "bm25(memory_fts) ASC, m.ts DESC"
        params: list[Any] = [fts_expr]
        join_tag = ""
        scope_filter = self._active_sql_clause(include_superseded, alias="m")
        if tag:
            join_tag = "JOIN memory_tag mt ON mt.memory_uid = m.uid"
            scope_filter += " AND mt.tag = ?"
            params.append(tag)
        if scope:
            scope_filter += " AND m.scope = ?"
            params.append(scope.strip().lower())
        vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="m")
        scope_filter += vis_sql
        params.extend(vis_params)
        params.append(limit)

        sql = f"""
            SELECT m.id, m.uid, m.ts, m.scope, m.status, m.owner_id, m.visibility, m.title, m.body
            FROM memory_fts
            JOIN memory m ON m.id = memory_fts.rowid
            {join_tag}
            WHERE memory_fts MATCH ?{scope_filter}
            ORDER BY {order_clause}
            LIMIT ?
        """
        return con.execute(sql, params).fetchall()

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
        """Search memories via hybrid RRF (BM25 + vector cosine), semantic, lexical, or recent mode."""
        clean_mode = (mode or "relevant").strip().lower()
        if clean_mode not in SEARCH_MODES:
            raise ValueError(f"mode must be one of: {', '.join(SEARCH_MODES)}")

        clamped_limit = max(1, min(int(limit), 25))
        clean_scope = scope.strip().lower() if scope and scope.strip() else None
        raw_tag = tag.strip() if tag else ""
        has_tag_filter = bool(raw_tag)
        clean_tag = normalize_tag(raw_tag) if has_tag_filter else None

        strategy = clean_mode
        if clean_mode == "relevant":
            strategy = "hybrid" if self.embedder is not None else "lexical"

        if strategy in ("lexical", "recent"):
            fts_expr = _sanitize_fts_query(query)
            if not fts_expr:
                raise ValueError("query must contain searchable terms")
            if has_tag_filter and not clean_tag:
                return {"query": query.strip(), "mode": clean_mode, "count": 0, "results": []}
            with self._connect() as con:
                rows = self._lexical_rows(
                    con,
                    fts_expr,
                    clamped_limit,
                    strategy == "recent",
                    clean_scope,
                    include_superseded=include_superseded,
                    tag=clean_tag,
                    principal_id=principal_id,
                    is_admin=is_admin,
                )
                tags_map = self._fetch_tags_map(con, [str(r["uid"]) for r in rows])
            results = [
                {**self._result_item(r, tags_map.get(str(r["uid"]), [])), "matched_by": ["lexical"]}
                for r in rows
            ]
            return {"query": query.strip(), "mode": clean_mode, "count": len(results), "results": results}

        if self.embedder is None:
            raise ValueError(f"mode '{clean_mode}' requires an embeddings provider")
        if has_tag_filter and not clean_tag:
            return {"query": query.strip(), "mode": clean_mode, "strategy": strategy, "count": 0, "results": []}
        clean_query = query.strip()
        if not clean_query:
            raise ValueError("query must not be empty")

        pool = max(clamped_limit * 5, 50)
        response: dict[str, Any] = {"query": clean_query, "mode": clean_mode, "strategy": strategy}

        q_vec: list[float] | None = None
        try:
            raw_q = self.embedder.embed_query(clean_query)
            q_vec = normalize_vector(raw_q)
        except Exception as exc:
            if strategy == "semantic":
                if isinstance(exc, EmbeddingError):
                    raise
                raise EmbeddingError(str(exc)) from exc
            logger.warning("Semantic branch unavailable, falling back to lexical: %s", exc)
            response["degraded"] = f"semantic search unavailable, lexical only: {exc}"

        vec_rows: list[dict[str, Any]] = []
        with self._connect() as con:
            if q_vec is not None:
                cands = self._semantic_candidates_for_vec(
                    con,
                    q_vec,
                    limit=pool,
                    scope=clean_scope,
                    include_superseded=include_superseded,
                    tag=clean_tag,
                    principal_id=principal_id,
                    is_admin=is_admin,
                )
                vec_rows = [
                    {
                        **self._result_item(row),
                        "vector_similarity": round(float(sim), 4),
                    }
                    for sim, row in cands
                ]

            if strategy == "semantic":
                results = [{**r, "matched_by": ["vector"]} for r in vec_rows[:clamped_limit]]
            else:
                fts_expr = _sanitize_fts_query(clean_query)
                lex_raw = (
                    self._lexical_rows(
                        con,
                        fts_expr,
                        pool,
                        False,
                        clean_scope,
                        include_superseded=include_superseded,
                        tag=clean_tag,
                        principal_id=principal_id,
                        is_admin=is_admin,
                    )
                    if fts_expr
                    else []
                )
                lex_rows = [self._result_item(r) for r in lex_raw]
                results = fuse_rrf(lex_rows, vec_rows, limit=clamped_limit)

            if results:
                tags_map = self._fetch_tags_map(con, [str(r["uid"]) for r in results])
                for item in results:
                    item["tags"] = tags_map.get(str(item["uid"]), [])

        response["count"] = len(results)
        response["results"] = results
        return response

    def pending_embeddings(self) -> int:
        """Count memories lacking a vector for the currently configured embedding model."""
        with self._connect() as con:
            if self.embedder is None:
                row = con.execute(
                    """
                    SELECT COUNT(*) FROM memory m
                    LEFT JOIN memory_vec v ON v.memory_id = m.id
                    WHERE m.status = 'active' AND v.memory_id IS NULL
                    """
                ).fetchone()
            else:
                row = con.execute(
                    """
                    SELECT COUNT(*) FROM memory m
                    LEFT JOIN memory_vec v ON v.memory_id = m.id AND v.model = ?
                    WHERE v.memory_id IS NULL
                    """,
                    (self.embedder.model_name,),
                ).fetchone()
        return int(row[0])

    def reindex(
        self,
        batch_size: int = 32,
        limit: int | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Embed pending memories or re-embed rows from another model; stops cleanly on first failure."""
        if self.embedder is None:
            raise ValueError("reindex requires an embeddings provider")
        clamped_batch = max(1, min(int(batch_size), 256))
        if force:
            sql = "SELECT m.id, m.title, m.body FROM memory m ORDER BY m.id ASC"
            params: list[Any] = []
        else:
            sql = """
                SELECT m.id, m.title, m.body FROM memory m
                LEFT JOIN memory_vec v ON v.memory_id = m.id AND v.model = ?
                WHERE v.memory_id IS NULL
                ORDER BY m.id ASC
            """
            params = [self.embedder.model_name]
        if limit is not None:
            sql += " LIMIT ?"
            params.append(max(1, int(limit)))

        with self._connect() as con:
            todo = [(int(r["id"]), _embedding_text(r["title"], r["body"])) for r in con.execute(sql, params)]

        embedded = 0
        error: str | None = None
        for start in range(0, len(todo), clamped_batch):
            try:
                embedded += self._store_vectors(todo[start : start + clamped_batch])
            except EmbeddingError as exc:
                error = str(exc)
                logger.warning("Reindex stopped after %d memories: %s", embedded, exc)
                break

        report: dict[str, Any] = {
            "model": self.embedder.model_name,
            "embedded": embedded,
            "pending": self.pending_embeddings(),
        }
        if error is not None:
            report["error"] = error
        return report

    def weave(self, top_k: int = 5, min_similarity: float = 0.45) -> dict[str, Any]:
        """Compute kNN semantic links across all active stored vectors using batched NumPy matmul."""
        clamped_k = max(1, min(int(top_k), 20))
        thresh = max(0.0, min(float(min_similarity), 1.0))
        batch_size = 512

        with self._connect() as con:
            if self.embedder is not None:
                rows = con.execute(
                    """
                    SELECT v.memory_id, m.owner_id, v.vec
                    FROM memory_vec v
                    JOIN memory m ON m.id = v.memory_id
                    WHERE v.model = ? AND m.status = 'active'
                    ORDER BY v.memory_id ASC
                    """,
                    (self.embedder.model_name,),
                ).fetchall()
            else:
                rows = con.execute(
                    """
                    SELECT v.memory_id, m.owner_id, v.vec
                    FROM memory_vec v
                    JOIN memory m ON m.id = v.memory_id
                    WHERE m.status = 'active'
                    ORDER BY v.memory_id ASC
                    """
                ).fetchall()

            by_owner: dict[str, tuple[list[int], list[np.ndarray]]] = {}
            for r in rows:
                owner = str(r["owner_id"])
                arr = np.frombuffer(r["vec"], dtype=np.float32)
                bucket = by_owner.setdefault(owner, ([], []))
                if bucket[1] and arr.shape[0] != bucket[1][0].shape[0]:
                    raise ValueError(
                        f"Vector dimension mismatch in weave for owner '{owner}': "
                        f"{arr.shape[0]} != {bucket[1][0].shape[0]}"
                    )
                bucket[0].append(int(r["memory_id"]))
                bucket[1].append(arr)

            con.execute("DELETE FROM memory_link WHERE kind = 'semantic'")
            now = datetime.now(UTC).isoformat(timespec="seconds")

            edges: list[tuple[int, int, float, str, str]] = []
            for owner_ids, vec_list in by_owner.values():
                count = len(owner_ids)
                if count < 2:
                    continue
                matrix = np.ascontiguousarray(np.vstack(vec_list), dtype=np.float32)
                eff_k = min(clamped_k, count - 1)
                for start in range(0, count, batch_size):
                    end = min(start + batch_size, count)
                    sims = matrix[start:end] @ matrix.T
                    # Mask self-similarity on the diagonal.
                    for local_i in range(end - start):
                        sims[local_i, start + local_i] = -np.inf
                    if eff_k < count:
                        cand_cols = np.argpartition(sims, -eff_k, axis=1)[:, -eff_k:]
                    else:
                        cand_cols = np.broadcast_to(np.arange(count), (end - start, count))
                    for local_i in range(end - start):
                        src_id = owner_ids[start + local_i]
                        cols = cand_cols[local_i]
                        row_scores = sims[local_i, cols]
                        order = np.argsort(row_scores)[::-1]
                        for pos in order:
                            sim = float(row_scores[pos])
                            if sim < thresh:
                                break
                            dst_id = owner_ids[int(cols[pos])]
                            sim_val = round(sim, 4)
                            edges.append((src_id, dst_id, sim_val, "semantic", now))
                            edges.append((dst_id, src_id, sim_val, "semantic", now))

            if edges:
                con.executemany(
                    """
                    INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT (src_id, dst_id) DO UPDATE SET
                        similarity = MAX(memory_link.similarity, excluded.similarity),
                        created_at = excluded.created_at
                    """,
                    edges,
                )
            total_links = int(con.execute("SELECT COUNT(*) FROM memory_link").fetchone()[0])

        return {
            "memories_scanned": len(rows),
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
        """Return semantically linked memories from memory_link, falling back to live kNN."""
        clamped_limit = max(1, min(int(limit), 20))
        thresh = max(0.0, min(float(min_similarity), 1.0))

        with self._connect() as con:
            target = self._resolve_uid_row(con, uid, principal_id=principal_id, is_admin=is_admin)
            active_sql = self._active_sql_clause(include_superseded, alias="m")
            vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="m")
            rows = con.execute(
                f"""
                SELECT m.uid, m.ts, m.scope, m.status, m.owner_id, m.visibility, m.title, m.body, l.similarity, l.kind
                FROM memory_link l
                JOIN memory m ON m.id = l.dst_id
                WHERE l.src_id = ? AND l.similarity >= ?{active_sql}{vis_sql}
                ORDER BY l.similarity DESC, m.ts DESC
                LIMIT ?
                """,
                [target["id"], thresh, *vis_params, clamped_limit],
            ).fetchall()

            source = "graph"
            tags_map = self._fetch_tags_map(con, [str(r["uid"]) for r in rows])
            items = [
                {
                    **self._result_item(r, tags_map.get(str(r["uid"]), [])),
                    "similarity": round(float(r["similarity"]), 4),
                    "kind": r["kind"],
                }
                for r in rows
            ]

            if not items:
                if self.embedder is not None:
                    vec_row = con.execute(
                        "SELECT vec FROM memory_vec WHERE memory_id = ? AND model = ?",
                        (target["id"], self.embedder.model_name),
                    ).fetchone()
                else:
                    vec_row = None
                if vec_row is not None and self.embedder is not None:
                    q_vec = np.frombuffer(vec_row["vec"], dtype=np.float32).tolist()
                    cands = self._semantic_candidates_for_vec(
                        con,
                        q_vec,
                        limit=clamped_limit,
                        exclude_id=int(target["id"]),
                        include_superseded=include_superseded,
                        principal_id=principal_id,
                        is_admin=is_admin,
                    )
                    knn_tags = self._fetch_tags_map(con, [str(row["uid"]) for _, row in cands])
                    items = [
                        {
                            **self._result_item(row, knn_tags.get(str(row["uid"]), [])),
                            "similarity": round(float(sim), 4),
                            "kind": "live_knn",
                        }
                        for sim, row in cands
                        if sim >= thresh
                    ]
                    source = "live_knn" if items else "empty"
                else:
                    source = "empty"

        return {
            "target_uid": target["uid"],
            "target_title": target["title"],
            "source": source,
            "count": len(items),
            "related": items,
        }

    def link_asset(
        self,
        memory_uid: str,
        asset_uid: str,
        role: str = "attachment",
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Link an asset uid to a memory uid with a validated role."""
        clean_asset_uid = asset_uid.strip()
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
                VALUES (?, ?, ?, ?)
                ON CONFLICT (memory_uid, asset_uid) DO UPDATE SET
                    role = excluded.role,
                    created_at = excluded.created_at
                """,
                (mem["uid"], clean_asset_uid, clean_role, now),
            )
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
        clean_asset_uid = asset_uid.strip()
        if not clean_asset_uid:
            raise ValueError("asset_uid must not be empty")
        with self._connect() as con:
            mem = self._resolve_uid_row(
                con, memory_uid, principal_id=principal_id, is_admin=is_admin, require_write=True
            )
            cur = con.execute(
                "DELETE FROM memory_asset WHERE memory_uid = ? AND asset_uid = ?",
                (mem["uid"], clean_asset_uid),
            )
        return {
            "unlinked": cur.rowcount > 0,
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
        """Return all asset links for a given memory uid."""
        with self._connect() as con:
            mem = self._resolve_uid_row(con, memory_uid, principal_id=principal_id, is_admin=is_admin)
            rows = con.execute(
                """
                SELECT asset_uid, role, created_at
                FROM memory_asset
                WHERE memory_uid = ?
                ORDER BY created_at ASC, asset_uid ASC
                """,
                (mem["uid"],),
            ).fetchall()
        return [
            {
                "asset_uid": str(r["asset_uid"]),
                "role": str(r["role"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def get_memory_links_for_asset(
        self,
        asset_uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> list[dict[str, Any]]:
        """Return memory summaries linked to a given asset uid."""
        clean_asset_uid = asset_uid.strip()
        if not clean_asset_uid:
            return []
        vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="m")
        with self._connect() as con:
            rows = con.execute(
                f"""
                SELECT m.uid, m.scope, m.title, m.ts, ma.role, m.status, m.owner_id, m.visibility
                FROM memory_asset ma
                JOIN memory m ON m.uid = ma.memory_uid
                WHERE ma.asset_uid = ?{vis_sql}
                ORDER BY m.ts DESC, m.id DESC
                """,
                [clean_asset_uid, *vis_params],
            ).fetchall()
        return [
            {
                "uid": str(r["uid"]),
                "scope": str(r["scope"]),
                "title": str(r["title"]),
                "ts": str(r["ts"]),
                "role": str(r["role"]),
                "status": str(r["status"]),
                "owner_id": str(r["owner_id"]),
                "visibility": str(r["visibility"]),
            }
            for r in rows
        ]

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
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (resource_type, resource_uid, grantee_principal_id) DO UPDATE SET
                    permission = excluded.permission,
                    created_at = excluded.created_at
                """,
                (rtype, uid, grantee, perm, now),
            )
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
                WHERE resource_type = ? AND resource_uid = ? AND grantee_principal_id = ?
                """,
                (rtype, uid, grantee),
            )
        return {
            "revoked": cur.rowcount > 0,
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
                WHERE resource_type = ? AND resource_uid = ?
                ORDER BY created_at ASC, grantee_principal_id ASC
                """,
                (rtype, uid),
            ).fetchall()
        return [
            {
                "resource_type": str(r["resource_type"]),
                "resource_uid": str(r["resource_uid"]),
                "grantee_principal_id": str(r["grantee_principal_id"]),
                "permission": str(r["permission"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def get_linked_asset_uids(self) -> set[str]:
        """Return distinct asset_uid values referenced by memory_asset."""
        with self._connect() as con:
            rows = con.execute("SELECT DISTINCT asset_uid FROM memory_asset").fetchall()
        return {str(r["asset_uid"]) for r in rows}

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
                    "SELECT tag, description, created_at FROM user_tag WHERE owner_id = ?",
                    (eff_owner,),
                ).fetchall()
                mem_rows = con.execute(
                    """
                    SELECT mt.tag, COUNT(*) AS cnt
                    FROM memory_tag mt
                    JOIN memory m ON m.uid = mt.memory_uid
                    WHERE m.status = 'active' AND m.owner_id = ?
                    GROUP BY mt.tag
                    """,
                    (eff_owner,),
                ).fetchall()
            else:
                if principal_id is not None and not is_admin:
                    tag_rows = con.execute(
                        "SELECT tag, description, created_at FROM user_tag WHERE owner_id = ?",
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
                vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="m")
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

        by_tag: dict[str, dict[str, Any]] = {}
        for r in tag_rows:
            t = str(r["tag"])
            mc = mem_counts.get(t, 0)
            ac = asset_counts.get(t, 0)
            by_tag[t] = {
                "tag": t,
                "description": str(r["description"]),
                "memory_count": mc,
                "asset_count": ac,
                "total_count": mc + ac,
                "created_at": str(r["created_at"]),
            }
        for t in set(mem_counts.keys()) | set(asset_counts.keys()):
            if t not in by_tag:
                mc = mem_counts.get(t, 0)
                ac = asset_counts.get(t, 0)
                by_tag[t] = {
                    "tag": t,
                    "description": "",
                    "memory_count": mc,
                    "asset_count": ac,
                    "total_count": mc + ac,
                    "created_at": "",
                }

        items = list(by_tag.values())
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
                "SELECT 1 FROM user_tag WHERE owner_id = ? AND tag = ?",
                (clean_owner, clean_tag),
            ).fetchone():
                raise ValueError(f"Tag '{clean_tag}' already exists for this account")
            con.execute(
                """
                INSERT INTO user_tag (owner_id, tag, description, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (clean_owner, clean_tag, clean_desc, now),
            )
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
                "UPDATE user_tag SET description = ? WHERE owner_id = ? AND tag = ?",
                (clean_desc, clean_owner, clean_tag),
            )
            if cur.rowcount == 0:
                raise ValueError(f"Tag '{clean_tag}' not found for this account")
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
                "SELECT 1 FROM user_tag WHERE owner_id = ? AND tag = ?",
                (clean_owner, new),
            ).fetchone() is None:
                raise ValueError(f"Target tag '{new}' does not exist for this account")
            affected_count = int(
                con.execute(
                    """
                    SELECT COUNT(*)
                    FROM memory_tag mt
                    JOIN memory m ON m.uid = mt.memory_uid
                    WHERE mt.tag = ? AND m.owner_id = ?
                    """,
                    (old, clean_owner),
                ).fetchone()[0]
            )
            if affected_count > 0:
                con.execute(
                    """
                    INSERT OR IGNORE INTO memory_tag (memory_uid, tag)
                    SELECT mt.memory_uid, ?
                    FROM memory_tag mt
                    JOIN memory m ON m.uid = mt.memory_uid
                    WHERE mt.tag = ? AND m.owner_id = ?
                    """,
                    (new, old, clean_owner),
                )
                con.execute(
                    """
                    DELETE FROM memory_tag
                    WHERE tag = ? AND memory_uid IN (
                        SELECT uid FROM memory WHERE owner_id = ?
                    )
                    """,
                    (old, clean_owner),
                )
            con.execute(
                "DELETE FROM user_tag WHERE owner_id = ? AND tag = ?",
                (clean_owner, old),
            )

        return {
            "old_tag": old,
            "new_tag": new,
            "memories_updated": affected_count,
        }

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
                WHERE tag = ? AND memory_uid IN (
                    SELECT uid FROM memory WHERE owner_id = ?
                )
                """,
                (clean_tag, clean_owner),
            )
            memories_updated = int(cur_links.rowcount)
            con.execute(
                "DELETE FROM user_tag WHERE owner_id = ? AND tag = ?",
                (clean_owner, clean_tag),
            )
        return {
            "tag": clean_tag,
            "memories_updated": memories_updated,
        }

    def stats(self) -> dict[str, Any]:
        """Return counts of memories, lifecycle statuses, vectors, links, and asset links."""
        model = self.embedder.model_name if self.embedder is not None else ""
        with self._connect() as con:
            total = int(con.execute("SELECT COUNT(*) FROM memory").fetchone()[0])
            active = int(
                con.execute("SELECT COUNT(*) FROM memory WHERE status = 'active'").fetchone()[0]
            )
            superseded = int(
                con.execute("SELECT COUNT(*) FROM memory WHERE status = 'superseded'").fetchone()[0]
            )
            links = int(con.execute("SELECT COUNT(*) FROM memory_link").fetchone()[0])
            asset_links = int(con.execute("SELECT COUNT(*) FROM memory_asset").fetchone()[0])
            if model:
                embedded = int(
                    con.execute("SELECT COUNT(*) FROM memory_vec WHERE model = ?", (model,)).fetchone()[0]
                )
            else:
                embedded = int(con.execute("SELECT COUNT(*) FROM memory_vec").fetchone()[0])
        return {
            "total": total,
            "active": active,
            "superseded": superseded,
            "embedded": embedded,
            "pending": max(0, total - embedded),
            "links": links,
            "asset_links": asset_links,
            "embedding_model": model or None,
        }

    def get(
        self,
        uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Return the complete memory entry including lifecycle fields, tags, and asset links."""
        with self._connect() as con:
            row = self._resolve_uid_row(con, uid, principal_id=principal_id, is_admin=is_admin)
            tags = self._fetch_tags_map(con, [str(row["uid"])]).get(str(row["uid"]), [])
            link_rows = con.execute(
                """
                SELECT asset_uid, role, created_at
                FROM memory_asset
                WHERE memory_uid = ?
                ORDER BY created_at ASC, asset_uid ASC
                """,
                (row["uid"],),
            ).fetchall()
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
            "asset_links": [
                {
                    "asset_uid": str(r["asset_uid"]),
                    "role": str(r["role"]),
                    "created_at": str(r["created_at"]),
                }
                for r in link_rows
            ],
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
        clean_scope = scope.strip().lower() if scope and scope.strip() else None
        raw_tag = tag.strip() if tag else ""
        has_tag_filter = bool(raw_tag)
        clean_tag = normalize_tag(raw_tag) if has_tag_filter else None

        with self._connect() as con:
            active_sql = self._active_sql_clause(include_superseded, alias="m")
            vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="m")
            base_params = list(vis_params)
            total = int(
                con.execute(
                    f"SELECT COUNT(*) FROM memory m WHERE 1=1{active_sql}{vis_sql}",
                    base_params,
                ).fetchone()[0]
            )
            scopes_dict: dict[str, int] = {}
            top_tags: list[dict[str, Any]] = []
            if include_facets:
                scope_rows = con.execute(
                    f"SELECT m.scope, COUNT(*) AS cnt FROM memory m WHERE 1=1{active_sql}{vis_sql} GROUP BY m.scope ORDER BY cnt DESC, m.scope ASC",
                    base_params,
                ).fetchall()
                scopes_dict = {r["scope"]: int(r["cnt"]) for r in scope_rows}

                top_tag_where = [f"1=1{active_sql}{vis_sql}"]
                top_tag_params: list[Any] = list(base_params)
                if clean_scope:
                    top_tag_where.append("m.scope = ?")
                    top_tag_params.append(clean_scope)
                top_tag_rows = con.execute(
                    f"""
                    SELECT mt.tag, COUNT(*) AS cnt
                    FROM memory_tag mt
                    JOIN memory m ON m.uid = mt.memory_uid
                    WHERE {' AND '.join(top_tag_where)}
                    GROUP BY mt.tag
                    ORDER BY cnt DESC, mt.tag ASC
                    LIMIT 15
                    """,
                    top_tag_params,
                ).fetchall()
                top_tags = [{"tag": str(r["tag"]), "count": int(r["cnt"])} for r in top_tag_rows]

            join_tag = ""
            where_parts = [f"1=1{active_sql}"]
            params: list[Any] = []
            if has_tag_filter and not clean_tag:
                where_parts.append("1 = 0")
            elif clean_tag:
                join_tag = "JOIN memory_tag mt ON mt.memory_uid = m.uid"
                where_parts.append("mt.tag = ?")
                params.append(clean_tag)
            if clean_scope:
                where_parts.append("m.scope = ?")
                params.append(clean_scope)
            if vis_sql:
                where_parts.append(vis_sql.removeprefix(" AND "))
                params.extend(vis_params)

            params.extend([clamped_limit, clamped_offset])
            rows = con.execute(
                f"""
                SELECT m.uid, m.ts, m.scope, m.status, m.owner_id, m.visibility, m.title
                FROM memory m
                {join_tag}
                WHERE {' AND '.join(where_parts)}
                ORDER BY m.ts DESC, m.id DESC
                LIMIT ? OFFSET ?
                """,
                params,
            ).fetchall()
            tags_map = self._fetch_tags_map(con, [str(r["uid"]) for r in rows])

        entries = [
            {
                **dict(r),
                "tags": tags_map.get(str(r["uid"]), []),
            }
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
            active_sql = self._active_sql_clause(include_superseded, alias="")
            vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="")
            t_ts = target["ts"]
            t_id = int(target["id"])

            before = con.execute(
                f"""
                SELECT id, uid, ts, scope, status, owner_id, visibility, title, body
                FROM memory
                WHERE (ts < ? OR (ts = ? AND id < ?)){active_sql}{vis_sql}
                ORDER BY ts DESC, id DESC
                LIMIT ?
                """,
                [t_ts, t_ts, t_id, *vis_params, clamped_window],
            ).fetchall()
            before.reverse()

            after = con.execute(
                f"""
                SELECT id, uid, ts, scope, status, owner_id, visibility, title, body
                FROM memory
                WHERE (ts > ? OR (ts = ? AND id > ?)){active_sql}{vis_sql}
                ORDER BY ts ASC, id ASC
                LIMIT ?
                """,
                [t_ts, t_ts, t_id, *vis_params, clamped_window],
            ).fetchall()

            slice_rows = [*before, target, *after]
            tags_map = self._fetch_tags_map(con, [str(r["uid"]) for r in slice_rows])

        items = [
            {
                **self._result_item(r, tags_map.get(str(r["uid"]), [])),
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
        """Return 1 random older active memory (serendipity) + up to 3 recent active memories within budget."""
        clamped_budget = max(100, min(int(budget), 1500))
        char_limit = clamped_budget * 4

        with self._connect() as con:
            vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="")
            recent_rows = con.execute(
                f"SELECT id, uid, ts, scope, status, owner_id, visibility, title, body FROM memory WHERE status = 'active'{vis_sql} ORDER BY ts DESC, id DESC LIMIT 3",
                vis_params,
            ).fetchall()
            recent_ids = [r["id"] for r in recent_rows]
            serendipity = None
            if recent_ids:
                placeholders = ",".join("?" for _ in recent_ids)
                cnt_row = con.execute(
                    f"SELECT COUNT(*) FROM memory WHERE status = 'active' AND id NOT IN ({placeholders}){vis_sql}",
                    [*recent_ids, *vis_params],
                ).fetchone()
                older_count = int(cnt_row[0]) if cnt_row else 0
                if older_count > 0:
                    rand_offset = random.randrange(older_count)
                    serendipity = con.execute(
                        f"SELECT id, uid, ts, scope, status, owner_id, visibility, title, body FROM memory WHERE status = 'active' AND id NOT IN ({placeholders}){vis_sql} ORDER BY id ASC LIMIT 1 OFFSET ?",
                        [*recent_ids, *vis_params, rand_offset],
                    ).fetchone()
            tag_uids = [str(r["uid"]) for r in recent_rows]
            if serendipity is not None:
                tag_uids.append(str(serendipity["uid"]))
            tags_map = self._fetch_tags_map(con, tag_uids)

        items: list[dict[str, Any]] = []
        used_chars = 0

        def _append_item(row: sqlite3.Row, role: str) -> None:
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
                "tags": tags_map.get(str(row["uid"]), []),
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
            active_sql = self._active_sql_clause(include_superseded, alias="m")
            vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="m")
            where = [f"1=1{active_sql}{vis_sql}"]
            params: list[Any] = list(vis_params)
            if clean_scope:
                where.append("m.scope = ?")
                params.append(clean_scope)
            params.append(clamped_limit)
            rows = con.execute(
                f"""
                SELECT m.id, m.uid, m.ts, m.scope, m.status, m.owner_id, m.visibility, m.title
                FROM memory m
                WHERE {' AND '.join(where)}
                ORDER BY m.ts DESC, m.id DESC
                LIMIT ?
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
                placeholders = ",".join("?" for _ in ids)
                link_rows = con.execute(
                    f"""
                    SELECT src_id, dst_id, similarity
                    FROM memory_link
                    WHERE similarity >= ?
                      AND src_id IN ({placeholders})
                      AND dst_id IN ({placeholders})
                    ORDER BY similarity DESC
                    """,
                    [thresh, *ids, *ids],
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
        """Atomically reassign memories from one owner_id to another without splitting supersede chains.

        Preserves uid, content, embeddings, semantic links, asset links, and tags.
        If a row (or any row in its supersede chain) collides on (to_owner_id, sha256),
        the chain is left under from_owner_id and counted under ``skipped_conflicts``.
        """
        src = (from_owner_id or "").strip()
        dst = (to_owner_id or "").strip()
        if not src or not dst:
            raise ValueError("from_owner_id and to_owner_id must not be empty")
        with self._connect() as con:
            if not dry_run and src != dst:
                con.execute("BEGIN IMMEDIATE")
            rows = con.execute(
                """
                SELECT id, uid, sha256, idempotency_key, supersedes_uid, superseded_by_uid
                FROM memory
                WHERE owner_id = ?
                ORDER BY id ASC
                """,
                (src,),
            ).fetchall()
            matched = len(rows)
            if src == dst or matched == 0:
                return {"matched": matched, "updated": 0, "skipped_conflicts": 0}

            src_hashes = list({str(r["sha256"]) for r in rows})
            existing_dst_hashes: set[str] = set()
            for start in range(0, len(src_hashes), 500):
                chunk = src_hashes[start : start + 500]
                ph = ",".join("?" for _ in chunk)
                for dr in con.execute(
                    f"SELECT sha256 FROM memory WHERE owner_id = ? AND sha256 IN ({ph})",
                    [dst, *chunk],
                ).fetchall():
                    existing_dst_hashes.add(str(dr["sha256"]))

            src_idemp = list({str(r["idempotency_key"]) for r in rows if r["idempotency_key"]})
            existing_dst_idemp: set[str] = set()
            for start in range(0, len(src_idemp), 500):
                chunk = src_idemp[start : start + 500]
                ph = ",".join("?" for _ in chunk)
                for dr in con.execute(
                    f"SELECT idempotency_key FROM memory WHERE owner_id = ? AND idempotency_key IN ({ph})",
                    [dst, *chunk],
                ).fetchall():
                    existing_dst_idemp.add(str(dr["idempotency_key"]))

            # Expand conflict set transitively across supersede chains so chains never split owners.
            neighbors: dict[str, set[str]] = {}
            by_uid: dict[str, sqlite3.Row] = {}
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
            for start in range(0, len(to_update), 500):
                id_chunk = to_update[start : start + 500]
                ph = ",".join("?" for _ in id_chunk)
                con.execute(
                    f"UPDATE memory SET owner_id = ? WHERE owner_id = ? AND id IN ({ph})",
                    [dst, src, *id_chunk],
                )
            con.execute(
                """
                INSERT OR IGNORE INTO user_scope (owner_id, name, description, created_at)
                SELECT ?, name, description, created_at FROM user_scope WHERE owner_id = ?
                """,
                (dst, src),
            )
            con.execute(
                """
                INSERT OR IGNORE INTO user_tag (owner_id, tag, description, created_at)
                SELECT ?, tag, description, created_at FROM user_tag WHERE owner_id = ?
                """,
                (dst, src),
            )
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
            has_au = (
                con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'memory_au'"
                ).fetchone()
                is not None
            )
            if has_au:
                con.execute("DROP TRIGGER memory_au")
            try:
                con.executemany("UPDATE memory SET ts = ? WHERE id = ?", updates)
            finally:
                if has_au:
                    con.execute(
                        """
                        CREATE TRIGGER memory_au AFTER UPDATE ON memory BEGIN
                            INSERT INTO memory_fts(memory_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
                            INSERT INTO memory_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
                        END
                        """
                    )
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
            for start in range(0, len(uids), 500):
                uid_chunk = uids[start : start + 500]
                ph = ",".join("?" for _ in uid_chunk)
                con.execute(
                    f"DELETE FROM resource_grant WHERE resource_type = 'memory' AND resource_uid IN ({ph})",
                    uid_chunk,
                )
            for start in range(0, len(ids), 500):
                id_chunk = ids[start : start + 500]
                ph = ",".join("?" for _ in id_chunk)
                con.execute(f"DELETE FROM memory WHERE id IN ({ph})", id_chunk)
            return {"matched": len(rows), "deleted": len(rows)}

    def hot_backup(self, dest_path: Path) -> None:
        """Create a consistent WAL-safe hot backup using sqlite3.Connection.backup."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as src_con, contextlib.closing(sqlite3.connect(str(dest_path))) as dst_con:
            src_con.backup(dst_con)

    def health_ping(self) -> bool:
        """Fast lightweight database liveness check."""
        try:
            with self._connect() as con:
                row = con.execute("SELECT 1").fetchone()
            return bool(row and row[0] == 1)
        except Exception as exc:
            logger.warning("SQLite memory health_ping failed: %s", exc)
            return False

    def integrity_check(self) -> bool:
        """Verify SQLite database integrity with error logging."""
        try:
            with self._connect() as con:
                res = con.execute("PRAGMA integrity_check").fetchone()
            ok = res is not None and res[0] == "ok"
            if not ok:
                logger.error("SQLite memory integrity_check failed: %r", res)
            return ok
        except Exception as exc:
            logger.error("SQLite memory integrity_check raised error: %s", exc)
            return False
