"""PostgreSQL + pgvector episodic memory store with RRF hybrid search."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

import psycopg
from pgvector.psycopg import register_vector
from psycopg.rows import dict_row

from .embeddings import EmbeddingProvider
from .hybrid import fuse_rrf
from .memory_store import _snippet


def _memory_schema_sql(dim: int) -> str:
    return f"""
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS memory (
    id              BIGSERIAL PRIMARY KEY,
    uid             TEXT UNIQUE NOT NULL,
    ts              TEXT NOT NULL,
    scope           TEXT NOT NULL,
    title           TEXT NOT NULL,
    body            TEXT NOT NULL,
    sha256          TEXT UNIQUE NOT NULL,
    idempotency_key TEXT UNIQUE,
    src             TEXT NOT NULL DEFAULT 'mcp',
    created_at      TEXT NOT NULL,
    tsv             TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('simple', coalesce(title, '')), 'A') ||
        setweight(to_tsvector('simple', coalesce(body, '')), 'B')
    ) STORED,
    embedding       vector({int(dim)})
);

CREATE INDEX IF NOT EXISTS idx_pg_memory_ts ON memory(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_pg_memory_scope ON memory(scope);
CREATE INDEX IF NOT EXISTS idx_pg_memory_tsv ON memory USING GIN(tsv);
CREATE INDEX IF NOT EXISTS idx_pg_memory_embedding ON memory USING hnsw (embedding vector_cosine_ops);
"""


class PostgresMemoryStore:
    """Episodic memory repository backed by PostgreSQL + pgvector."""

    def __init__(
        self,
        database_url: str,
        embedder: EmbeddingProvider | None = None,
        embedding_dim: int = 384,
    ) -> None:
        self.database_url = database_url
        self.embedder = embedder
        self.embedding_dim = int(embedder.dim if embedder else embedding_dim)
        with psycopg.connect(self.database_url, autocommit=True) as con:
            con.execute("CREATE EXTENSION IF NOT EXISTS vector")
        with self._connect() as con:
            con.execute(_memory_schema_sql(self.embedding_dim))

    def _connect(self) -> psycopg.Connection[dict[str, Any]]:
        con = psycopg.connect(self.database_url, row_factory=dict_row)
        register_vector(con)
        return con

    def _embed_text(self, title: str, body: str) -> list[float] | None:
        if self.embedder is None:
            return None
        return self.embedder.embed_documents([f"{title}\n\n{body}"])[0]

    def _resolve_uid_row(self, con: psycopg.Connection[dict[str, Any]], uid_prefix: str) -> dict[str, Any]:
        clean = uid_prefix.strip()
        if not clean:
            raise ValueError("uid must not be empty")
        exact = con.execute(
            "SELECT id, uid, ts, scope, title, body, sha256, src, created_at FROM memory WHERE uid = %s",
            (clean,),
        ).fetchone()
        if exact is not None:
            return exact
        matches = con.execute(
            "SELECT id, uid, ts, scope, title, body, sha256, src, created_at FROM memory WHERE uid LIKE %s LIMIT 5",
            (f"{clean}%",),
        ).fetchall()
        if not matches:
            raise ValueError(f"Memory not found for uid '{clean}'")
        if len(matches) > 1:
            raise ValueError(f"Ambiguous uid prefix '{clean}' ({len(matches)}+ matches)")
        return matches[0]

    def append(
        self,
        title: str,
        body: str,
        scope: str = "note",
        ts: str | None = None,
        idempotency_key: str | None = None,
        src: str = "mcp",
    ) -> dict[str, Any]:
        """Insert a memory entry idempotently with automatic vector embedding."""
        clean_title = title.strip()
        clean_body = body.strip()
        clean_scope = (scope or "note").strip()
        if not clean_title or not clean_body:
            raise ValueError("title and body must not be empty")

        now_utc = datetime.now(timezone.utc)
        entry_ts = ts.strip() if ts and ts.strip() else now_utc.strftime("%Y-%m-%d")
        created_at = now_utc.isoformat(timespec="seconds")
        clean_idem = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None

        digest_hex = hashlib.sha256(
            f"{clean_scope}\n{clean_title}\n{clean_body}".encode("utf-8")
        ).hexdigest()

        with self._connect() as con:
            if clean_idem is not None:
                existing = con.execute(
                    "SELECT uid, ts, scope, title FROM memory WHERE idempotency_key = %s",
                    (clean_idem,),
                ).fetchone()
                if existing is not None:
                    return {"created": False, "reason": "idempotency_key", **existing}

            existing_hash = con.execute(
                "SELECT uid, ts, scope, title FROM memory WHERE sha256 = %s",
                (digest_hex,),
            ).fetchone()
            if existing_hash is not None:
                return {"created": False, "reason": "sha256", **existing_hash}

            uid_len = 10
            uid = digest_hex[:uid_len]
            while con.execute("SELECT 1 FROM memory WHERE uid = %s", (uid,)).fetchone():
                uid_len += 2
                uid = digest_hex[:uid_len] if uid_len <= len(digest_hex) else f"{digest_hex[:10]}{uid_len}"

            vec = self._embed_text(clean_title, clean_body)
            con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, idempotency_key, src, created_at, embedding)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (uid, entry_ts, clean_scope, clean_title, clean_body, digest_hex, clean_idem, src, created_at, vec),
            )
            return {
                "created": True,
                "uid": uid,
                "ts": entry_ts,
                "scope": clean_scope,
                "title": clean_title,
                "sha256": digest_hex,
                "embedded": vec is not None,
            }

    def search(
        self,
        query: str,
        limit: int = 8,
        mode: str = "hybrid",
        scope: str | None = None,
    ) -> dict[str, Any]:
        """Search memories using hybrid RRF (tsvector + pgvector), semantic, lexical, or recent mode."""
        clean_query = query.strip()
        if not clean_query:
            raise ValueError("query must not be empty")
        clamped_limit = max(1, min(int(limit), 25))
        normalized_mode = (mode or "hybrid").strip().lower()
        if normalized_mode == "relevant":
            normalized_mode = "hybrid" if self.embedder is not None else "lexical"

        scope_sql = " AND scope = %s" if (scope and scope.strip()) else ""
        scope_params: list[Any] = [scope.strip()] if (scope and scope.strip()) else []
        cand_limit = max(clamped_limit * 4, 40)

        with self._connect() as con:
            if normalized_mode == "recent":
                rows = con.execute(
                    f"""
                    SELECT uid, ts, scope, title, body
                    FROM memory
                    WHERE tsv @@ plainto_tsquery('simple', %s){scope_sql}
                    ORDER BY ts DESC, id DESC
                    LIMIT %s
                    """,
                    [clean_query, *scope_params, clamped_limit],
                ).fetchall()
                results = [
                    {
                        "uid": r["uid"],
                        "ts": r["ts"],
                        "scope": r["scope"],
                        "title": r["title"],
                        "snippet": _snippet(r["body"]),
                        "matched_by": ["lexical"],
                    }
                    for r in rows
                ]
                return {"query": clean_query, "mode": "recent", "count": len(results), "results": results}

            lex_rows: list[dict[str, Any]] = []
            if normalized_mode in ("hybrid", "lexical"):
                raw_lex = con.execute(
                    f"""
                    SELECT uid, ts, scope, title, body,
                           ts_rank_cd(tsv, plainto_tsquery('simple', %s)) AS lex_rank
                    FROM memory
                    WHERE tsv @@ plainto_tsquery('simple', %s){scope_sql}
                    ORDER BY lex_rank DESC, ts DESC, id DESC
                    LIMIT %s
                    """,
                    [clean_query, clean_query, *scope_params, cand_limit],
                ).fetchall()
                lex_rows = [
                    {
                        "uid": r["uid"],
                        "ts": r["ts"],
                        "scope": r["scope"],
                        "title": r["title"],
                        "snippet": _snippet(r["body"]),
                    }
                    for r in raw_lex
                ]

            vec_rows: list[dict[str, Any]] = []
            if normalized_mode in ("hybrid", "semantic") and self.embedder is not None:
                q_vec = self.embedder.embed_query(clean_query)
                raw_vec = con.execute(
                    f"""
                    SELECT uid, ts, scope, title, body,
                           1.0 - (embedding <=> %s::vector) AS similarity
                    FROM memory
                    WHERE embedding IS NOT NULL{scope_sql}
                    ORDER BY embedding <=> %s::vector ASC, ts DESC
                    LIMIT %s
                    """,
                    [q_vec, *scope_params, q_vec, cand_limit],
                ).fetchall()
                vec_rows = [
                    {
                        "uid": r["uid"],
                        "ts": r["ts"],
                        "scope": r["scope"],
                        "title": r["title"],
                        "snippet": _snippet(r["body"]),
                        "vector_similarity": round(float(r["similarity"]), 4),
                    }
                    for r in raw_vec
                ]

        if normalized_mode == "lexical":
            results = [{**r, "matched_by": ["lexical"]} for r in lex_rows[:clamped_limit]]
        elif normalized_mode == "semantic":
            results = [{**r, "matched_by": ["vector"]} for r in vec_rows[:clamped_limit]]
        else:
            results = fuse_rrf(lex_rows, vec_rows, limit=clamped_limit)

        return {
            "query": clean_query,
            "mode": normalized_mode,
            "count": len(results),
            "results": results,
        }

    def get(self, uid: str) -> dict[str, Any]:
        """Return the complete memory entry for a uid or unique prefix."""
        with self._connect() as con:
            row = self._resolve_uid_row(con, uid)
        return {
            "uid": row["uid"],
            "ts": row["ts"],
            "scope": row["scope"],
            "title": row["title"],
            "body": row["body"],
            "sha256": row["sha256"],
            "src": row["src"],
            "created_at": row["created_at"],
        }

    def index(self, limit: int = 30, offset: int = 0, scope: str | None = None) -> dict[str, Any]:
        """Return a compact low-token overview (total, scopes breakdown, and titles only)."""
        clamped_limit = max(1, min(int(limit), 100))
        clamped_offset = max(0, int(offset))

        with self._connect() as con:
            total = int(con.execute("SELECT COUNT(*) AS c FROM memory").fetchone()["c"])
            scope_rows = con.execute(
                "SELECT scope, COUNT(*) AS cnt FROM memory GROUP BY scope ORDER BY cnt DESC, scope ASC"
            ).fetchall()
            scopes_dict = {r["scope"]: int(r["cnt"]) for r in scope_rows}

            if scope and scope.strip():
                rows = con.execute(
                    "SELECT uid, ts, scope, title FROM memory WHERE scope = %s ORDER BY ts DESC, id DESC LIMIT %s OFFSET %s",
                    (scope.strip(), clamped_limit, clamped_offset),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT uid, ts, scope, title FROM memory ORDER BY ts DESC, id DESC LIMIT %s OFFSET %s",
                    (clamped_limit, clamped_offset),
                ).fetchall()

        return {
            "total": total,
            "scopes": scopes_dict,
            "count": len(rows),
            "offset": clamped_offset,
            "entries": rows,
        }

    def around(self, uid: str, window: int = 2) -> dict[str, Any]:
        """Return chronological context entries before and after a target memory."""
        clamped_window = max(1, min(int(window), 10))
        with self._connect() as con:
            target = self._resolve_uid_row(con, uid)
            ordered = con.execute(
                "SELECT id, uid, ts, scope, title, body FROM memory ORDER BY ts ASC, id ASC"
            ).fetchall()

        idx = next(i for i, r in enumerate(ordered) if r["id"] == target["id"])
        start = max(0, idx - clamped_window)
        end = min(len(ordered), idx + clamped_window + 1)
        items = [
            {
                "uid": r["uid"],
                "ts": r["ts"],
                "scope": r["scope"],
                "title": r["title"],
                "snippet": _snippet(r["body"]),
                "is_target": r["id"] == target["id"],
            }
            for r in ordered[start:end]
        ]
        return {"target_uid": target["uid"], "window": clamped_window, "entries": items}

    def digest(self, budget: int = 400) -> dict[str, Any]:
        """Return 1 random older memory (serendipity) + up to 3 recent memories within char budget."""
        clamped_budget = max(100, min(int(budget), 1500))
        char_limit = clamped_budget * 4

        with self._connect() as con:
            recent_rows = con.execute(
                "SELECT id, uid, ts, scope, title, body FROM memory ORDER BY ts DESC, id DESC LIMIT 3"
            ).fetchall()
            recent_ids = [r["id"] for r in recent_rows]
            serendipity = None
            if recent_ids:
                serendipity = con.execute(
                    "SELECT id, uid, ts, scope, title, body FROM memory WHERE NOT (id = ANY(%s)) ORDER BY RANDOM() LIMIT 1",
                    (recent_ids,),
                ).fetchone()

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
                "title": row["title"],
                "snippet": text,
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

    def import_rows(self, rows: list[dict[str, Any]]) -> dict[str, int]:
        """Idempotently import raw memory rows (used for SQLite -> PostgreSQL migration)."""
        inserted = 0
        skipped = 0
        with self._connect() as con:
            for r in rows:
                cur = con.execute(
                    """
                    INSERT INTO memory (uid, ts, scope, title, body, sha256, idempotency_key, src, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        r["uid"],
                        r["ts"],
                        r["scope"],
                        r["title"],
                        r["body"],
                        r["sha256"],
                        r.get("idempotency_key"),
                        r.get("src", "migration"),
                        r["created_at"],
                    ),
                )
                if cur.rowcount:
                    inserted += 1
                else:
                    skipped += 1
        return {"inserted": inserted, "skipped": skipped}

    def backfill_embeddings(self, force: bool = False, batch_size: int = 32) -> int:
        """Compute and persist embeddings for rows missing them (or all rows if force=True)."""
        if self.embedder is None:
            return 0
        with self._connect() as con:
            where = "" if force else "WHERE embedding IS NULL"
            rows = con.execute(f"SELECT id, title, body FROM memory {where} ORDER BY id ASC").fetchall()
            updated = 0
            for start in range(0, len(rows), batch_size):
                chunk = rows[start : start + batch_size]
                texts = [f"{r['title']}\n\n{r['body']}" for r in chunk]
                vectors = self.embedder.embed_documents(texts)
                for row, vec in zip(chunk, vectors):
                    con.execute("UPDATE memory SET embedding = %s WHERE id = %s", (vec, row["id"]))
                    updated += 1
        return updated

    def stats(self) -> dict[str, int]:
        """Return total and embedded row counts."""
        with self._connect() as con:
            row = con.execute(
                "SELECT COUNT(*) AS total, COUNT(embedding) AS embedded FROM memory"
            ).fetchone()
        return {"total": int(row["total"]), "embedded": int(row["embedded"])}

    def export_snapshot(self) -> list[dict[str, Any]]:
        """Export all memory rows inside a REPEATABLE READ transaction for backups."""
        with psycopg.connect(self.database_url, row_factory=dict_row) as con:
            con.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            rows = con.execute(
                "SELECT uid, ts, scope, title, body, sha256, idempotency_key, src, created_at FROM memory ORDER BY ts ASC, id ASC"
            ).fetchall()
            con.commit()
        return rows

    def integrity_check(self) -> bool:
        """Verify PostgreSQL connectivity and pgvector extension presence."""
        try:
            with self._connect() as con:
                row = con.execute("SELECT 1 AS ok").fetchone()
            return bool(row and row["ok"] == 1)
        except Exception:
            return False
