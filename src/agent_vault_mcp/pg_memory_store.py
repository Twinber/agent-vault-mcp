"""PostgreSQL + pgvector episodic memory store with RRF hybrid search, semantic graph & privacy."""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Any

import psycopg
from pgvector.psycopg import register_vector
from psycopg.rows import dict_row

from .embeddings import EmbeddingError, EmbeddingProvider, normalize_vector
from .hybrid import fuse_rrf
from .memory_store import DUPLICATE_POLICIES, SEARCH_MODES, _snippet

logger = logging.getLogger(__name__)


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
    embedding       vector({int(dim)}),
    embedding_model TEXT
);

ALTER TABLE memory ADD COLUMN IF NOT EXISTS embedding_model TEXT;

CREATE INDEX IF NOT EXISTS idx_pg_memory_ts ON memory(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_pg_memory_scope ON memory(scope);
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
"""


class PostgresMemoryStore:
    """Episodic memory repository backed by PostgreSQL + pgvector."""

    def __init__(
        self,
        database_url: str,
        embedder: EmbeddingProvider | None = None,
        embedding_dim: int = 256,
        private_scopes: set[str] | None = None,
        dedup_threshold: float = 0.85,
    ) -> None:
        self.database_url = database_url
        self.embedder = embedder
        self.embedding_dim = int(embedder.dim if (embedder and embedder.dim > 0) else embedding_dim)
        scopes = private_scopes if private_scopes is not None else {"private"}
        self.private_scopes = {s.strip().lower() for s in scopes if s.strip()}
        self.dedup_threshold = max(0.0, min(float(dedup_threshold), 1.0))

        with psycopg.connect(self.database_url, autocommit=True) as con:
            con.execute("CREATE EXTENSION IF NOT EXISTS vector")
        with self._connect() as con:
            con.execute(_memory_schema_sql(self.embedding_dim))

    def _connect(self) -> psycopg.Connection[dict[str, Any]]:
        con = psycopg.connect(self.database_url, row_factory=dict_row)
        register_vector(con)
        return con

    def _is_private(self, scope: str) -> bool:
        return scope.strip().lower() in self.private_scopes

    def _private_sql(self, exclude_private: bool, alias: str = "") -> tuple[str, list[Any]]:
        if not exclude_private or not self.private_scopes:
            return "", []
        col = f"LOWER({alias}.scope)" if alias else "LOWER(scope)"
        return f" AND NOT ({col} = ANY(%s))", [sorted(self.private_scopes)]

    def _result_item(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "uid": row["uid"],
            "ts": row["ts"],
            "scope": row["scope"],
            "is_private": self._is_private(row["scope"]),
            "title": row["title"],
            "snippet": _snippet(row["body"]),
        }

    def _safe_embed_one(self, title: str, body: str) -> list[float] | None:
        if self.embedder is None:
            return None
        try:
            raw = self.embedder.embed_documents([f"{title}\n\n{body}"])[0]
            return normalize_vector(raw)
        except Exception as exc:
            logger.warning("Embedding unavailable during PostgreSQL write: %s", exc)
            return None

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

    def _auto_weave_one(
        self,
        con: psycopg.Connection[dict[str, Any]],
        memory_id: int,
        vec: list[float],
        max_links: int = 3,
        min_similarity: float = 0.45,
    ) -> None:
        neighbors = con.execute(
            """
            SELECT id, 1.0 - (embedding <=> %s::vector) AS similarity
            FROM memory
            WHERE embedding IS NOT NULL AND id != %s
            ORDER BY embedding <=> %s::vector ASC
            LIMIT %s
            """,
            (vec, memory_id, vec, max_links),
        ).fetchall()
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for r in neighbors:
            sim = float(r["similarity"])
            if sim < min_similarity:
                continue
            other_id = int(r["id"])
            sim_val = round(sim, 4)
            con.execute(
                """
                INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at)
                VALUES (%s, %s, %s, 'semantic', %s)
                ON CONFLICT (src_id, dst_id) DO UPDATE SET
                    similarity = GREATEST(memory_link.similarity, EXCLUDED.similarity),
                    created_at = EXCLUDED.created_at
                """,
                (memory_id, other_id, sim_val, now),
            )
            con.execute(
                """
                INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at)
                VALUES (%s, %s, %s, 'semantic', %s)
                ON CONFLICT (src_id, dst_id) DO UPDATE SET
                    similarity = GREATEST(memory_link.similarity, EXCLUDED.similarity),
                    created_at = EXCLUDED.created_at
                """,
                (other_id, memory_id, sim_val, now),
            )

    def append(
        self,
        title: str,
        body: str,
        scope: str = "note",
        ts: str | None = None,
        idempotency_key: str | None = None,
        src: str = "mcp",
        dedup_threshold: float | None = None,
        on_duplicate: str = "warn",
    ) -> dict[str, Any]:
        """Insert a memory entry idempotently with resilient embedding & semantic dedup."""
        clean_title = title.strip()
        clean_body = body.strip()
        clean_scope = (scope or "note").strip()
        if not clean_title or not clean_body:
            raise ValueError("title and body must not be empty")

        dup_policy = (on_duplicate or "warn").strip().lower()
        if dup_policy not in DUPLICATE_POLICIES:
            raise ValueError(f"on_duplicate must be one of: {', '.join(DUPLICATE_POLICIES)}")
        eff_threshold = self.dedup_threshold if dedup_threshold is None else float(dedup_threshold)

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

        vec = self._safe_embed_one(clean_title, clean_body)
        similar_memories: list[dict[str, Any]] = []
        if vec is not None and eff_threshold > 0.0 and dup_policy in ("warn", "skip"):
            with self._connect() as con:
                cands = con.execute(
                    """
                    SELECT uid, ts, scope, title,
                           1.0 - (embedding <=> %s::vector) AS similarity
                    FROM memory
                    WHERE embedding IS NOT NULL
                    ORDER BY embedding <=> %s::vector ASC
                    LIMIT 3
                    """,
                    (vec, vec),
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
        with self._connect() as con:
            uid_len = 10
            uid = digest_hex[:uid_len]
            while con.execute("SELECT 1 FROM memory WHERE uid = %s", (uid,)).fetchone():
                uid_len += 2
                uid = digest_hex[:uid_len] if uid_len <= len(digest_hex) else f"{digest_hex[:10]}{uid_len}"

            row = con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, idempotency_key, src, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (uid, entry_ts, clean_scope, clean_title, clean_body, digest_hex, clean_idem, src, created_at),
            ).fetchone()
            memory_id = int(row["id"])
            con.commit()

        embedded = False
        if vec is not None and self.embedder is not None:
            try:
                with self._connect() as con:
                    con.execute(
                        "UPDATE memory SET embedding = %s, embedding_model = %s WHERE id = %s",
                        (vec, self.embedder.model_name, memory_id),
                    )
                    self._auto_weave_one(con, memory_id, vec)
                    con.commit()
                embedded = True
            except Exception as exc:
                logger.warning("Post-commit pgvector update failed for %s: %s", uid, exc)

        result: dict[str, Any] = {
            "created": True,
            "uid": uid,
            "ts": entry_ts,
            "scope": clean_scope,
            "is_private": self._is_private(clean_scope),
            "title": clean_title,
            "sha256": digest_hex,
            "embedded": embedded,
        }
        if similar_memories:
            result["similar_memories"] = similar_memories
        return result

    def search(
        self,
        query: str,
        limit: int = 8,
        mode: str = "hybrid",
        scope: str | None = None,
        exclude_private: bool = False,
    ) -> dict[str, Any]:
        """Search memories using hybrid RRF (tsvector + pgvector), semantic, lexical, or recent mode."""
        clean_mode = (mode or "hybrid").strip().lower()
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
        scope_params: list[Any] = [scope.strip()] if (scope and scope.strip()) else []
        priv_sql, priv_params = self._private_sql(exclude_private, alias="")
        filter_sql = scope_sql + priv_sql
        filter_params = [*scope_params, *priv_params]
        cand_limit = max(clamped_limit * 5, 50)

        if strategy == "recent":
            with self._connect() as con:
                rows = con.execute(
                    f"""
                    SELECT uid, ts, scope, title, body
                    FROM memory
                    WHERE tsv @@ plainto_tsquery('simple', %s){filter_sql}
                    ORDER BY ts DESC, id DESC
                    LIMIT %s
                    """,
                    [clean_query, *filter_params, clamped_limit],
                ).fetchall()
            results = [{**self._result_item(r), "matched_by": ["lexical"]} for r in rows]
            return {"query": clean_query, "mode": clean_mode, "count": len(results), "results": results}

        lex_rows: list[dict[str, Any]] = []
        if strategy in ("hybrid", "lexical"):
            with self._connect() as con:
                raw_lex = con.execute(
                    f"""
                    SELECT uid, ts, scope, title, body,
                           ts_rank_cd(tsv, plainto_tsquery('simple', %s)) AS lex_rank
                    FROM memory
                    WHERE tsv @@ plainto_tsquery('simple', %s){filter_sql}
                    ORDER BY lex_rank DESC, ts DESC, id DESC
                    LIMIT %s
                    """,
                    [clean_query, clean_query, *filter_params, cand_limit],
                ).fetchall()
            lex_rows = [self._result_item(r) for r in raw_lex]

        vec_rows: list[dict[str, Any]] = []
        degraded: str | None = None
        if strategy in ("hybrid", "semantic") and self.embedder is not None:
            try:
                q_vec = normalize_vector(self.embedder.embed_query(clean_query))
                with self._connect() as con:
                    raw_vec = con.execute(
                        f"""
                        SELECT uid, ts, scope, title, body,
                               1.0 - (embedding <=> %s::vector) AS similarity
                        FROM memory
                        WHERE embedding IS NOT NULL{filter_sql}
                        ORDER BY embedding <=> %s::vector ASC, ts DESC
                        LIMIT %s
                        """,
                        [q_vec, *filter_params, q_vec, cand_limit],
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

    def get(self, uid: str) -> dict[str, Any]:
        """Return the complete memory entry for a uid or unique prefix."""
        with self._connect() as con:
            row = self._resolve_uid_row(con, uid)
        return {
            "uid": row["uid"],
            "ts": row["ts"],
            "scope": row["scope"],
            "is_private": self._is_private(row["scope"]),
            "title": row["title"],
            "body": row["body"],
            "sha256": row["sha256"],
            "src": row["src"],
            "created_at": row["created_at"],
        }

    def index(
        self,
        limit: int = 30,
        offset: int = 0,
        scope: str | None = None,
        exclude_private: bool = False,
    ) -> dict[str, Any]:
        """Return a compact low-token overview (total, scopes breakdown, and titles only)."""
        clamped_limit = max(1, min(int(limit), 100))
        clamped_offset = max(0, int(offset))

        priv_sql, priv_params = self._private_sql(exclude_private, alias="")
        where_parts = ["1=1"]
        params: list[Any] = []
        if scope and scope.strip():
            where_parts.append("scope = %s")
            params.append(scope.strip())
        if exclude_private and self.private_scopes:
            where_parts.append("NOT (LOWER(scope) = ANY(%s))")
            params.append(sorted(self.private_scopes))

        with self._connect() as con:
            total = int(
                con.execute(f"SELECT COUNT(*) AS c FROM memory WHERE 1=1{priv_sql}", priv_params).fetchone()["c"]
            )
            scope_rows = con.execute(
                f"SELECT scope, COUNT(*) AS cnt FROM memory WHERE 1=1{priv_sql} GROUP BY scope ORDER BY cnt DESC, scope ASC",
                priv_params,
            ).fetchall()
            scopes_dict = {r["scope"]: int(r["cnt"]) for r in scope_rows}

            params.extend([clamped_limit, clamped_offset])
            rows = con.execute(
                f"SELECT uid, ts, scope, title FROM memory WHERE {' AND '.join(where_parts)} ORDER BY ts DESC, id DESC LIMIT %s OFFSET %s",
                params,
            ).fetchall()

        entries = [{**r, "is_private": self._is_private(r["scope"])} for r in rows]
        return {
            "total": total,
            "scopes": scopes_dict,
            "count": len(entries),
            "offset": clamped_offset,
            "entries": entries,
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
                **self._result_item(r),
                "is_target": r["id"] == target["id"],
            }
            for r in ordered[start:end]
        ]
        return {"target_uid": target["uid"], "window": clamped_window, "entries": items}

    def digest(self, budget: int = 400, exclude_private: bool = False) -> dict[str, Any]:
        """Return 1 random older memory (serendipity) + up to 3 recent memories within char budget."""
        clamped_budget = max(100, min(int(budget), 1500))
        char_limit = clamped_budget * 4

        priv_sql, priv_params = self._private_sql(exclude_private, alias="")
        with self._connect() as con:
            recent_rows = con.execute(
                f"SELECT id, uid, ts, scope, title, body FROM memory WHERE 1=1{priv_sql} ORDER BY ts DESC, id DESC LIMIT 3",
                priv_params,
            ).fetchall()
            recent_ids = [r["id"] for r in recent_rows]
            serendipity = None
            if recent_ids:
                serendipity = con.execute(
                    f"SELECT id, uid, ts, scope, title, body FROM memory WHERE NOT (id = ANY(%s)){priv_sql} ORDER BY RANDOM() LIMIT 1",
                    [recent_ids, *priv_params],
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
                "is_private": self._is_private(row["scope"]),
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
        return int(row["c"])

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

            with self._connect() as con:
                for row, vec in zip(chunk, vectors):
                    con.execute(
                        "UPDATE memory SET embedding = %s, embedding_model = %s WHERE id = %s",
                        (vec, self.embedder.model_name, row["id"]),
                    )
                    embedded += 1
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
        """Compute top-k semantic links across embedded memories via pgvector and upsert memory_link."""
        clamped_k = max(1, min(int(top_k), 20))
        thresh = max(0.0, min(float(min_similarity), 1.0))

        with self._connect() as con:
            rows = con.execute(
                "SELECT id, embedding FROM memory WHERE embedding IS NOT NULL ORDER BY id ASC"
            ).fetchall()
            con.execute("DELETE FROM memory_link WHERE kind = 'semantic'")
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            for src in rows:
                src_id = int(src["id"])
                neighbors = con.execute(
                    """
                    SELECT id, 1.0 - (embedding <=> %s::vector) AS similarity
                    FROM memory
                    WHERE embedding IS NOT NULL AND id != %s
                    ORDER BY embedding <=> %s::vector ASC
                    LIMIT %s
                    """,
                    (src["embedding"], src_id, src["embedding"], clamped_k),
                ).fetchall()
                for n in neighbors:
                    sim = float(n["similarity"])
                    if sim < thresh:
                        continue
                    dst_id = int(n["id"])
                    sim_val = round(sim, 4)
                    for a, b in ((src_id, dst_id), (dst_id, src_id)):
                        con.execute(
                            """
                            INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at)
                            VALUES (%s, %s, %s, 'semantic', %s)
                            ON CONFLICT (src_id, dst_id) DO UPDATE SET
                                similarity = GREATEST(memory_link.similarity, EXCLUDED.similarity),
                                created_at = EXCLUDED.created_at
                            """,
                            (a, b, sim_val, now),
                        )
            total_links = int(con.execute("SELECT COUNT(*) AS c FROM memory_link").fetchone()["c"])
            con.commit()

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
        exclude_private: bool = False,
    ) -> dict[str, Any]:
        """Return semantically linked memories from memory_link, falling back to live pgvector kNN."""
        clamped_limit = max(1, min(int(limit), 20))
        thresh = max(0.0, min(float(min_similarity), 1.0))

        with self._connect() as con:
            target = self._resolve_uid_row(con, uid)
            priv_sql, priv_params = self._private_sql(exclude_private, alias="m")
            rows = con.execute(
                f"""
                SELECT m.uid, m.ts, m.scope, m.title, m.body, l.similarity, l.kind
                FROM memory_link l
                JOIN memory m ON m.id = l.dst_id
                WHERE l.src_id = %s AND l.similarity >= %s{priv_sql}
                ORDER BY l.similarity DESC, m.ts DESC
                LIMIT %s
                """,
                [target["id"], thresh, *priv_params, clamped_limit],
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
                    "SELECT embedding FROM memory WHERE id = %s", (target["id"],)
                ).fetchone()
                if emb_row and emb_row["embedding"] is not None:
                    live_rows = con.execute(
                        f"""
                        SELECT m.uid, m.ts, m.scope, m.title, m.body,
                               1.0 - (m.embedding <=> %s::vector) AS similarity
                        FROM memory m
                        WHERE m.embedding IS NOT NULL AND m.id != %s{priv_sql}
                        ORDER BY m.embedding <=> %s::vector ASC
                        LIMIT %s
                        """,
                        [emb_row["embedding"], target["id"], *priv_params, emb_row["embedding"], clamped_limit],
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

        return {
            "target_uid": target["uid"],
            "target_title": target["title"],
            "source": source,
            "count": len(items),
            "related": items,
        }

    def stats(self) -> dict[str, Any]:
        """Return total, embedded, pending, and semantic link counts."""
        with self._connect() as con:
            row = con.execute(
                "SELECT COUNT(*) AS total, COUNT(embedding) AS embedded FROM memory"
            ).fetchone()
            links_row = con.execute("SELECT COUNT(*) AS links FROM memory_link").fetchone()
        return {
            "total": int(row["total"]),
            "embedded": int(row["embedded"]),
            "pending": self.pending_embeddings(),
            "links": int(links_row["links"]),
            "embedding_model": self.embedder.model_name if self.embedder is not None else None,
        }

    def export_snapshot(self, exclude_private: bool = False) -> list[dict[str, Any]]:
        """Export memory rows inside a REPEATABLE READ transaction for backups."""
        priv_sql, priv_params = self._private_sql(exclude_private, alias="")
        with psycopg.connect(self.database_url, row_factory=dict_row) as con:
            con.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            rows = con.execute(
                f"SELECT uid, ts, scope, title, body, sha256, idempotency_key, src, created_at FROM memory WHERE 1=1{priv_sql} ORDER BY ts ASC, id ASC",
                priv_params,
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
