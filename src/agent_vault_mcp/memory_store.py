"""SQLite FTS5 + optional vector hybrid episodic memory store with semantic graph & privacy."""

from __future__ import annotations

import hashlib
import heapq
import logging
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .embeddings import (
    EmbeddingError,
    EmbeddingProvider,
    dot_product,
    normalize_vector,
    pack_vector,
    unpack_vector,
)
from .hybrid import fuse_rrf

logger = logging.getLogger(__name__)

SEARCH_MODES = ("relevant", "recent", "lexical", "semantic", "hybrid")
DUPLICATE_POLICIES = ("warn", "skip", "allow")

MEMORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS memory (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    uid             TEXT UNIQUE NOT NULL,
    ts              TEXT NOT NULL,
    scope           TEXT NOT NULL,
    title           TEXT NOT NULL,
    body            TEXT NOT NULL,
    sha256          TEXT UNIQUE NOT NULL,
    idempotency_key TEXT UNIQUE,
    src             TEXT NOT NULL DEFAULT 'mcp',
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_ts ON memory(ts);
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

CREATE TRIGGER IF NOT EXISTS memory_au AFTER UPDATE ON memory BEGIN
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
"""


def _connect_wal(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(db_path), timeout=10.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=5000")
    con.execute("PRAGMA foreign_keys=ON")
    return con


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
        private_scopes: set[str] | None = None,
        dedup_threshold: float = 0.85,
    ) -> None:
        self.db_path = Path(db_path)
        self.embedder = embedder
        scopes = private_scopes if private_scopes is not None else {"private"}
        self.private_scopes = {s.strip().lower() for s in scopes if s.strip()}
        self.dedup_threshold = max(0.0, min(float(dedup_threshold), 1.0))
        with self._connect() as con:
            con.executescript(MEMORY_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        return _connect_wal(self.db_path)

    def _is_private(self, scope: str) -> bool:
        return scope.strip().lower() in self.private_scopes

    def _private_sql_clause(self, exclude_private: bool, alias: str = "m") -> tuple[str, list[Any]]:
        if not exclude_private or not self.private_scopes:
            return "", []
        placeholders = ",".join("?" for _ in self.private_scopes)
        col = f"LOWER({alias}.scope)" if alias else "LOWER(scope)"
        return f" AND {col} NOT IN ({placeholders})", sorted(self.private_scopes)

    def _result_item(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "uid": row["uid"],
            "ts": row["ts"],
            "scope": row["scope"],
            "is_private": self._is_private(row["scope"]),
            "title": row["title"],
            "snippet": _snippet(row["body"]),
        }

    def _resolve_uid_row(self, con: sqlite3.Connection, uid_prefix: str) -> sqlite3.Row:
        clean = uid_prefix.strip()
        if not clean:
            raise ValueError("uid must not be empty")
        exact = con.execute("SELECT * FROM memory WHERE uid = ?", (clean,)).fetchone()
        if exact is not None:
            return exact
        matches = con.execute(
            "SELECT * FROM memory WHERE uid LIKE ? LIMIT 5", (f"{clean}%",)
        ).fetchall()
        if not matches:
            raise ValueError(f"Memory not found for uid '{clean}'")
        if len(matches) > 1:
            raise ValueError(f"Ambiguous uid prefix '{clean}' ({len(matches)}+ matches)")
        return matches[0]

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
        exclude_private: bool = False,
        exclude_id: int | None = None,
    ) -> list[tuple[float, sqlite3.Row]]:
        if self.embedder is None:
            return []
        where_parts = ["v.model = ?"]
        params: list[Any] = [self.embedder.model_name]
        if scope:
            where_parts.append("m.scope = ?")
            params.append(scope)
        if exclude_private and self.private_scopes:
            placeholders = ",".join("?" for _ in self.private_scopes)
            where_parts.append(f"LOWER(m.scope) NOT IN ({placeholders})")
            params.extend(sorted(self.private_scopes))
        if exclude_id is not None:
            where_parts.append("m.id != ?")
            params.append(exclude_id)

        rows = con.execute(
            f"""
            SELECT m.id, m.uid, m.ts, m.scope, m.title, m.body, v.vec
            FROM memory_vec v
            JOIN memory m ON m.id = v.memory_id
            WHERE {' AND '.join(where_parts)}
            """,
            params,
        ).fetchall()

        scored: list[tuple[float, int, sqlite3.Row]] = []
        for r in rows:
            sim = dot_product(q_vec, unpack_vector(r["vec"]))
            scored.append((sim, int(r["id"]), r))
        top = heapq.nlargest(limit, scored, key=lambda item: (item[0], item[1]))
        return [(sim, row) for sim, _, row in top]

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

        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        rows: list[tuple[int, str, int, bytes, str]] = []
        for (memory_id, _), vec in zip(items, vectors):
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
    ) -> None:
        neighbors = self._semantic_candidates_for_vec(
            con, vec, limit=max_links, exclude_id=memory_id
        )
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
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
        """Insert a memory entry idempotently, with non-blocking embedding and semantic dedup."""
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
                    "SELECT uid, ts, scope, title FROM memory WHERE idempotency_key = ?",
                    (clean_idem,),
                ).fetchone()
                if existing is not None:
                    return {
                        "created": False,
                        "reason": "idempotency_key",
                        **dict(existing),
                    }

            existing_hash = con.execute(
                "SELECT uid, ts, scope, title FROM memory WHERE sha256 = ?",
                (digest_hex,),
            ).fetchone()
            if existing_hash is not None:
                return {
                    "created": False,
                    "reason": "sha256",
                    **dict(existing_hash),
                }

        # Pre-check semantic similarity non-blockingly so "skip" avoids creating a duplicate row.
        vec = self._safe_embed_one(_embedding_text(clean_title, clean_body))
        similar_memories: list[dict[str, Any]] = []
        if vec is not None and eff_threshold > 0.0 and dup_policy in ("warn", "skip"):
            with self._connect() as con:
                cands = self._semantic_candidates_for_vec(con, vec, limit=3)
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
        with self._connect() as con:
            uid_len = 10
            uid = digest_hex[:uid_len]
            while con.execute("SELECT 1 FROM memory WHERE uid = ?", (uid,)).fetchone():
                uid_len += 2
                uid = digest_hex[:uid_len] if uid_len <= len(digest_hex) else f"{digest_hex[:10]}{uid_len}"

            cur = con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, idempotency_key, src, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (uid, entry_ts, clean_scope, clean_title, clean_body, digest_hex, clean_idem, src, created_at),
            )
            memory_id = int(cur.lastrowid)

        embedded = False
        if vec is not None and self.embedder is not None:
            try:
                now = datetime.now(timezone.utc).isoformat(timespec="seconds")
                with self._connect() as con:
                    con.execute(
                        """
                        INSERT OR REPLACE INTO memory_vec (memory_id, model, dim, vec, created_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (memory_id, self.embedder.model_name, len(vec), pack_vector(vec), now),
                    )
                    self._auto_weave_one(con, memory_id, vec)
                embedded = True
            except Exception as exc:
                logger.warning("Post-commit vector persist failed for %s: %s", uid, exc)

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

    def _lexical_rows(
        self,
        fts_expr: str,
        limit: int,
        recent: bool,
        scope: str | None,
        exclude_private: bool = False,
    ) -> list[sqlite3.Row]:
        order_clause = "m.ts DESC, m.id DESC" if recent else "bm25(memory_fts) ASC, m.ts DESC"
        params: list[Any] = [fts_expr]
        scope_filter = ""
        if scope:
            scope_filter += " AND m.scope = ?"
            params.append(scope)
        priv_sql, priv_params = self._private_sql_clause(exclude_private, alias="m")
        scope_filter += priv_sql
        params.extend(priv_params)
        params.append(limit)

        sql = f"""
            SELECT m.id, m.uid, m.ts, m.scope, m.title, m.body
            FROM memory_fts
            JOIN memory m ON m.id = memory_fts.rowid
            WHERE memory_fts MATCH ?{scope_filter}
            ORDER BY {order_clause}
            LIMIT ?
        """
        with self._connect() as con:
            return con.execute(sql, params).fetchall()

    def search(
        self,
        query: str,
        limit: int = 8,
        mode: str = "relevant",
        scope: str | None = None,
        exclude_private: bool = False,
    ) -> dict[str, Any]:
        """Search memories via hybrid RRF (BM25 + vector cosine), semantic, lexical, or recent mode."""
        clean_mode = (mode or "relevant").strip().lower()
        if clean_mode not in SEARCH_MODES:
            raise ValueError(f"mode must be one of: {', '.join(SEARCH_MODES)}")

        clamped_limit = max(1, min(int(limit), 25))
        clean_scope = scope.strip() if scope and scope.strip() else None

        strategy = clean_mode
        if clean_mode == "relevant":
            strategy = "hybrid" if self.embedder is not None else "lexical"

        if strategy in ("lexical", "recent"):
            fts_expr = _sanitize_fts_query(query)
            if not fts_expr:
                raise ValueError("query must contain searchable terms")
            rows = self._lexical_rows(
                fts_expr, clamped_limit, strategy == "recent", clean_scope, exclude_private=exclude_private
            )
            results = [{**self._result_item(r), "matched_by": ["lexical"]} for r in rows]
            return {"query": query.strip(), "mode": clean_mode, "count": len(results), "results": results}

        if self.embedder is None:
            raise ValueError(f"mode '{clean_mode}' requires an embeddings provider")
        clean_query = query.strip()
        if not clean_query:
            raise ValueError("query must not be empty")

        pool = max(clamped_limit * 5, 50)
        response: dict[str, Any] = {"query": clean_query, "mode": clean_mode, "strategy": strategy}

        vec_rows: list[dict[str, Any]] = []
        try:
            raw_q = self.embedder.embed_query(clean_query)
            q_vec = normalize_vector(raw_q)
            with self._connect() as con:
                cands = self._semantic_candidates_for_vec(
                    con, q_vec, limit=pool, scope=clean_scope, exclude_private=exclude_private
                )
            vec_rows = [
                {
                    **self._result_item(row),
                    "vector_similarity": round(float(sim), 4),
                }
                for sim, row in cands
            ]
        except Exception as exc:
            if strategy == "semantic":
                if isinstance(exc, EmbeddingError):
                    raise
                raise EmbeddingError(str(exc)) from exc
            logger.warning("Semantic branch unavailable, falling back to lexical: %s", exc)
            response["degraded"] = f"semantic search unavailable, lexical only: {exc}"

        if strategy == "semantic":
            results = [{**r, "matched_by": ["vector"]} for r in vec_rows[:clamped_limit]]
        else:
            fts_expr = _sanitize_fts_query(clean_query)
            lex_raw = (
                self._lexical_rows(fts_expr, pool, False, clean_scope, exclude_private=exclude_private)
                if fts_expr
                else []
            )
            lex_rows = [self._result_item(r) for r in lex_raw]
            results = fuse_rrf(lex_rows, vec_rows, limit=clamped_limit)

        response["count"] = len(results)
        response["results"] = results
        return response

    def pending_embeddings(self) -> int:
        """Count memories lacking a vector for the currently configured embedding model."""
        model = self.embedder.model_name if self.embedder is not None else ""
        with self._connect() as con:
            row = con.execute(
                """
                SELECT COUNT(*) FROM memory m
                LEFT JOIN memory_vec v ON v.memory_id = m.id AND v.model = ?
                WHERE v.memory_id IS NULL
                """,
                (model,),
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
        """Compute kNN semantic links across all stored vectors in SQLite."""
        clamped_k = max(1, min(int(top_k), 20))
        thresh = max(0.0, min(float(min_similarity), 1.0))

        with self._connect() as con:
            if self.embedder is not None:
                rows = con.execute(
                    "SELECT memory_id, vec FROM memory_vec WHERE model = ? ORDER BY memory_id ASC",
                    (self.embedder.model_name,),
                ).fetchall()
            else:
                rows = con.execute("SELECT memory_id, vec FROM memory_vec ORDER BY memory_id ASC").fetchall()

            vectors = [(int(r["memory_id"]), unpack_vector(r["vec"])) for r in rows]
            con.execute("DELETE FROM memory_link WHERE kind = 'semantic'")
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")

            edges: list[tuple[int, int, float, str, str]] = []
            for idx, (src_id, src_vec) in enumerate(vectors):
                cands: list[tuple[float, int]] = []
                for jdx, (dst_id, dst_vec) in enumerate(vectors):
                    if idx == jdx:
                        continue
                    sim = dot_product(src_vec, dst_vec)
                    if sim >= thresh:
                        cands.append((sim, dst_id))
                for sim, dst_id in heapq.nlargest(clamped_k, cands):
                    sim_val = round(float(sim), 4)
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
            "memories_scanned": len(vectors),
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
        """Return semantically linked memories from memory_link, falling back to live kNN."""
        clamped_limit = max(1, min(int(limit), 20))
        thresh = max(0.0, min(float(min_similarity), 1.0))

        with self._connect() as con:
            target = self._resolve_uid_row(con, uid)
            priv_sql, priv_params = self._private_sql_clause(exclude_private, alias="m")
            rows = con.execute(
                f"""
                SELECT m.uid, m.ts, m.scope, m.title, m.body, l.similarity, l.kind
                FROM memory_link l
                JOIN memory m ON m.id = l.dst_id
                WHERE l.src_id = ? AND l.similarity >= ?{priv_sql}
                ORDER BY l.similarity DESC, m.ts DESC
                LIMIT ?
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
                vec_row = con.execute(
                    "SELECT vec FROM memory_vec WHERE memory_id = ?", (target["id"],)
                ).fetchone()
                if vec_row is not None and self.embedder is not None:
                    q_vec = [float(x) for x in unpack_vector(vec_row["vec"])]
                    cands = self._semantic_candidates_for_vec(
                        con,
                        q_vec,
                        limit=clamped_limit,
                        exclude_private=exclude_private,
                        exclude_id=int(target["id"]),
                    )
                    items = [
                        {
                            **self._result_item(row),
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

    def stats(self) -> dict[str, Any]:
        """Return counts of total memories, embedded vectors, pending rows, and semantic links."""
        model = self.embedder.model_name if self.embedder is not None else ""
        with self._connect() as con:
            total = int(con.execute("SELECT COUNT(*) FROM memory").fetchone()[0])
            links = int(con.execute("SELECT COUNT(*) FROM memory_link").fetchone()[0])
            if model:
                embedded = int(
                    con.execute("SELECT COUNT(*) FROM memory_vec WHERE model = ?", (model,)).fetchone()[0]
                )
            else:
                embedded = int(con.execute("SELECT COUNT(*) FROM memory_vec").fetchone()[0])
        return {
            "total": total,
            "embedded": embedded,
            "pending": max(0, total - embedded),
            "links": links,
            "embedding_model": model or None,
        }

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

        with self._connect() as con:
            priv_sql, priv_params = self._private_sql_clause(exclude_private, alias="")
            total = int(
                con.execute(f"SELECT COUNT(*) FROM memory WHERE 1=1{priv_sql}", priv_params).fetchone()[0]
            )
            scope_rows = con.execute(
                f"SELECT scope, COUNT(*) AS cnt FROM memory WHERE 1=1{priv_sql} GROUP BY scope ORDER BY cnt DESC, scope ASC",
                priv_params,
            ).fetchall()
            scopes_dict = {r["scope"]: int(r["cnt"]) for r in scope_rows}

            where_parts = ["1=1"]
            params: list[Any] = []
            if scope and scope.strip():
                where_parts.append("scope = ?")
                params.append(scope.strip())
            if exclude_private and self.private_scopes:
                placeholders = ",".join("?" for _ in self.private_scopes)
                where_parts.append(f"LOWER(scope) NOT IN ({placeholders})")
                params.extend(sorted(self.private_scopes))

            params.extend([clamped_limit, clamped_offset])
            rows = con.execute(
                f"SELECT uid, ts, scope, title FROM memory WHERE {' AND '.join(where_parts)} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()

        entries = [{**dict(r), "is_private": self._is_private(r["scope"])} for r in rows]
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

        with self._connect() as con:
            priv_sql, priv_params = self._private_sql_clause(exclude_private, alias="")
            recent_rows = con.execute(
                f"SELECT id, uid, ts, scope, title, body FROM memory WHERE 1=1{priv_sql} ORDER BY ts DESC, id DESC LIMIT 3",
                priv_params,
            ).fetchall()
            recent_ids = [r["id"] for r in recent_rows]
            serendipity = None
            if recent_ids:
                placeholders = ",".join("?" for _ in recent_ids)
                serendipity = con.execute(
                    f"SELECT id, uid, ts, scope, title, body FROM memory WHERE id NOT IN ({placeholders}){priv_sql} ORDER BY RANDOM() LIMIT 1",
                    [*recent_ids, *priv_params],
                ).fetchone()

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

    def hot_backup(self, dest_path: Path) -> None:
        """Create a consistent WAL-safe hot backup using sqlite3.Connection.backup."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as src_con, sqlite3.connect(str(dest_path)) as dst_con:
            src_con.backup(dst_con)

    def integrity_check(self) -> bool:
        """Verify SQLite database integrity."""
        with self._connect() as con:
            res = con.execute("PRAGMA integrity_check").fetchone()
        return res is not None and res[0] == "ok"
