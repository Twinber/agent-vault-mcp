"""SQLite FTS5 episodic memory store with WAL mode and idempotent writes."""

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
    Embedder,
    EmbeddingError,
    dot,
    normalize,
    pack_vector,
    rrf_fuse,
    unpack_vector,
)

logger = logging.getLogger(__name__)

SEARCH_MODES = ("relevant", "recent", "lexical", "semantic", "hybrid")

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

-- Optional semantic index: one L2-normalized float32 vector per memory, tagged with its model.
-- Stays empty unless an embeddings endpoint is configured.
CREATE TABLE IF NOT EXISTS memory_vec (
    memory_id   INTEGER PRIMARY KEY REFERENCES memory(id) ON DELETE CASCADE,
    model       TEXT NOT NULL,
    dim         INTEGER NOT NULL,
    vec         BLOB NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_vec_model ON memory_vec(model);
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
    return f"{title}\n{body}"


def _result_item(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "uid": row["uid"],
        "ts": row["ts"],
        "scope": row["scope"],
        "title": row["title"],
        "snippet": _snippet(row["body"]),
    }


class MemoryStore:
    """Episodic memory repository backed by SQLite FTS5."""

    def __init__(self, db_path: Path, embedder: Embedder | None = None) -> None:
        self.db_path = Path(db_path)
        self.embedder = embedder
        with self._connect() as con:
            con.executescript(MEMORY_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        return _connect_wal(self.db_path)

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

    def append(
        self,
        title: str,
        body: str,
        scope: str = "note",
        ts: str | None = None,
        idempotency_key: str | None = None,
        src: str = "mcp",
    ) -> dict[str, Any]:
        """Insert a memory entry idempotently by idempotency_key or content SHA-256."""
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

        result: dict[str, Any] = {
            "created": True,
            "uid": uid,
            "ts": entry_ts,
            "scope": clean_scope,
            "title": clean_title,
            "sha256": digest_hex,
        }
        if self.embedder is not None:
            # Embedding happens after the commit: a slow or failing endpoint never blocks
            # or loses the write. Missing vectors are filled later by reindex().
            try:
                self._store_vectors([(memory_id, _embedding_text(clean_title, clean_body))])
                result["embedded"] = True
            except Exception as exc:  # the memory is already safely stored; never fail the write
                logger.warning("Embedding failed for memory %s, left pending: %s", uid, exc)
                result["embedded"] = False
        return result

    def _store_vectors(self, items: list[tuple[int, str]]) -> int:
        """Embed (memory_id, text) pairs and upsert their vectors. Raises EmbeddingError."""
        if self.embedder is None or not items:
            return 0
        vectors = self.embedder.embed([text for _, text in items])
        if len(vectors) != len(items):
            raise EmbeddingError(f"expected {len(items)} embeddings, got {len(vectors)}")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        rows = []
        for (memory_id, _), vec in zip(items, vectors):
            unit = normalize(vec)
            rows.append((memory_id, self.embedder.model, len(unit), pack_vector(unit), now))
        with self._connect() as con:
            con.executemany(
                """
                INSERT OR REPLACE INTO memory_vec (memory_id, model, dim, vec, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def pending_embeddings(self) -> int:
        """Count memories without a vector for the configured model (all of them if none is set)."""
        model = self.embedder.model if self.embedder is not None else ""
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

    def reindex(self, batch_size: int = 32, limit: int | None = None) -> dict[str, Any]:
        """Embed memories that have no vector yet or whose vector comes from another model.

        Stops at the first failing batch so a down endpoint is not hammered; run it again later.
        """
        if self.embedder is None:
            raise ValueError("reindex requires an embeddings endpoint (AGENT_VAULT_EMBEDDINGS_URL)")
        clamped_batch = max(1, min(int(batch_size), 256))
        sql = """
            SELECT m.id, m.title, m.body FROM memory m
            LEFT JOIN memory_vec v ON v.memory_id = m.id AND v.model = ?
            WHERE v.memory_id IS NULL
            ORDER BY m.id ASC
        """
        params: list[Any] = [self.embedder.model]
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
            "model": self.embedder.model,
            "embedded": embedded,
            "pending": self.pending_embeddings(),
        }
        if error is not None:
            report["error"] = error
        return report

    def search(
        self,
        query: str,
        limit: int = 8,
        mode: str = "relevant",
        scope: str | None = None,
    ) -> dict[str, Any]:
        """Search memories.

        Modes: 'relevant' (hybrid when embeddings are configured, else BM25), 'recent'
        (lexical matches, reverse chronological), 'lexical' (BM25), 'semantic' (cosine
        over stored vectors) and 'hybrid' (BM25 + cosine fused with Reciprocal Rank Fusion).
        """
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
            rows = self._lexical_rows(fts_expr, clamped_limit, strategy == "recent", clean_scope)
            results = [_result_item(r) for r in rows]
            return {"query": query.strip(), "mode": mode, "count": len(results), "results": results}

        if self.embedder is None:
            raise ValueError(
                f"mode '{clean_mode}' requires an embeddings endpoint (AGENT_VAULT_EMBEDDINGS_URL)"
            )
        if not query.strip():
            raise ValueError("query must not be empty")

        # Each branch contributes a wider candidate pool than the final limit so RRF has room to work.
        pool = max(clamped_limit * 5, 50)
        response: dict[str, Any] = {"query": query.strip(), "mode": mode, "strategy": strategy}

        try:
            semantic = self._semantic_rank(query, pool, clean_scope)
        except EmbeddingError as exc:
            if strategy == "semantic":
                raise
            logger.warning("Semantic branch unavailable, falling back to lexical: %s", exc)
            semantic = []
            response["degraded"] = f"semantic search unavailable, lexical only: {exc}"

        if strategy == "semantic":
            ranked = semantic[:clamped_limit]
        else:
            fts_expr = _sanitize_fts_query(query)
            lexical_ids = (
                [int(r["id"]) for r in self._lexical_rows(fts_expr, pool, False, clean_scope)]
                if fts_expr
                else []
            )
            fused = rrf_fuse([[str(i) for i in lexical_ids], [str(i) for i, _ in semantic]])
            ranked = [(int(i), score) for i, score in fused[:clamped_limit]]

        rows_by_id = self._rows_by_id([i for i, _ in ranked])
        results = []
        for memory_id, score in ranked:
            row = rows_by_id.get(memory_id)
            if row is not None:
                results.append({**_result_item(row), "score": round(score, 6)})
        response["count"] = len(results)
        response["results"] = results
        return response

    def _lexical_rows(
        self,
        fts_expr: str,
        limit: int,
        recent: bool,
        scope: str | None,
    ) -> list[sqlite3.Row]:
        order_clause = "m.ts DESC, m.id DESC" if recent else "bm25(memory_fts) ASC, m.ts DESC"
        params: list[Any] = [fts_expr]
        scope_filter = ""
        if scope:
            scope_filter = "AND m.scope = ?"
            params.append(scope)
        params.append(limit)

        sql = f"""
            SELECT m.id, m.uid, m.ts, m.scope, m.title, m.body
            FROM memory_fts
            JOIN memory m ON m.id = memory_fts.rowid
            WHERE memory_fts MATCH ? {scope_filter}
            ORDER BY {order_clause}
            LIMIT ?
        """
        with self._connect() as con:
            return con.execute(sql, params).fetchall()

    def _semantic_rank(self, query: str, limit: int, scope: str | None) -> list[tuple[int, float]]:
        """Brute-force cosine similarity in Python over vectors of the configured model.

        No vector extension needed; fine up to tens of thousands of memories.
        """
        assert self.embedder is not None
        vectors = self.embedder.embed([query])
        if len(vectors) != 1:
            raise EmbeddingError(f"expected 1 embedding, got {len(vectors)}")
        qvec = normalize(vectors[0])

        params: list[Any] = [self.embedder.model, len(qvec)]
        scope_filter = ""
        if scope:
            scope_filter = "AND m.scope = ?"
            params.append(scope)
        sql = f"""
            SELECT v.memory_id, v.vec
            FROM memory_vec v
            JOIN memory m ON m.id = v.memory_id
            WHERE v.model = ? AND v.dim = ? {scope_filter}
        """
        with self._connect() as con:
            scored = [(dot(qvec, unpack_vector(r["vec"])), int(r["memory_id"])) for r in con.execute(sql, params)]
        return [(memory_id, score) for score, memory_id in heapq.nlargest(limit, scored)]

    def _rows_by_id(self, ids: list[int]) -> dict[int, sqlite3.Row]:
        if not ids:
            return {}
        placeholders = ",".join("?" for _ in ids)
        with self._connect() as con:
            rows = con.execute(
                f"SELECT id, uid, ts, scope, title, body FROM memory WHERE id IN ({placeholders})",
                ids,
            ).fetchall()
        return {int(r["id"]): r for r in rows}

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

    def index(
        self,
        limit: int = 30,
        offset: int = 0,
        scope: str | None = None,
    ) -> dict[str, Any]:
        """Return a compact low-token overview (total, scopes breakdown, and titles only)."""
        clamped_limit = max(1, min(int(limit), 100))
        clamped_offset = max(0, int(offset))

        with self._connect() as con:
            total = int(con.execute("SELECT COUNT(*) FROM memory").fetchone()[0])
            scope_rows = con.execute(
                "SELECT scope, COUNT(*) AS cnt FROM memory GROUP BY scope ORDER BY cnt DESC, scope ASC"
            ).fetchall()
            scopes_dict = {r["scope"]: int(r["cnt"]) for r in scope_rows}

            if scope and scope.strip():
                rows = con.execute(
                    "SELECT uid, ts, scope, title FROM memory WHERE scope = ? ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                    (scope.strip(), clamped_limit, clamped_offset),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT uid, ts, scope, title FROM memory ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                    (clamped_limit, clamped_offset),
                ).fetchall()

        return {
            "total": total,
            "scopes": scopes_dict,
            "count": len(rows),
            "offset": clamped_offset,
            "entries": [dict(r) for r in rows],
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
                placeholders = ",".join("?" for _ in recent_ids)
                serendipity = con.execute(
                    f"SELECT id, uid, ts, scope, title, body FROM memory WHERE id NOT IN ({placeholders}) ORDER BY RANDOM() LIMIT 1",
                    recent_ids,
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
