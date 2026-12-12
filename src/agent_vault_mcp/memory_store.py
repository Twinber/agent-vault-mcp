"""SQLite FTS5 episodic memory store with WAL mode and idempotent writes."""

from __future__ import annotations

import hashlib
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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


class MemoryStore:
    """Episodic memory repository backed by SQLite FTS5."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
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

            con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, idempotency_key, src, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (uid, entry_ts, clean_scope, clean_title, clean_body, digest_hex, clean_idem, src, created_at),
            )
            return {
                "created": True,
                "uid": uid,
                "ts": entry_ts,
                "scope": clean_scope,
                "title": clean_title,
                "sha256": digest_hex,
            }

    def search(
        self,
        query: str,
        limit: int = 8,
        mode: str = "relevant",
        scope: str | None = None,
    ) -> dict[str, Any]:
        """Search memories via FTS5 BM25 ranking or reverse chronological order."""
        fts_expr = _sanitize_fts_query(query)
        if not fts_expr:
            raise ValueError("query must contain searchable terms")
        clamped_limit = max(1, min(int(limit), 25))

        order_clause = "m.ts DESC, m.id DESC" if mode == "recent" else "bm25(memory_fts) ASC, m.ts DESC"
        params: list[Any] = [fts_expr]
        scope_filter = ""
        if scope and scope.strip():
            scope_filter = "AND m.scope = ?"
            params.append(scope.strip())
        params.append(clamped_limit)

        sql = f"""
            SELECT m.uid, m.ts, m.scope, m.title, m.body
            FROM memory_fts
            JOIN memory m ON m.id = memory_fts.rowid
            WHERE memory_fts MATCH ? {scope_filter}
            ORDER BY {order_clause}
            LIMIT ?
        """
        with self._connect() as con:
            rows = con.execute(sql, params).fetchall()

        results = [
            {
                "uid": r["uid"],
                "ts": r["ts"],
                "scope": r["scope"],
                "title": r["title"],
                "snippet": _snippet(r["body"]),
            }
            for r in rows
        ]
        return {"query": query.strip(), "mode": mode, "count": len(results), "results": results}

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
