"""SQLite FTS5 multimedia asset catalog and HMAC-signed file delivery."""

from __future__ import annotations

import base64
import hashlib
import hmac
import mimetypes
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .memory_store import _connect_wal, _sanitize_fts_query

ASSET_SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_entry (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    uid         TEXT UNIQUE NOT NULL,
    collection  TEXT NOT NULL,
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    ts          TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_asset_collection ON asset_entry(collection);
CREATE INDEX IF NOT EXISTS idx_asset_ts ON asset_entry(ts);

CREATE TABLE IF NOT EXISTS asset_media (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id   INTEGER NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
    role       TEXT NOT NULL DEFAULT 'file',
    label      TEXT NOT NULL DEFAULT '',
    rel_path   TEXT NOT NULL,
    mime_type  TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_asset_media_entry ON asset_media(entry_id);

CREATE TABLE IF NOT EXISTS asset_tag (
    entry_id INTEGER NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
    tag      TEXT NOT NULL,
    PRIMARY KEY (entry_id, tag)
);

CREATE VIRTUAL TABLE IF NOT EXISTS asset_fts USING fts5(
    title,
    description,
    collection,
    content='asset_entry',
    content_rowid='id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS asset_ai AFTER INSERT ON asset_entry BEGIN
    INSERT INTO asset_fts(rowid, title, description, collection)
    VALUES (new.id, new.title, new.description, new.collection);
END;

CREATE TRIGGER IF NOT EXISTS asset_ad AFTER DELETE ON asset_entry BEGIN
    INSERT INTO asset_fts(asset_fts, rowid, title, description, collection)
    VALUES('delete', old.id, old.title, old.description, old.collection);
END;

CREATE TRIGGER IF NOT EXISTS asset_au AFTER UPDATE ON asset_entry BEGIN
    INSERT INTO asset_fts(asset_fts, rowid, title, description, collection)
    VALUES('delete', old.id, old.title, old.description, old.collection);
    INSERT INTO asset_fts(rowid, title, description, collection)
    VALUES (new.id, new.title, new.description, new.collection);
END;
"""


def _sanitize_segment(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw.strip()).strip("._")
    return cleaned or fallback


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class AssetStore:
    """Multimedia asset catalog with collection privacy boundaries and signed URLs."""

    def __init__(
        self,
        db_path: Path,
        assets_root: Path,
        private_collections: set[str],
        signing_secret: str,
        signed_url_ttl: int = 300,
    ) -> None:
        self.db_path = Path(db_path)
        self.assets_root = Path(assets_root).resolve()
        self.assets_root.mkdir(parents=True, exist_ok=True)
        self.private_collections = {c.lower() for c in private_collections}
        self._signing_key = signing_secret.encode("utf-8")
        self.signed_url_ttl = max(30, int(signed_url_ttl))
        with self._connect() as con:
            con.executescript(ASSET_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        return _connect_wal(self.db_path)

    def resolve_safe_path(self, rel_path: str) -> Path:
        """Resolve a relative asset path strictly inside assets_root."""
        if not rel_path or "\x00" in rel_path:
            raise ValueError("Invalid relative asset path")
        candidate = Path(rel_path)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise ValueError("Path traversal or absolute paths are forbidden")
        resolved = (self.assets_root / candidate).resolve()
        if not resolved.is_relative_to(self.assets_root):
            raise ValueError("Resolved path escapes assets root")
        return resolved

    def _resolve_uid_row(self, con: sqlite3.Connection, uid_prefix: str) -> sqlite3.Row:
        clean = uid_prefix.strip()
        if not clean:
            raise ValueError("uid must not be empty")
        exact = con.execute("SELECT * FROM asset_entry WHERE uid = ?", (clean,)).fetchone()
        if exact is not None:
            return exact
        matches = con.execute(
            "SELECT * FROM asset_entry WHERE uid LIKE ? LIMIT 5", (f"{clean}%",)
        ).fetchall()
        if not matches:
            raise ValueError(f"Asset entry not found for uid '{clean}'")
        if len(matches) > 1:
            raise ValueError(f"Ambiguous uid prefix '{clean}'")
        return matches[0]

    def save_upload(
        self,
        collection: str,
        filename: str,
        data: bytes,
        mime_type: str | None = None,
    ) -> dict[str, Any]:
        """Atomically persist uploaded bytes inside assets_root/<collection>/<filename>."""
        safe_col = _sanitize_segment(collection.lower(), "public")
        safe_name = _sanitize_segment(Path(filename).name, "upload.bin")
        dest_dir = self.assets_root / safe_col
        dest_dir.mkdir(parents=True, exist_ok=True)

        dest = dest_dir / safe_name
        if dest.exists():
            stem = dest.stem
            suffix = dest.suffix
            short_hash = hashlib.sha256(data).hexdigest()[:8]
            dest = dest_dir / f"{stem}_{short_hash}{suffix}"

        tmp_path = dest.with_suffix(dest.suffix + ".tmp")
        tmp_path.write_bytes(data)
        os.replace(tmp_path, dest)

        rel_path = dest.relative_to(self.assets_root).as_posix()
        digest = hashlib.sha256(data).hexdigest()
        guessed_mime = mime_type or mimetypes.guess_type(dest.name)[0] or "application/octet-stream"
        return {
            "collection": safe_col,
            "rel_path": rel_path,
            "mime_type": guessed_mime,
            "sha256": digest,
            "size_bytes": len(data),
        }

    def register(
        self,
        title: str,
        collection: str,
        media_items: list[dict[str, Any]],
        description: str = "",
        tags: list[str] | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        """Register an asset entry and verify all referenced files exist inside assets_root."""
        clean_title = title.strip()
        clean_col = _sanitize_segment(collection.lower(), "public")
        if not clean_title:
            raise ValueError("title must not be empty")
        if not media_items:
            raise ValueError("media_items must contain at least one file")

        validated_media: list[dict[str, Any]] = []
        for item in media_items:
            rel_path = str(item.get("rel_path", "")).strip()
            abs_path = self.resolve_safe_path(rel_path)
            if not abs_path.is_file():
                raise ValueError(f"Asset file does not exist: {rel_path}")
            sha256 = str(item.get("sha256") or _sha256_file(abs_path))
            size_bytes = int(item.get("size_bytes") or abs_path.stat().st_size)
            mime_type = str(
                item.get("mime_type")
                or mimetypes.guess_type(abs_path.name)[0]
                or "application/octet-stream"
            )
            validated_media.append(
                {
                    "role": str(item.get("role", "file")).strip() or "file",
                    "label": str(item.get("label", "")).strip(),
                    "rel_path": rel_path,
                    "mime_type": mime_type,
                    "sha256": sha256,
                    "size_bytes": size_bytes,
                }
            )

        now_utc = datetime.now(timezone.utc)
        entry_ts = ts.strip() if ts and ts.strip() else now_utc.strftime("%Y-%m-%d")
        created_at = now_utc.isoformat(timespec="seconds")
        seed = f"{clean_col}\n{clean_title}\n{validated_media[0]['sha256']}\n{created_at}"
        uid = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:10]

        with self._connect() as con:
            cur = con.execute(
                """
                INSERT INTO asset_entry (uid, collection, title, description, ts, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (uid, clean_col, clean_title, description.strip(), entry_ts, created_at),
            )
            entry_id = cur.lastrowid
            for m in validated_media:
                con.execute(
                    """
                    INSERT INTO asset_media (entry_id, role, label, rel_path, mime_type, sha256, size_bytes)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry_id,
                        m["role"],
                        m["label"],
                        m["rel_path"],
                        m["mime_type"],
                        m["sha256"],
                        m["size_bytes"],
                    ),
                )
            for tag in tags or []:
                clean_tag = tag.strip().lower()
                if clean_tag:
                    con.execute(
                        "INSERT OR IGNORE INTO asset_tag (entry_id, tag) VALUES (?, ?)",
                        (entry_id, clean_tag),
                    )

        return {
            "uid": uid,
            "collection": clean_col,
            "title": clean_title,
            "ts": entry_ts,
            "media_count": len(validated_media),
        }

    def list_entries(
        self,
        collection: str | None = None,
        tag: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List asset entries filtered optionally by collection or tag."""
        clamped_limit = max(1, min(int(limit), 50))
        clamped_offset = max(0, int(offset))

        where_clauses: list[str] = []
        params: list[Any] = []
        join_tag = ""

        if collection and collection.strip():
            where_clauses.append("e.collection = ?")
            params.append(collection.strip().lower())
        if tag and tag.strip():
            join_tag = "JOIN asset_tag t ON t.entry_id = e.id"
            where_clauses.append("t.tag = ?")
            params.append(tag.strip().lower())

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        sql = f"""
            SELECT e.uid, e.collection, e.title, e.ts,
                   (SELECT COUNT(*) FROM asset_media m WHERE m.entry_id = e.id) AS media_count
            FROM asset_entry e
            {join_tag}
            {where_sql}
            ORDER BY e.ts DESC, e.id DESC
            LIMIT ? OFFSET ?
        """
        params.extend([clamped_limit, clamped_offset])

        with self._connect() as con:
            rows = con.execute(sql, params).fetchall()

        entries = [
            {
                **dict(r),
                "is_private": r["collection"].lower() in self.private_collections,
            }
            for r in rows
        ]
        return {"count": len(entries), "entries": entries}

    def search(
        self,
        query: str,
        collection: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Search asset entries by title, description, or collection using FTS5."""
        fts_expr = _sanitize_fts_query(query)
        if not fts_expr:
            raise ValueError("query must contain searchable terms")
        clamped_limit = max(1, min(int(limit), 30))

        params: list[Any] = [fts_expr]
        col_filter = ""
        if collection and collection.strip():
            col_filter = "AND e.collection = ?"
            params.append(collection.strip().lower())
        params.append(clamped_limit)

        sql = f"""
            SELECT e.uid, e.collection, e.title, e.description, e.ts
            FROM asset_fts
            JOIN asset_entry e ON e.id = asset_fts.rowid
            WHERE asset_fts MATCH ? {col_filter}
            ORDER BY bm25(asset_fts) ASC, e.ts DESC
            LIMIT ?
        """
        with self._connect() as con:
            rows = con.execute(sql, params).fetchall()

        results = [
            {
                **dict(r),
                "is_private": r["collection"].lower() in self.private_collections,
            }
            for r in rows
        ]
        return {"query": query.strip(), "count": len(results), "results": results}

    def get(self, uid: str) -> dict[str, Any]:
        """Return full metadata, tags, and attached media descriptors for an asset entry."""
        with self._connect() as con:
            entry = self._resolve_uid_row(con, uid)
            media_rows = con.execute(
                """
                SELECT id AS media_id, role, label, rel_path, mime_type, sha256, size_bytes
                FROM asset_media
                WHERE entry_id = ?
                ORDER BY id ASC
                """,
                (entry["id"],),
            ).fetchall()
            tag_rows = con.execute(
                "SELECT tag FROM asset_tag WHERE entry_id = ? ORDER BY tag ASC",
                (entry["id"],),
            ).fetchall()

        is_private = entry["collection"].lower() in self.private_collections
        return {
            "uid": entry["uid"],
            "collection": entry["collection"],
            "is_private": is_private,
            "title": entry["title"],
            "description": entry["description"],
            "ts": entry["ts"],
            "created_at": entry["created_at"],
            "tags": [r["tag"] for r in tag_rows],
            "media": [dict(r) for r in media_rows],
        }

    def create_signed_token(
        self,
        media_id: int,
        public_only: bool = False,
        ttl: int | None = None,
    ) -> dict[str, Any]:
        """Generate an expiring HMAC-SHA256 token for downloading a media file."""
        with self._connect() as con:
            row = con.execute(
                """
                SELECT m.id, m.rel_path, m.mime_type, m.sha256, e.collection, e.uid
                FROM asset_media m
                JOIN asset_entry e ON e.id = m.entry_id
                WHERE m.id = ?
                """,
                (int(media_id),),
            ).fetchone()

        if row is None:
            raise ValueError(f"Media id {media_id} not found")

        is_private = row["collection"].lower() in self.private_collections
        if public_only and is_private:
            raise PermissionError(
                f"Collection '{row['collection']}' is private and blocked for public export"
            )

        self.resolve_safe_path(row["rel_path"])

        effective_ttl = max(30, int(ttl)) if ttl is not None else self.signed_url_ttl
        expires_at = int(time.time()) + effective_ttl
        payload = f"{row['id']}.{expires_at}"
        sig = hmac.new(self._signing_key, payload.encode("utf-8"), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        token = f"{payload}.{sig_b64}"

        return {
            "token": token,
            "media_id": row["id"],
            "entry_uid": row["uid"],
            "collection": row["collection"],
            "is_private": is_private,
            "mime_type": row["mime_type"],
            "sha256": row["sha256"],
            "expires_at": expires_at,
        }

    def verify_signed_token(self, token: str) -> tuple[Path, str]:
        """Validate an HMAC-SHA256 token and return (absolute_file_path, mime_type)."""
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise ValueError("Malformed signed token")
        media_str, exp_str, sig_str = parts
        try:
            media_id = int(media_str)
            expires_at = int(exp_str)
        except ValueError as exc:
            raise ValueError("Malformed token numbers") from exc

        if time.time() > expires_at:
            raise ValueError("Signed token has expired")

        payload = f"{media_id}.{expires_at}"
        expected_sig = hmac.new(self._signing_key, payload.encode("utf-8"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
        if not hmac.compare_digest(sig_str, expected_b64):
            raise ValueError("Invalid token signature")

        with self._connect() as con:
            row = con.execute(
                "SELECT rel_path, mime_type FROM asset_media WHERE id = ?",
                (media_id,),
            ).fetchone()
        if row is None:
            raise ValueError("Media record no longer exists")

        abs_path = self.resolve_safe_path(row["rel_path"])
        if not abs_path.is_file():
            raise ValueError("Media file missing on disk")
        return abs_path, row["mime_type"]

    def verify_files(self) -> dict[str, Any]:
        """Verify SHA-256 integrity of every cataloged media file."""
        with self._connect() as con:
            rows = con.execute("SELECT id, rel_path, sha256 FROM asset_media").fetchall()
        missing: list[str] = []
        mismatched: list[str] = []
        for r in rows:
            try:
                abs_path = self.resolve_safe_path(r["rel_path"])
            except ValueError:
                mismatched.append(r["rel_path"])
                continue
            if not abs_path.is_file():
                missing.append(r["rel_path"])
            elif _sha256_file(abs_path) != r["sha256"]:
                mismatched.append(r["rel_path"])
        return {
            "total_media": len(rows),
            "missing": missing,
            "mismatched": mismatched,
            "ok": not missing and not mismatched,
        }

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
