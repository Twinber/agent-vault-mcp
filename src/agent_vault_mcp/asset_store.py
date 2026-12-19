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
from .multiuser import (
    DEFAULT_OWNER_ID,
    can_read,
    normalize_permission,
    normalize_resource_type,
    normalize_visibility,
)
from .taxonomy import ASSET_KINDS, classify_asset_kind, normalize_tag, normalize_tags

ASSET_SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_entry (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    uid         TEXT UNIQUE NOT NULL,
    collection  TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'other',
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    owner_id    TEXT NOT NULL DEFAULT 'default',
    visibility  TEXT NOT NULL DEFAULT 'private',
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

CREATE TRIGGER IF NOT EXISTS asset_au AFTER UPDATE OF title, description, collection ON asset_entry BEGIN
    INSERT INTO asset_fts(asset_fts, rowid, title, description, collection)
    VALUES('delete', old.id, old.title, old.description, old.collection);
    INSERT INTO asset_fts(rowid, title, description, collection)
    VALUES (new.id, new.title, new.description, new.collection);
END;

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
            self._migrate_schema(con)

    def _migrate_schema(self, con: sqlite3.Connection) -> None:
        """Apply idempotent v0.4.0/v0.6.0 schema migrations and backfill asset kinds."""
        cols = {str(r["name"]) for r in con.execute("PRAGMA table_info(asset_entry)").fetchall()}
        if "kind" not in cols:
            con.execute("ALTER TABLE asset_entry ADD COLUMN kind TEXT NOT NULL DEFAULT 'other'")
        if "owner_id" not in cols:
            con.execute("ALTER TABLE asset_entry ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'default'")
        if "visibility" not in cols:
            con.execute("ALTER TABLE asset_entry ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private'")
        con.execute("CREATE INDEX IF NOT EXISTS idx_asset_kind ON asset_entry(kind)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_asset_owner ON asset_entry(owner_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_asset_visibility ON asset_entry(visibility)")

        rows = con.execute(
            """
            SELECT e.id, m.mime_type, m.rel_path
            FROM asset_entry e
            JOIN asset_media m ON m.id = (
                SELECT MIN(m2.id) FROM asset_media m2 WHERE m2.entry_id = e.id
            )
            WHERE e.kind = 'other'
            """
        ).fetchall()
        updates: list[tuple[str, int]] = []
        for r in rows:
            inferred = classify_asset_kind(r["mime_type"], r["rel_path"])
            if inferred != "other":
                updates.append((inferred, int(r["id"])))
        if updates:
            # Avoid churning asset_fts when only updating the non-indexed kind column.
            con.execute("DROP TRIGGER IF EXISTS asset_au")
            try:
                con.executemany("UPDATE asset_entry SET kind = ? WHERE id = ?", updates)
            finally:
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS asset_au AFTER UPDATE OF title, description, collection ON asset_entry BEGIN
                        INSERT INTO asset_fts(asset_fts, rowid, title, description, collection)
                        VALUES('delete', old.id, old.title, old.description, old.collection);
                        INSERT INTO asset_fts(rowid, title, description, collection)
                        VALUES (new.id, new.title, new.description, new.collection);
                    END;
                    """
                )

    def _fetch_tags_map(self, con: sqlite3.Connection, entry_ids: list[int]) -> dict[int, list[str]]:
        if not entry_ids:
            return {}
        unique_ids = list(dict.fromkeys(entry_ids))
        tags_map: dict[int, list[str]] = {eid: [] for eid in unique_ids}
        for start in range(0, len(unique_ids), 500):
            chunk = unique_ids[start : start + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = con.execute(
                f"SELECT entry_id, tag FROM asset_tag WHERE entry_id IN ({placeholders}) ORDER BY tag ASC",
                chunk,
            ).fetchall()
            for r in rows:
                tags_map.setdefault(int(r["entry_id"]), []).append(str(r["tag"]))
        return tags_map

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

    def _visibility_sql_clause(
        self,
        principal_id: str | None = None,
        is_admin: bool = False,
        alias: str = "e",
    ) -> tuple[str, list[Any]]:
        if is_admin or not principal_id:
            return "", []
        prefix = f"{alias}." if alias else ""
        sql = (
            f" AND ({prefix}owner_id = ? OR {prefix}visibility = 'public'"
            f" OR ({prefix}visibility = 'shared' AND EXISTS ("
            f"SELECT 1 FROM resource_grant rg"
            f" WHERE rg.resource_type = 'asset'"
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
        grants = self._grants_for_resource(con, "asset", str(row["uid"]))
        if not can_read(
            str(row["owner_id"]),
            str(row["visibility"]),
            principal_id,
            grants,
            is_admin=is_admin,
        ):
            raise PermissionError(f"Access denied to asset '{row['uid']}'")

    def _resolve_uid_row(
        self,
        con: sqlite3.Connection,
        uid_prefix: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> sqlite3.Row:
        clean = uid_prefix.strip()
        if not clean:
            raise ValueError("uid must not be empty")
        exact = con.execute("SELECT * FROM asset_entry WHERE uid = ?", (clean,)).fetchone()
        if exact is not None:
            self._ensure_read_access(con, exact, principal_id, is_admin)
            return exact
        vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="e")
        matches = con.execute(
            f"SELECT e.* FROM asset_entry e WHERE e.uid LIKE ?{vis_sql} LIMIT 5",
            [f"{clean}%", *vis_params],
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
        kind: str | None = None,
        owner_id: str = DEFAULT_OWNER_ID,
        visibility: str = "private",
    ) -> dict[str, Any]:
        """Register an asset entry and verify all referenced files exist inside assets_root."""
        clean_title = title.strip()
        clean_col = _sanitize_segment(collection.lower(), "public")
        if not clean_title:
            raise ValueError("title must not be empty")
        if not media_items:
            raise ValueError("media_items must contain at least one file")
        clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
        clean_visibility = normalize_visibility(visibility)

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

        if kind is not None and str(kind).strip():
            entry_kind = str(kind).strip().lower()
            if entry_kind not in ASSET_KINDS:
                raise ValueError(
                    f"Invalid asset kind '{entry_kind}'. Allowed kinds: {', '.join(ASSET_KINDS)}"
                )
        else:
            entry_kind = classify_asset_kind(
                validated_media[0]["mime_type"], validated_media[0]["rel_path"]
            )

        clean_tags, _ = normalize_tags(tags, max_tags=32)

        now_utc = datetime.now(timezone.utc)
        entry_ts = ts.strip() if ts and ts.strip() else now_utc.strftime("%Y-%m-%d")
        created_at = now_utc.isoformat(timespec="seconds")
        seed = f"{clean_col}\n{clean_title}\n{validated_media[0]['sha256']}\n{created_at}"
        uid = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:10]

        with self._connect() as con:
            counter = 0
            while con.execute("SELECT 1 FROM asset_entry WHERE uid = ?", (uid,)).fetchone():
                counter += 1
                uid = hashlib.sha256(f"{seed}\n{counter}".encode("utf-8")).hexdigest()[:10]

            cur = con.execute(
                """
                INSERT INTO asset_entry (
                    uid, collection, kind, title, description, owner_id, visibility, ts, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    uid,
                    clean_col,
                    entry_kind,
                    clean_title,
                    description.strip(),
                    clean_owner,
                    clean_visibility,
                    entry_ts,
                    created_at,
                ),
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
            for clean_tag in clean_tags:
                con.execute(
                    "INSERT OR IGNORE INTO asset_tag (entry_id, tag) VALUES (?, ?)",
                    (entry_id, clean_tag),
                )

        return {
            "uid": uid,
            "collection": clean_col,
            "kind": entry_kind,
            "owner_id": clean_owner,
            "visibility": clean_visibility,
            "title": clean_title,
            "ts": entry_ts,
            "media_count": len(validated_media),
            "tags": clean_tags,
        }

    def list_entries(
        self,
        collection: str | None = None,
        tag: str | None = None,
        kind: str | None = None,
        limit: int = 20,
        offset: int = 0,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """List asset entries filtered optionally by collection, kind, or tag."""
        clamped_limit = max(1, min(int(limit), 100))
        clamped_offset = max(0, int(offset))

        vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="e")
        base_where = f"WHERE 1=1{vis_sql}"

        where_clauses: list[str] = ["1=1"]
        params: list[Any] = []
        join_tag = ""

        if collection and collection.strip():
            where_clauses.append("e.collection = ?")
            params.append(collection.strip().lower())
        if kind and kind.strip():
            where_clauses.append("e.kind = ?")
            params.append(kind.strip().lower())
        if tag and tag.strip():
            clean_tag = normalize_tag(tag)
            if clean_tag:
                join_tag = "JOIN asset_tag t ON t.entry_id = e.id"
                where_clauses.append("t.tag = ?")
                params.append(clean_tag)
        if vis_sql:
            where_clauses.append(vis_sql.removeprefix(" AND "))
            params.extend(vis_params)

        where_sql = f"WHERE {' AND '.join(where_clauses)}"
        count_sql = f"SELECT COUNT(DISTINCT e.id) FROM asset_entry e {join_tag} {where_sql}"
        sql = f"""
            SELECT e.id, e.uid, e.collection, e.kind, e.title, e.ts, e.owner_id, e.visibility,
                   (SELECT COUNT(*) FROM asset_media m WHERE m.entry_id = e.id) AS media_count
            FROM asset_entry e
            {join_tag}
            {where_sql}
            ORDER BY e.ts DESC, e.id DESC
            LIMIT ? OFFSET ?
        """
        query_params = [*params, clamped_limit, clamped_offset]

        with self._connect() as con:
            col_rows = con.execute(
                f"SELECT e.collection, COUNT(*) AS cnt FROM asset_entry e {base_where} GROUP BY e.collection ORDER BY cnt DESC, e.collection ASC",
                vis_params,
            ).fetchall()
            collections_dict = {str(r["collection"]): int(r["cnt"]) for r in col_rows}

            kind_rows = con.execute(
                f"SELECT e.kind, COUNT(*) AS cnt FROM asset_entry e {base_where} GROUP BY e.kind ORDER BY cnt DESC, e.kind ASC",
                vis_params,
            ).fetchall()
            kinds_dict = {str(r["kind"]): int(r["cnt"]) for r in kind_rows}

            total = int(con.execute(count_sql, params).fetchone()[0])
            rows = con.execute(sql, query_params).fetchall()
            tags_map = self._fetch_tags_map(con, [int(r["id"]) for r in rows])

        entries = [
            {
                "uid": r["uid"],
                "collection": r["collection"],
                "kind": r["kind"],
                "owner_id": r["owner_id"],
                "visibility": r["visibility"],
                "title": r["title"],
                "ts": r["ts"],
                "media_count": int(r["media_count"]),
                "tags": tags_map.get(int(r["id"]), []),
                "is_private": r["collection"].lower() in self.private_collections,
            }
            for r in rows
        ]
        return {
            "total": total,
            "count": len(entries),
            "limit": clamped_limit,
            "offset": clamped_offset,
            "collections": collections_dict,
            "kinds": kinds_dict,
            "entries": entries,
        }

    def search(
        self,
        query: str,
        collection: str | None = None,
        kind: str | None = None,
        tag: str | None = None,
        limit: int = 10,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Search asset entries by title, description, or collection using FTS5."""
        fts_expr = _sanitize_fts_query(query)
        if not fts_expr:
            raise ValueError("query must contain searchable terms")
        clamped_limit = max(1, min(int(limit), 30))

        join_tag = ""
        params: list[Any] = [fts_expr]
        filters = ""
        if collection and collection.strip():
            filters += " AND e.collection = ?"
            params.append(collection.strip().lower())
        if kind and kind.strip():
            filters += " AND e.kind = ?"
            params.append(kind.strip().lower())
        if tag and tag.strip():
            clean_tag = normalize_tag(tag)
            if clean_tag:
                join_tag = "JOIN asset_tag t ON t.entry_id = e.id"
                filters += " AND t.tag = ?"
                params.append(clean_tag)
        vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="e")
        filters += vis_sql
        params.extend(vis_params)
        params.append(clamped_limit)

        sql = f"""
            SELECT e.id, e.uid, e.collection, e.kind, e.owner_id, e.visibility, e.title, e.description, e.ts
            FROM asset_fts
            JOIN asset_entry e ON e.id = asset_fts.rowid
            {join_tag}
            WHERE asset_fts MATCH ?{filters}
            ORDER BY bm25(asset_fts) ASC, e.ts DESC
            LIMIT ?
        """
        with self._connect() as con:
            rows = con.execute(sql, params).fetchall()
            tags_map = self._fetch_tags_map(con, [int(r["id"]) for r in rows])

        results = [
            {
                "uid": r["uid"],
                "collection": r["collection"],
                "kind": r["kind"],
                "owner_id": r["owner_id"],
                "visibility": r["visibility"],
                "title": r["title"],
                "description": r["description"],
                "ts": r["ts"],
                "tags": tags_map.get(int(r["id"]), []),
                "is_private": r["collection"].lower() in self.private_collections,
            }
            for r in rows
        ]
        return {"query": query.strip(), "count": len(results), "results": results}

    def get(
        self,
        uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Return full metadata, kind, tags, and attached media descriptors for an asset entry."""
        with self._connect() as con:
            entry = self._resolve_uid_row(con, uid, principal_id=principal_id, is_admin=is_admin)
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
            "kind": entry["kind"],
            "owner_id": entry["owner_id"],
            "visibility": entry["visibility"],
            "is_private": is_private,
            "title": entry["title"],
            "description": entry["description"],
            "ts": entry["ts"],
            "created_at": entry["created_at"],
            "tags": [r["tag"] for r in tag_rows],
            "media": [dict(r) for r in media_rows],
        }

    def get_summaries_by_uids(
        self,
        uids: list[str],
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, dict[str, Any]]:
        """Return compact summaries and primary media metadata keyed by asset uid."""
        clean_uids = list(dict.fromkeys(str(u).strip() for u in uids if str(u).strip()))
        if not clean_uids:
            return {}
        vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="e")
        out: dict[str, dict[str, Any]] = {}
        with self._connect() as con:
            for start in range(0, len(clean_uids), 500):
                chunk = clean_uids[start : start + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = con.execute(
                    f"""
                    SELECT e.uid, e.collection, e.title, e.kind, e.owner_id, e.visibility, e.ts,
                           (SELECT COUNT(*) FROM asset_media m WHERE m.entry_id = e.id) AS media_count,
                           pm.id AS primary_media_id,
                           pm.mime_type AS primary_mime_type,
                           pm.rel_path AS primary_rel_path
                    FROM asset_entry e
                    LEFT JOIN asset_media pm ON pm.id = (
                        SELECT MIN(m2.id) FROM asset_media m2 WHERE m2.entry_id = e.id
                    )
                    WHERE e.uid IN ({placeholders}){vis_sql}
                    """,
                    [*chunk, *vis_params],
                ).fetchall()
                for r in rows:
                    out[str(r["uid"])] = {
                        "uid": str(r["uid"]),
                        "collection": str(r["collection"]),
                        "title": str(r["title"]),
                        "kind": str(r["kind"]),
                        "owner_id": str(r["owner_id"]),
                        "visibility": str(r["visibility"]),
                        "ts": str(r["ts"]),
                        "media_count": int(r["media_count"]),
                        "is_private": str(r["collection"]).lower() in self.private_collections,
                        "primary_media_id": int(r["primary_media_id"])
                        if r["primary_media_id"] is not None
                        else None,
                        "primary_mime_type": str(r["primary_mime_type"])
                        if r["primary_mime_type"] is not None
                        else None,
                        "primary_rel_path": str(r["primary_rel_path"])
                        if r["primary_rel_path"] is not None
                        else None,
                    }
        return out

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
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connect() as con:
            uid = resource_uid.strip()
            if not uid:
                raise ValueError("resource_uid must not be empty")
            if rtype == "asset":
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
            if rtype == "asset":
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
            if rtype == "asset":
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

    def list_all_minimal(self) -> list[dict[str, Any]]:
        """Return minimal metadata for all asset entries ordered chronologically."""
        with self._connect() as con:
            rows = con.execute(
                "SELECT uid, collection, title, description, kind, owner_id, visibility, ts FROM asset_entry ORDER BY ts ASC, id ASC"
            ).fetchall()
        return [
            {
                "uid": str(r["uid"]),
                "collection": str(r["collection"]),
                "title": str(r["title"]),
                "description": str(r["description"]),
                "kind": str(r["kind"]),
                "owner_id": str(r["owner_id"]),
                "visibility": str(r["visibility"]),
                "ts": str(r["ts"]),
            }
            for r in rows
        ]

    def tag_counts(self) -> dict[str, int]:
        """Return tag usage counts across asset_tag."""
        with self._connect() as con:
            rows = con.execute(
                "SELECT tag, COUNT(*) AS cnt FROM asset_tag GROUP BY tag ORDER BY cnt DESC, tag ASC"
            ).fetchall()
        return {str(r["tag"]): int(r["cnt"]) for r in rows}

    def rename_tag(self, old_tag: str, new_tag: str) -> int:
        """Rewrite asset_tag rows from old_tag to new_tag avoiding PK conflicts."""
        old = normalize_tag(old_tag)
        new = normalize_tag(new_tag)
        if not old or not new:
            raise ValueError("old_tag and new_tag must not be empty")
        if old == new:
            return 0
        with self._connect() as con:
            affected = int(
                con.execute("SELECT COUNT(*) FROM asset_tag WHERE tag = ?", (old,)).fetchone()[0]
            )
            con.execute(
                "INSERT OR IGNORE INTO asset_tag (entry_id, tag) SELECT entry_id, ? FROM asset_tag WHERE tag = ?",
                (new, old),
            )
            con.execute("DELETE FROM asset_tag WHERE tag = ?", (old,))
        return affected

    def create_signed_token(
        self,
        media_id: int,
        public_only: bool = False,
        ttl: int | None = None,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Generate an expiring HMAC-SHA256 token for downloading a media file."""
        with self._connect() as con:
            row = con.execute(
                """
                SELECT m.id, m.rel_path, m.mime_type, m.sha256, e.collection, e.uid, e.owner_id, e.visibility
                FROM asset_media m
                JOIN asset_entry e ON e.id = m.entry_id
                WHERE m.id = ?
                """,
                (int(media_id),),
            ).fetchone()
            if row is not None:
                self._ensure_read_access(con, row, principal_id, is_admin)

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

    def reassign_owner(
        self,
        from_owner_id: str,
        to_owner_id: str,
        *,
        dry_run: bool = False,
    ) -> dict[str, int]:
        """Safely reassign asset entries from one owner_id to another without losing data."""
        src = (from_owner_id or "").strip()
        dst = (to_owner_id or "").strip()
        if not src or not dst:
            raise ValueError("from_owner_id and to_owner_id must not be empty")
        with self._connect() as con:
            matched = int(
                con.execute("SELECT COUNT(*) FROM asset_entry WHERE owner_id = ?", (src,)).fetchone()[0]
            )
            if dry_run or src == dst or matched == 0:
                return {"matched": matched, "updated": 0}
            cur = con.execute(
                "UPDATE asset_entry SET owner_id = ? WHERE owner_id = ?",
                (dst, src),
            )
            return {"matched": matched, "updated": int(cur.rowcount)}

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
