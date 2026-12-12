"""PostgreSQL + pgvector multimedia asset catalog with hybrid search and signed URLs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import mimetypes
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg
from pgvector.psycopg import register_vector
from psycopg.rows import dict_row

from .asset_store import _sanitize_segment, _sha256_file
from .embeddings import EmbeddingError, EmbeddingProvider, normalize_vector
from .hybrid import fuse_rrf

logger = logging.getLogger(__name__)


def _asset_schema_sql(dim: int) -> str:
    return f"""
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS asset_entry (
    id              BIGSERIAL PRIMARY KEY,
    uid             TEXT UNIQUE NOT NULL,
    collection      TEXT NOT NULL,
    title           TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    tags_text       TEXT NOT NULL DEFAULT '',
    ts              TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    tsv             TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('simple', coalesce(title, '')), 'A') ||
        setweight(to_tsvector('simple', coalesce(tags_text, '')), 'B') ||
        setweight(to_tsvector('simple', coalesce(description, '')), 'C')
    ) STORED,
    embedding       vector({int(dim)}),
    embedding_model TEXT
);

ALTER TABLE asset_entry ADD COLUMN IF NOT EXISTS embedding_model TEXT;

CREATE INDEX IF NOT EXISTS idx_pg_asset_collection ON asset_entry(collection);
CREATE INDEX IF NOT EXISTS idx_pg_asset_ts ON asset_entry(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_pg_asset_tsv ON asset_entry USING GIN(tsv);
CREATE INDEX IF NOT EXISTS idx_pg_asset_embedding ON asset_entry USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS asset_media (
    id         BIGSERIAL PRIMARY KEY,
    entry_id   BIGINT NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
    role       TEXT NOT NULL DEFAULT 'file',
    label      TEXT NOT NULL DEFAULT '',
    rel_path   TEXT NOT NULL,
    mime_type  TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    UNIQUE(entry_id, rel_path)
);

CREATE INDEX IF NOT EXISTS idx_pg_asset_media_entry ON asset_media(entry_id);

CREATE TABLE IF NOT EXISTS asset_tag (
    entry_id BIGINT NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
    tag      TEXT NOT NULL,
    PRIMARY KEY (entry_id, tag)
);
"""


class PostgresAssetStore:
    """Multimedia asset catalog backed by PostgreSQL + pgvector and local filesystem storage."""

    def __init__(
        self,
        database_url: str,
        assets_root: Path,
        private_collections: set[str],
        signing_secret: str,
        signed_url_ttl: int = 300,
        embedder: EmbeddingProvider | None = None,
        embedding_dim: int = 256,
    ) -> None:
        self.database_url = database_url
        self.assets_root = Path(assets_root).resolve()
        self.assets_root.mkdir(parents=True, exist_ok=True)
        self.private_collections = {c.lower() for c in private_collections}
        self._signing_key = signing_secret.encode("utf-8")
        self.signed_url_ttl = max(30, int(signed_url_ttl))
        self.embedder = embedder
        self.embedding_dim = int(embedder.dim if embedder else embedding_dim)

        with psycopg.connect(self.database_url, autocommit=True) as con:
            con.execute("CREATE EXTENSION IF NOT EXISTS vector")
        with self._connect() as con:
            con.execute(_asset_schema_sql(self.embedding_dim))

    def _connect(self) -> psycopg.Connection[dict[str, Any]]:
        con = psycopg.connect(self.database_url, row_factory=dict_row)
        register_vector(con)
        return con

    def _embed_entry(self, title: str, description: str, tags_text: str) -> list[float] | None:
        if self.embedder is None:
            return None
        content = f"{title}\n{tags_text}\n{description}".strip()
        return self.embedder.embed_documents([content])[0]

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

    def _resolve_uid_row(self, con: psycopg.Connection[dict[str, Any]], uid_prefix: str) -> dict[str, Any]:
        clean = uid_prefix.strip()
        if not clean:
            raise ValueError("uid must not be empty")
        exact = con.execute(
            "SELECT id, uid, collection, title, description, tags_text, ts, created_at FROM asset_entry WHERE uid = %s",
            (clean,),
        ).fetchone()
        if exact is not None:
            return exact
        matches = con.execute(
            "SELECT id, uid, collection, title, description, tags_text, ts, created_at FROM asset_entry WHERE uid LIKE %s LIMIT 5",
            (f"{clean}%",),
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

        clean_tags = sorted({t.strip().lower() for t in (tags or []) if t.strip()})
        tags_text = " ".join(clean_tags)
        clean_desc = description.strip()

        now_utc = datetime.now(timezone.utc)
        entry_ts = ts.strip() if ts and ts.strip() else now_utc.strftime("%Y-%m-%d")
        created_at = now_utc.isoformat(timespec="seconds")
        seed = f"{clean_col}\n{clean_title}\n{validated_media[0]['sha256']}\n{created_at}"
        uid = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:10]

        with self._connect() as con:
            row = con.execute(
                """
                INSERT INTO asset_entry (uid, collection, title, description, tags_text, ts, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (uid, clean_col, clean_title, clean_desc, tags_text, entry_ts, created_at),
            ).fetchone()
            entry_id = row["id"]
            for m in validated_media:
                con.execute(
                    """
                    INSERT INTO asset_media (entry_id, role, label, rel_path, mime_type, sha256, size_bytes)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (entry_id, rel_path) DO NOTHING
                    """,
                    (entry_id, m["role"], m["label"], m["rel_path"], m["mime_type"], m["sha256"], m["size_bytes"]),
                )
            for tag in clean_tags:
                con.execute(
                    "INSERT INTO asset_tag (entry_id, tag) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    (entry_id, tag),
                )
            con.commit()

        embedded = False
        if self.embedder is not None:
            try:
                raw_vec = self._embed_entry(clean_title, clean_desc, tags_text)
                if raw_vec is not None:
                    vec = normalize_vector(raw_vec)
                    with self._connect() as con:
                        con.execute(
                            "UPDATE asset_entry SET embedding = %s, embedding_model = %s WHERE id = %s",
                            (vec, self.embedder.model_name, entry_id),
                        )
                        con.commit()
                    embedded = True
            except Exception as exc:
                logger.warning("Post-commit asset embedding failed for %s: %s", uid, exc)

        return {
            "uid": uid,
            "collection": clean_col,
            "title": clean_title,
            "ts": entry_ts,
            "media_count": len(validated_media),
            "embedded": embedded,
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
            where_clauses.append("e.collection = %s")
            params.append(collection.strip().lower())
        if tag and tag.strip():
            join_tag = "JOIN asset_tag t ON t.entry_id = e.id"
            where_clauses.append("t.tag = %s")
            params.append(tag.strip().lower())

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        sql = f"""
            SELECT e.uid, e.collection, e.title, e.ts,
                   (SELECT COUNT(*) FROM asset_media m WHERE m.entry_id = e.id) AS media_count
            FROM asset_entry e
            {join_tag}
            {where_sql}
            ORDER BY e.ts DESC, e.id DESC
            LIMIT %s OFFSET %s
        """
        params.extend([clamped_limit, clamped_offset])

        with self._connect() as con:
            rows = con.execute(sql, params).fetchall()

        entries = [
            {**r, "is_private": r["collection"].lower() in self.private_collections}
            for r in rows
        ]
        return {"count": len(entries), "entries": entries}

    def search(
        self,
        query: str,
        collection: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Search asset entries using hybrid RRF (tsvector + pgvector cosine)."""
        clean_query = query.strip()
        if not clean_query:
            raise ValueError("query must not be empty")
        clamped_limit = max(1, min(int(limit), 30))
        cand_limit = max(clamped_limit * 4, 30)

        col_sql = " AND collection = %s" if (collection and collection.strip()) else ""
        col_params: list[Any] = [collection.strip().lower()] if (collection and collection.strip()) else []

        with self._connect() as con:
            raw_lex = con.execute(
                f"""
                SELECT uid, collection, title, description, ts,
                       ts_rank_cd(tsv, plainto_tsquery('simple', %s)) AS lex_rank
                FROM asset_entry
                WHERE tsv @@ plainto_tsquery('simple', %s){col_sql}
                ORDER BY lex_rank DESC, ts DESC, id DESC
                LIMIT %s
                """,
                [clean_query, clean_query, *col_params, cand_limit],
            ).fetchall()
            lex_rows = [
                {
                    "uid": r["uid"],
                    "collection": r["collection"],
                    "title": r["title"],
                    "description": r["description"],
                    "ts": r["ts"],
                    "is_private": r["collection"].lower() in self.private_collections,
                }
                for r in raw_lex
            ]

            vec_rows: list[dict[str, Any]] = []
            degraded: str | None = None
            if self.embedder is not None:
                try:
                    q_vec = normalize_vector(self.embedder.embed_query(clean_query))
                    raw_vec = con.execute(
                        f"""
                        SELECT uid, collection, title, description, ts,
                               1.0 - (embedding <=> %s::vector) AS similarity
                        FROM asset_entry
                        WHERE embedding IS NOT NULL{col_sql}
                        ORDER BY embedding <=> %s::vector ASC, ts DESC
                        LIMIT %s
                        """,
                        [q_vec, *col_params, q_vec, cand_limit],
                    ).fetchall()
                    vec_rows = [
                        {
                            "uid": r["uid"],
                            "collection": r["collection"],
                            "title": r["title"],
                            "description": r["description"],
                            "ts": r["ts"],
                            "is_private": r["collection"].lower() in self.private_collections,
                            "vector_similarity": round(float(r["similarity"]), 4),
                        }
                        for r in raw_vec
                    ]
                except Exception as exc:
                    logger.warning("Asset semantic search unavailable, falling back to lexical: %s", exc)
                    degraded = f"semantic search unavailable, lexical only: {exc}"

        if self.embedder is not None and degraded is None:
            results = fuse_rrf(lex_rows, vec_rows, limit=clamped_limit)
        else:
            results = [{**r, "matched_by": ["lexical"]} for r in lex_rows[:clamped_limit]]
        response: dict[str, Any] = {"query": clean_query, "count": len(results), "results": results}
        if degraded is not None:
            response["degraded"] = degraded
        return response

    def get(self, uid: str) -> dict[str, Any]:
        """Return full metadata, tags, and attached media descriptors for an asset entry."""
        with self._connect() as con:
            entry = self._resolve_uid_row(con, uid)
            media_rows = con.execute(
                """
                SELECT id AS media_id, role, label, rel_path, mime_type, sha256, size_bytes
                FROM asset_media
                WHERE entry_id = %s
                ORDER BY id ASC
                """,
                (entry["id"],),
            ).fetchall()
            tag_rows = con.execute(
                "SELECT tag FROM asset_tag WHERE entry_id = %s ORDER BY tag ASC",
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
            "media": media_rows,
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
                WHERE m.id = %s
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
                "SELECT rel_path, mime_type FROM asset_media WHERE id = %s",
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

    def import_entries(self, entries: list[dict[str, Any]]) -> dict[str, int]:
        """Idempotently import asset entries, media, and tags (for SQLite -> PostgreSQL migration)."""
        inserted_entries = 0
        skipped_entries = 0
        inserted_media = 0
        with self._connect() as con:
            for e in entries:
                clean_tags = sorted({t.strip().lower() for t in e.get("tags", []) if t.strip()})
                tags_text = " ".join(clean_tags)
                cur = con.execute(
                    """
                    INSERT INTO asset_entry (uid, collection, title, description, tags_text, ts, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (uid) DO NOTHING
                    RETURNING id
                    """,
                    (
                        e["uid"],
                        e["collection"].strip().lower(),
                        e["title"],
                        e.get("description", ""),
                        tags_text,
                        e["ts"],
                        e["created_at"],
                    ),
                )
                row = cur.fetchone()
                if row is None:
                    existing = con.execute(
                        "SELECT id FROM asset_entry WHERE uid = %s", (e["uid"],)
                    ).fetchone()
                    entry_id = existing["id"]
                    skipped_entries += 1
                else:
                    entry_id = row["id"]
                    inserted_entries += 1

                for m in e.get("media", []):
                    mcur = con.execute(
                        """
                        INSERT INTO asset_media (entry_id, role, label, rel_path, mime_type, sha256, size_bytes)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (entry_id, rel_path) DO NOTHING
                        """,
                        (
                            entry_id,
                            m.get("role", "file"),
                            m.get("label", ""),
                            m["rel_path"],
                            m["mime_type"],
                            m["sha256"],
                            int(m.get("size_bytes", 0)),
                        ),
                    )
                    if mcur.rowcount:
                        inserted_media += 1

                for tag in clean_tags:
                    con.execute(
                        "INSERT INTO asset_tag (entry_id, tag) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (entry_id, tag),
                    )
        return {
            "inserted_entries": inserted_entries,
            "skipped_entries": skipped_entries,
            "inserted_media": inserted_media,
        }

    def pending_embeddings(self) -> int:
        """Count asset entries lacking an embedding or embedded by a different model."""
        with self._connect() as con:
            if self.embedder is None:
                row = con.execute("SELECT COUNT(*) AS c FROM asset_entry WHERE embedding IS NULL").fetchone()
            else:
                row = con.execute(
                    "SELECT COUNT(*) AS c FROM asset_entry WHERE embedding IS NULL OR embedding_model IS DISTINCT FROM %s",
                    (self.embedder.model_name,),
                ).fetchone()
        return int(row["c"])

    def reindex(
        self,
        batch_size: int = 32,
        limit: int | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Compute and persist embeddings for asset entries missing them or from another model."""
        if self.embedder is None:
            raise ValueError("reindex requires an embeddings provider")
        clamped_batch = max(1, min(int(batch_size), 256))
        with self._connect() as con:
            if force:
                sql = "SELECT id, title, description, tags_text FROM asset_entry ORDER BY id ASC"
                params: list[Any] = []
            else:
                sql = (
                    "SELECT id, title, description, tags_text FROM asset_entry "
                    "WHERE embedding IS NULL OR embedding_model IS DISTINCT FROM %s ORDER BY id ASC"
                )
                params = [self.embedder.model_name]
            if limit is not None:
                sql += " LIMIT %s"
                params.append(max(1, int(limit)))
            todo = con.execute(sql, params).fetchall()

        embedded = 0
        error: str | None = None
        for start in range(0, len(todo), clamped_batch):
            chunk = todo[start : start + clamped_batch]
            texts = [f"{r['title']}\n{r['tags_text']}\n{r['description']}".strip() for r in chunk]
            try:
                vectors = [normalize_vector(v) for v in self.embedder.embed_documents(texts)]
            except EmbeddingError as exc:
                error = str(exc)
                logger.warning("Asset reindex stopped after %d entries: %s", embedded, exc)
                break
            except Exception as exc:
                error = str(exc)
                logger.warning("Asset reindex stopped after %d entries: %s", embedded, exc)
                break

            with self._connect() as con:
                for row, vec in zip(chunk, vectors):
                    con.execute(
                        "UPDATE asset_entry SET embedding = %s, embedding_model = %s WHERE id = %s",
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
        """Compute and persist embeddings for asset entries missing them."""
        if self.embedder is None:
            return 0
        return int(self.reindex(batch_size=batch_size, force=force)["embedded"])

    def stats(self) -> dict[str, Any]:
        """Return total, embedded, and pending asset entry counts."""
        with self._connect() as con:
            row = con.execute(
                "SELECT COUNT(*) AS total, COUNT(embedding) AS embedded FROM asset_entry"
            ).fetchone()
        return {
            "total": int(row["total"]),
            "embedded": int(row["embedded"]),
            "pending": self.pending_embeddings(),
            "embedding_model": self.embedder.model_name if self.embedder is not None else None,
        }

    def export_snapshot(self) -> list[dict[str, Any]]:
        """Export all asset entries, media, and tags inside a REPEATABLE READ transaction."""
        with psycopg.connect(self.database_url, row_factory=dict_row) as con:
            con.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            entries = con.execute(
                "SELECT id, uid, collection, title, description, ts, created_at FROM asset_entry ORDER BY ts ASC, id ASC"
            ).fetchall()
            media_rows = con.execute(
                "SELECT entry_id, role, label, rel_path, mime_type, sha256, size_bytes FROM asset_media ORDER BY id ASC"
            ).fetchall()
            tag_rows = con.execute(
                "SELECT entry_id, tag FROM asset_tag ORDER BY tag ASC"
            ).fetchall()
            con.commit()

        media_map: dict[int, list[dict[str, Any]]] = {}
        for m in media_rows:
            eid = m.pop("entry_id")
            media_map.setdefault(eid, []).append(m)

        tag_map: dict[int, list[str]] = {}
        for t in tag_rows:
            tag_map.setdefault(t["entry_id"], []).append(t["tag"])

        out: list[dict[str, Any]] = []
        for e in entries:
            eid = e.pop("id")
            e["media"] = media_map.get(eid, [])
            e["tags"] = tag_map.get(eid, [])
            out.append(e)
        return out

    def integrity_check(self) -> bool:
        """Verify PostgreSQL connectivity."""
        try:
            with self._connect() as con:
                row = con.execute("SELECT 1 AS ok").fetchone()
            return bool(row and row["ok"] == 1)
        except Exception:
            return False
