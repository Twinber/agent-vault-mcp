"""PostgreSQL + pgvector multimedia asset catalog with hybrid search and signed URLs."""

from __future__ import annotations

import hashlib
import logging
import mimetypes
import time
from collections.abc import Iterable
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
from psycopg_pool import ConnectionPool

from .asset_store import (
    _GENERIC_ASSET_PATH_ERROR,
    DEFAULT_MAX_SIGNED_URL_TTL,
    _atomic_save_upload,
    _check_token_scope_access,
    _compute_token_scope,
    _dedupe_media_items,
    _escape_like_prefix,
    _is_within_owner_collection,
    _parse_signed_token,
    _path_matches_collection,
    _sanitize_segment,
    _sha256_file,
    _sign_media_token,
)
from .db_pool import pg_conn, pg_repeatable_read_conn
from .embeddings import EmbeddingError, EmbeddingProvider, normalize_vector
from .hybrid import fuse_rrf
from .multiuser import (
    DEFAULT_OWNER_ID,
    can_read,
    normalize_permission,
    normalize_resource_type,
    normalize_visibility,
)
from .oauth import derive_subkey
from .taxonomy import ASSET_KINDS, classify_asset_kind, normalize_tag, normalize_tags, normalize_ts_utc

logger = logging.getLogger(__name__)


def _asset_schema_sql(dim: int) -> str:
    return f"""
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS asset_entry (
    id              BIGSERIAL PRIMARY KEY,
    uid             TEXT UNIQUE NOT NULL,
    collection      TEXT NOT NULL,
    kind            TEXT NOT NULL DEFAULT 'other',
    title           TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    tags_text       TEXT NOT NULL DEFAULT '',
    owner_id        TEXT NOT NULL DEFAULT 'default',
    visibility      TEXT NOT NULL DEFAULT 'private',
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
ALTER TABLE asset_entry ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'other';
ALTER TABLE asset_entry ADD COLUMN IF NOT EXISTS owner_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE asset_entry ADD COLUMN IF NOT EXISTS visibility TEXT NOT NULL DEFAULT 'private';

CREATE INDEX IF NOT EXISTS idx_pg_asset_collection ON asset_entry(collection);
CREATE INDEX IF NOT EXISTS idx_pg_asset_kind ON asset_entry(kind);
CREATE INDEX IF NOT EXISTS idx_pg_asset_owner ON asset_entry(owner_id);
CREATE INDEX IF NOT EXISTS idx_pg_asset_owner_ts ON asset_entry(owner_id, ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_pg_asset_visibility ON asset_entry(visibility);
CREATE INDEX IF NOT EXISTS idx_pg_asset_ts ON asset_entry(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_pg_asset_uid_pattern ON asset_entry (uid text_pattern_ops);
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
CREATE INDEX IF NOT EXISTS idx_pg_asset_media_rel_path ON asset_media(rel_path);

CREATE TABLE IF NOT EXISTS asset_tag (
    entry_id BIGINT NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
    tag      TEXT NOT NULL,
    PRIMARY KEY (entry_id, tag)
);

CREATE INDEX IF NOT EXISTS idx_pg_asset_tag_tag ON asset_tag(tag);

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


class PostgresAssetStore:
    """Multimedia asset catalog backed by PostgreSQL + pgvector and local filesystem storage."""

    def __init__(
        self,
        database_url: str,
        assets_root: Path,
        signing_secret: str,
        signed_url_ttl: int = 300,
        embedder: EmbeddingProvider | None = None,
        embedding_dim: int = 256,
        pool: ConnectionPool[Any] | None = None,
        max_signed_url_ttl: int = DEFAULT_MAX_SIGNED_URL_TTL,
    ) -> None:
        self.database_url = database_url
        self.pool = pool
        self.assets_root = Path(assets_root).resolve()
        self.assets_root.mkdir(parents=True, exist_ok=True)
        self._signing_key = derive_subkey(signing_secret, "signed-url")
        self.max_signed_url_ttl = max(30, min(int(max_signed_url_ttl), DEFAULT_MAX_SIGNED_URL_TTL))
        self.signed_url_ttl = max(30, min(int(signed_url_ttl), self.max_signed_url_ttl))
        self.embedder = embedder
        self.embedding_dim = int(embedder.dim if embedder else embedding_dim)

        with self._connect(register_pgvector=False, autocommit=True) as con:
            con.execute("CREATE EXTENSION IF NOT EXISTS vector")
        with self._connect() as con:
            con.execute(_asset_schema_sql(self.embedding_dim))
            self._backfill_kinds(con)
            con.commit()

    def _connect(
        self,
        *,
        register_pgvector: bool = True,
        autocommit: bool = False,
    ) -> AbstractContextManager[psycopg.Connection[dict[str, Any]]]:
        return pg_conn(
            self.database_url,
            pool=self.pool,
            register_pgvector=register_pgvector,
            autocommit=autocommit,
        )

    def _backfill_kinds(self, con: psycopg.Connection[dict[str, Any]]) -> None:
        rows = con.execute(
            """
            SELECT e.id, m.mime_type, m.rel_path
            FROM asset_entry e
            JOIN LATERAL (
                SELECT mime_type, rel_path
                FROM asset_media
                WHERE entry_id = e.id
                ORDER BY id ASC
                LIMIT 1
            ) m ON true
            WHERE e.kind = 'other'
            """
        ).fetchall()
        updates: list[tuple[str, int]] = []
        for r in rows:
            derived = classify_asset_kind(r["mime_type"], r["rel_path"])
            if derived != "other":
                updates.append((derived, int(r["id"])))
        if updates:
            with con.cursor() as cur:
                cur.executemany("UPDATE asset_entry SET kind = %s WHERE id = %s", updates)

    def _tags_for_entry_ids(
        self, con: psycopg.Connection[dict[str, Any]], entry_ids: list[int]
    ) -> dict[int, list[str]]:
        if not entry_ids:
            return {}
        rows = con.execute(
            "SELECT entry_id, tag FROM asset_tag WHERE entry_id = ANY(%s) ORDER BY tag ASC",
            (entry_ids,),
        ).fetchall()
        out: dict[int, list[str]] = {}
        for r in rows:
            out.setdefault(int(r["entry_id"]), []).append(r["tag"])
        return out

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

    def _visibility_sql(
        self,
        principal_id: str | None = None,
        is_admin: bool = False,
        alias: str = "e",
    ) -> tuple[str, list[Any]]:
        if is_admin or not principal_id:
            return "", []
        prefix = f"{alias}." if alias else ""
        sql = (
            f" AND ({prefix}owner_id = %s OR {prefix}visibility = 'public'"
            f" OR ({prefix}visibility = 'shared' AND EXISTS ("
            f"SELECT 1 FROM resource_grant rg"
            f" WHERE rg.resource_type = 'asset'"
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
        grants = self._grants_for_resource(con, "asset", str(row["uid"]))
        if not can_read(
            str(row["owner_id"]),
            str(row["visibility"]),
            principal_id,
            grants,
            is_admin=is_admin,
        ):
            raise PermissionError("Access denied to asset")

    def _resolve_uid_row(
        self,
        con: psycopg.Connection[dict[str, Any]],
        uid_prefix: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        clean = uid_prefix.strip()
        if not clean:
            raise ValueError("uid must not be empty")
        exact = con.execute(
            "SELECT id, uid, collection, kind, title, description, tags_text, owner_id, visibility, ts, created_at FROM asset_entry WHERE uid = %s",
            (clean,),
        ).fetchone()
        if exact is not None:
            self._ensure_read_access(con, exact, principal_id, is_admin)
            return exact
        vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="e")
        matches = con.execute(
            f"SELECT e.id, e.uid, e.collection, e.kind, e.title, e.description, e.tags_text, e.owner_id, e.visibility, e.ts, e.created_at FROM asset_entry e WHERE e.uid LIKE %s ESCAPE '\\'{vis_sql} LIMIT 5",
            [_escape_like_prefix(clean), *vis_params],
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
        *,
        owner_id: str = DEFAULT_OWNER_ID,
    ) -> dict[str, Any]:
        """Atomically persist uploaded bytes inside assets_root/<owner_id>/<collection>/<filename>."""
        return _atomic_save_upload(
            self.assets_root,
            collection,
            filename,
            data,
            mime_type,
            owner_id=owner_id,
        )

    def delete_file_if_unreferenced(self, rel_path: str) -> bool:
        """Delete a file inside assets_root only if no asset_media row references it."""
        try:
            abs_path = self.resolve_safe_path(rel_path)
        except ValueError:
            return False
        norm_rel = abs_path.relative_to(self.assets_root).as_posix()
        with self._connect(register_pgvector=False) as con:
            row = con.execute(
                "SELECT 1 FROM asset_media WHERE rel_path = %s OR rel_path = %s LIMIT 1",
                (norm_rel, rel_path.strip()),
            ).fetchone()
        if row is not None or not abs_path.is_file():
            return False
        try:
            abs_path.unlink(missing_ok=True)
            return True
        except OSError as exc:
            logger.warning("Failed to remove unreferenced upload %s: %s", norm_rel, exc)
            return False

    def _cleanup_media_files(self, media_items: Iterable[dict[str, Any]]) -> None:
        for item in media_items:
            rel = str(item.get("rel_path", "")).strip()
            if rel:
                self.delete_file_if_unreferenced(rel)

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
        *,
        is_admin: bool = False,
        allow_collection_mismatch: bool = False,
        cleanup_on_error: bool = False,
    ) -> dict[str, Any]:
        """Register an asset entry, verifying ownership boundaries and recomputing hashes from disk."""
        raw_items = list(media_items or [])
        try:
            clean_title = title.strip()
            clean_col = _sanitize_segment(collection.lower(), "public")
            if not clean_title:
                raise ValueError("title must not be empty")
            if not raw_items:
                raise ValueError("media_items must contain at least one file")
            clean_owner = (owner_id or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
            safe_owner = _sanitize_segment(clean_owner, DEFAULT_OWNER_ID)
            clean_visibility = normalize_visibility(visibility)

            validated_media: list[dict[str, Any]] = []
            for item in raw_items:
                rel_path = str(item.get("rel_path", "")).strip()
                try:
                    abs_path = self.resolve_safe_path(rel_path)
                except ValueError as exc:
                    if not is_admin:
                        raise PermissionError(_GENERIC_ASSET_PATH_ERROR) from exc
                    raise
                if not is_admin:
                    if not _is_within_owner_collection(
                        abs_path, self.assets_root, safe_owner, clean_col
                    ) or not abs_path.is_file():
                        raise PermissionError(_GENERIC_ASSET_PATH_ERROR)
                else:
                    if not abs_path.is_file():
                        raise ValueError(f"Asset file does not exist: {rel_path}")
                    if not allow_collection_mismatch and not _path_matches_collection(
                        abs_path, self.assets_root, clean_col
                    ):
                        raise ValueError("Asset collection does not match file path")

                norm_rel_path = abs_path.relative_to(self.assets_root).as_posix()
                # Always recompute integrity metadata directly from disk.
                sha256 = _sha256_file(abs_path)
                size_bytes = abs_path.stat().st_size
                mime_type = str(
                    item.get("mime_type")
                    or mimetypes.guess_type(abs_path.name)[0]
                    or "application/octet-stream"
                )
                validated_media.append(
                    {
                        "role": str(item.get("role", "file")).strip() or "file",
                        "label": str(item.get("label", "")).strip(),
                        "rel_path": norm_rel_path,
                        "mime_type": mime_type,
                        "sha256": sha256,
                        "size_bytes": size_bytes,
                    }
                )

            validated_media, deduplicated_media = _dedupe_media_items(validated_media)

            if kind is not None and kind.strip():
                entry_kind = kind.strip().lower()
                if entry_kind not in ASSET_KINDS:
                    raise ValueError(
                        f"Invalid asset kind '{entry_kind}'. Allowed: {', '.join(ASSET_KINDS)}"
                    )
            else:
                entry_kind = classify_asset_kind(
                    validated_media[0]["mime_type"], validated_media[0]["rel_path"]
                )

            clean_tags, _ = normalize_tags(tags, max_tags=32)
            tags_text = " ".join(clean_tags)
            clean_desc = description.strip()

            now_utc = datetime.now(UTC)
            entry_ts = normalize_ts_utc(ts)
            created_at = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
            base_seed = f"{clean_owner}\n{clean_col}\n{clean_title}\n{validated_media[0]['sha256']}\n{created_at}"

            with self._connect() as con:
                if not is_admin:
                    for m in validated_media:
                        foreign = con.execute(
                            """
                            SELECT 1
                            FROM asset_media m
                            JOIN asset_entry e ON e.id = m.entry_id
                            WHERE m.rel_path = %s AND e.owner_id != %s
                            LIMIT 1
                            """,
                            (m["rel_path"], clean_owner),
                        ).fetchone()
                        if foreign is not None:
                            raise PermissionError(_GENERIC_ASSET_PATH_ERROR)

                uid = hashlib.sha256(base_seed.encode("utf-8")).hexdigest()[:10]
                counter = 1
                while con.execute("SELECT 1 FROM asset_entry WHERE uid = %s", (uid,)).fetchone():
                    counter += 1
                    uid = hashlib.sha256(f"{base_seed}\n{counter}".encode()).hexdigest()[:10]

                row = con.execute(
                    """
                    INSERT INTO asset_entry (
                        uid, collection, kind, title, description, tags_text, owner_id, visibility, ts, created_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        uid,
                        clean_col,
                        entry_kind,
                        clean_title,
                        clean_desc,
                        tags_text,
                        clean_owner,
                        clean_visibility,
                        entry_ts,
                        created_at,
                    ),
                ).fetchone()
                assert row is not None
                entry_id = row["id"]
                inserted_media = 0
                for m in validated_media:
                    mcur = con.execute(
                        """
                        INSERT INTO asset_media (entry_id, role, label, rel_path, mime_type, sha256, size_bytes)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (entry_id, rel_path) DO NOTHING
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
                    if mcur.rowcount:
                        inserted_media += int(mcur.rowcount)
                    else:
                        deduplicated_media += 1
                for tag in clean_tags:
                    con.execute(
                        "INSERT INTO asset_tag (entry_id, tag) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (entry_id, tag),
                    )
                con.commit()
        except Exception:
            if cleanup_on_error:
                self._cleanup_media_files(raw_items)
            raise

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
            "kind": entry_kind,
            "owner_id": clean_owner,
            "visibility": clean_visibility,
            "title": clean_title,
            "ts": entry_ts,
            "media_count": inserted_media,
            "deduplicated_media": deduplicated_media,
            "tags": clean_tags,
            "embedded": embedded,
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
        *,
        include_facets: bool = True,
    ) -> dict[str, Any]:
        """List asset entries filtered optionally by collection, tag, or kind."""
        clamped_limit = max(1, min(int(limit), 100))
        clamped_offset = max(0, int(offset))

        vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="e")
        base_where = f"WHERE 1=1{vis_sql}"

        where_clauses: list[str] = ["1=1"]
        params: list[Any] = []

        if collection and collection.strip():
            where_clauses.append("e.collection = %s")
            params.append(collection.strip().lower())
        if kind and kind.strip():
            where_clauses.append("e.kind = %s")
            params.append(kind.strip().lower())
        raw_tag = tag.strip() if tag else ""
        has_tag_filter = bool(raw_tag)
        norm_tag = normalize_tag(raw_tag) if has_tag_filter else ""
        if has_tag_filter and not norm_tag:
            where_clauses.append("FALSE")
        elif norm_tag:
            where_clauses.append(
                "EXISTS (SELECT 1 FROM asset_tag t WHERE t.entry_id = e.id AND t.tag = %s)"
            )
            params.append(norm_tag)
        if vis_sql:
            where_clauses.append(vis_sql.removeprefix(" AND "))
            params.extend(vis_params)

        where_sql = f"WHERE {' AND '.join(where_clauses)}"
        count_sql = f"SELECT COUNT(*) AS c FROM asset_entry e {where_sql}"
        sql = f"""
            SELECT e.id, e.uid, e.collection, e.kind, e.owner_id, e.visibility, e.title, e.ts,
                   (SELECT COUNT(*) FROM asset_media m WHERE m.entry_id = e.id) AS media_count
            FROM asset_entry e
            {where_sql}
            ORDER BY e.ts DESC, e.id DESC
            LIMIT %s OFFSET %s
        """

        with self._connect() as con:
            if include_facets:
                col_rows = con.execute(
                    f"SELECT e.collection, COUNT(*) AS cnt FROM asset_entry e {base_where} GROUP BY e.collection ORDER BY cnt DESC, e.collection ASC",
                    vis_params,
                ).fetchall()
                kind_rows = con.execute(
                    f"SELECT e.kind, COUNT(*) AS cnt FROM asset_entry e {base_where} GROUP BY e.kind ORDER BY cnt DESC, e.kind ASC",
                    vis_params,
                ).fetchall()
                collections_dict = {r["collection"]: int(r["cnt"]) for r in col_rows}
                kinds_dict = {r["kind"]: int(r["cnt"]) for r in kind_rows}
            else:
                collections_dict = {}
                kinds_dict = {}
            total_row = con.execute(count_sql, params).fetchone()
            total = int(total_row["c"]) if total_row is not None else 0
            rows = con.execute(sql, [*params, clamped_limit, clamped_offset]).fetchall()
            tag_map = self._tags_for_entry_ids(con, [int(r["id"]) for r in rows])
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
                "tags": tag_map.get(int(r["id"]), []),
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
        """Search asset entries using hybrid RRF (tsvector + pgvector cosine)."""
        clean_query = query.strip()
        if not clean_query:
            raise ValueError("query must not be empty")
        clamped_limit = max(1, min(int(limit), 30))
        cand_limit = max(clamped_limit * 4, 30)

        filter_clauses: list[str] = []
        filter_params: list[Any] = []
        if collection and collection.strip():
            filter_clauses.append(" AND collection = %s")
            filter_params.append(collection.strip().lower())
        if kind and kind.strip():
            filter_clauses.append(" AND kind = %s")
            filter_params.append(kind.strip().lower())
        raw_tag = tag.strip() if tag else ""
        has_tag_filter = bool(raw_tag)
        norm_tag = normalize_tag(raw_tag) if has_tag_filter else ""
        if has_tag_filter and not norm_tag:
            filter_clauses.append(" AND FALSE")
        elif norm_tag:
            filter_clauses.append(
                " AND EXISTS (SELECT 1 FROM asset_tag t WHERE t.entry_id = asset_entry.id AND t.tag = %s)"
            )
            filter_params.append(norm_tag)
        vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="asset_entry")
        if vis_sql:
            filter_clauses.append(vis_sql)
            filter_params.extend(vis_params)
        filter_sql = "".join(filter_clauses)

        with self._connect() as con:
            raw_lex = con.execute(
                f"""
                SELECT id, uid, collection, kind, owner_id, visibility, title, description, ts,
                       ts_rank_cd(tsv, plainto_tsquery('simple', %s)) AS lex_rank
                FROM asset_entry
                WHERE tsv @@ plainto_tsquery('simple', %s){filter_sql}
                ORDER BY lex_rank DESC, ts DESC, id DESC
                LIMIT %s
                """,
                [clean_query, clean_query, *filter_params, cand_limit],
            ).fetchall()
            lex_rows = [
                {
                    "id": int(r["id"]),
                    "uid": r["uid"],
                    "collection": r["collection"],
                    "kind": r["kind"],
                    "owner_id": r["owner_id"],
                    "visibility": r["visibility"],
                    "title": r["title"],
                    "description": r["description"],
                    "ts": r["ts"],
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
                        SELECT id, uid, collection, kind, owner_id, visibility, title, description, ts,
                               1.0 - (embedding <=> %s::vector) AS similarity
                        FROM asset_entry
                        WHERE embedding IS NOT NULL AND embedding_model = %s{filter_sql}
                        ORDER BY embedding <=> %s::vector ASC, ts DESC
                        LIMIT %s
                        """,
                        [q_vec, self.embedder.model_name, *filter_params, q_vec, cand_limit],
                    ).fetchall()
                    vec_rows = [
                        {
                            "id": int(r["id"]),
                            "uid": r["uid"],
                            "collection": r["collection"],
                            "kind": r["kind"],
                            "owner_id": r["owner_id"],
                            "visibility": r["visibility"],
                            "title": r["title"],
                            "description": r["description"],
                            "ts": r["ts"],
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

            if results:
                tag_map = self._tags_for_entry_ids(con, [int(r["id"]) for r in results])
                for r in results:
                    eid = int(r.pop("id"))
                    r["tags"] = tag_map.get(eid, [])

        response: dict[str, Any] = {"query": clean_query, "count": len(results), "results": results}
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
        """Return full metadata, tags, and attached media descriptors for an asset entry."""
        with self._connect() as con:
            entry = self._resolve_uid_row(con, uid, principal_id=principal_id, is_admin=is_admin)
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

        return {
            "uid": entry["uid"],
            "collection": entry["collection"],
            "kind": entry["kind"],
            "owner_id": entry["owner_id"],
            "visibility": entry["visibility"],
            "title": entry["title"],
            "description": entry["description"],
            "ts": entry["ts"],
            "created_at": entry["created_at"],
            "tags": [r["tag"] for r in tag_rows],
            "media": media_rows,
        }

    def get_summaries_by_uids(
        self,
        uids: list[str],
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, dict[str, Any]]:
        """Return lightweight summaries with primary media metadata keyed by asset UID."""
        clean_uids = sorted({u.strip() for u in uids if u and u.strip()})
        if not clean_uids:
            return {}
        vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="e")
        with self._connect() as con:
            rows = con.execute(
                f"""
                SELECT e.uid, e.collection, e.title, e.kind, e.owner_id, e.visibility, e.ts,
                       (SELECT COUNT(*) FROM asset_media m WHERE m.entry_id = e.id) AS media_count,
                       pm.id AS primary_media_id,
                       pm.mime_type AS primary_mime_type,
                       pm.rel_path AS primary_rel_path
                FROM asset_entry e
                LEFT JOIN LATERAL (
                    SELECT id, mime_type, rel_path
                    FROM asset_media
                    WHERE entry_id = e.id
                    ORDER BY id ASC
                    LIMIT 1
                ) pm ON true
                WHERE e.uid = ANY(%s){vis_sql}
                """,
                [clean_uids, *vis_params],
            ).fetchall()

        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            out[r["uid"]] = {
                "uid": r["uid"],
                "collection": r["collection"],
                "title": r["title"],
                "kind": r["kind"],
                "owner_id": r["owner_id"],
                "visibility": r["visibility"],
                "ts": r["ts"],
                "media_count": int(r["media_count"]),
                "primary_media_id": r["primary_media_id"],
                "primary_mime_type": r["primary_mime_type"],
                "primary_rel_path": r["primary_rel_path"],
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
        now = datetime.now(UTC).isoformat(timespec="seconds")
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
            if rtype == "asset":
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
            if rtype == "asset":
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

    def list_all_minimal(self) -> list[dict[str, Any]]:
        """Return minimal metadata (including tags) for all asset entries ordered chronologically."""
        with self._connect() as con:
            rows = con.execute(
                """
                SELECT id, uid, collection, title, description, kind, owner_id, visibility, ts
                FROM asset_entry
                ORDER BY ts ASC, id ASC
                """
            ).fetchall()
            tags_map = self._tags_for_entry_ids(con, [int(r["id"]) for r in rows])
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
                "tags": tags_map.get(int(r["id"]), []),
            }
            for r in rows
        ]

    def tag_counts(
        self,
        *,
        owner_id: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, int]:
        """Return tag usage counts across asset_tag rows (scoped by owner_id or visibility)."""
        eff_owner = (owner_id or "").strip()
        with self._connect() as con:
            if eff_owner:
                rows = con.execute(
                    """
                    SELECT t.tag, COUNT(*) AS cnt
                    FROM asset_tag t
                    JOIN asset_entry e ON e.id = t.entry_id
                    WHERE e.owner_id = %s
                    GROUP BY t.tag
                    ORDER BY cnt DESC, t.tag ASC
                    """,
                    (eff_owner,),
                ).fetchall()
            else:
                vis_sql, vis_params = self._visibility_sql(principal_id, is_admin, alias="e")
                if vis_sql:
                    rows = con.execute(
                        f"""
                        SELECT t.tag, COUNT(*) AS cnt
                        FROM asset_tag t
                        JOIN asset_entry e ON e.id = t.entry_id
                        WHERE 1=1{vis_sql}
                        GROUP BY t.tag
                        ORDER BY cnt DESC, t.tag ASC
                        """,
                        vis_params,
                    ).fetchall()
                else:
                    rows = con.execute(
                        "SELECT tag, COUNT(*) AS cnt FROM asset_tag GROUP BY tag ORDER BY cnt DESC, tag ASC"
                    ).fetchall()
        return {r["tag"]: int(r["cnt"]) for r in rows}

    def rename_tag(self, old_tag: str, new_tag: str, *, owner_id: str | None = None) -> int:
        """Rewrite asset_tag rows from normalized old_tag to normalized new_tag (optionally scoped by owner_id)."""
        old = normalize_tag(old_tag)
        new = normalize_tag(new_tag)
        if not old or not new:
            raise ValueError("old_tag and new_tag must not be empty")
        if old == new:
            return 0
        eff_owner = (owner_id or "").strip()

        with self._connect() as con:
            if eff_owner:
                affected_rows = con.execute(
                    """
                    WITH affected AS (
                        SELECT DISTINCT t.entry_id
                        FROM asset_tag t
                        JOIN asset_entry e ON e.id = t.entry_id
                        WHERE t.tag = %s AND e.owner_id = %s
                    ),
                    ins AS (
                        INSERT INTO asset_tag (entry_id, tag)
                        SELECT entry_id, %s FROM affected
                        ON CONFLICT DO NOTHING
                    ),
                    del AS (
                        DELETE FROM asset_tag
                        WHERE tag = %s AND entry_id IN (SELECT entry_id FROM affected)
                    )
                    SELECT entry_id FROM affected
                    """,
                    (old, eff_owner, new, old),
                ).fetchall()
            else:
                affected_rows = con.execute(
                    """
                    WITH affected AS (
                        SELECT DISTINCT entry_id FROM asset_tag WHERE tag = %s
                    ),
                    ins AS (
                        INSERT INTO asset_tag (entry_id, tag)
                        SELECT entry_id, %s FROM affected
                        ON CONFLICT DO NOTHING
                    ),
                    del AS (
                        DELETE FROM asset_tag WHERE tag = %s
                    )
                    SELECT entry_id FROM affected
                    """,
                    (old, new, old),
                ).fetchall()
            affected_ids = [int(r["entry_id"]) for r in affected_rows]
            if affected_ids:
                con.execute(
                    """
                    UPDATE asset_entry e
                    SET tags_text = coalesce((
                            SELECT string_agg(t.tag, ' ' ORDER BY t.tag ASC)
                            FROM asset_tag t
                            WHERE t.entry_id = e.id
                        ), ''),
                        embedding = NULL,
                        embedding_model = NULL
                    WHERE e.id = ANY(%s)
                    """,
                    (affected_ids,),
                )
            con.commit()
        return len(affected_ids)

    def delete_tag(self, tag: str, *, owner_id: str | None = None) -> int:
        """Remove a tag from asset_tag rows (optionally scoped by owner_id) and refresh tags_text."""
        clean_tag = normalize_tag(tag)
        if not clean_tag:
            raise ValueError("tag must not be empty")
        eff_owner = (owner_id or "").strip()
        with self._connect() as con:
            if eff_owner:
                affected_rows = con.execute(
                    """
                    DELETE FROM asset_tag
                    WHERE tag = %s AND entry_id IN (SELECT id FROM asset_entry WHERE owner_id = %s)
                    RETURNING entry_id
                    """,
                    (clean_tag, eff_owner),
                ).fetchall()
            else:
                affected_rows = con.execute(
                    "DELETE FROM asset_tag WHERE tag = %s RETURNING entry_id",
                    (clean_tag,),
                ).fetchall()
            affected_ids = list({int(r["entry_id"]) for r in affected_rows})
            if affected_ids:
                con.execute(
                    """
                    UPDATE asset_entry e
                    SET tags_text = coalesce((
                            SELECT string_agg(t.tag, ' ' ORDER BY t.tag ASC)
                            FROM asset_tag t
                            WHERE t.entry_id = e.id
                        ), ''),
                        embedding = NULL,
                        embedding_model = NULL
                    WHERE e.id = ANY(%s)
                    """,
                    (affected_ids,),
                )
            con.commit()
        return len(affected_ids)

    def normalize_timestamps(self, *, dry_run: bool = False) -> dict[str, int]:
        """Normalize legacy asset_entry.ts values to UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)."""
        with self._connect() as con:
            rows = con.execute("SELECT id, ts FROM asset_entry").fetchall()
            updates: list[tuple[str, int]] = []
            for r in rows:
                raw = str(r["ts"])
                norm = normalize_ts_utc(raw)
                if norm != raw:
                    updates.append((norm, int(r["id"])))
            if dry_run or not updates:
                return {"scanned": len(rows), "updated": 0, "pending": len(updates)}
            with con.cursor() as cur:
                cur.executemany("UPDATE asset_entry SET ts = %s WHERE id = %s", updates)
            con.commit()
            return {"scanned": len(rows), "updated": len(updates), "pending": 0}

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
                WHERE m.id = %s
                """,
                (int(media_id),),
            ).fetchone()
            if row is not None:
                self._ensure_read_access(con, row, principal_id, is_admin)

        if row is None:
            raise ValueError(f"Media id {media_id} not found")

        visibility = str(row["visibility"])
        if public_only and visibility != "public":
            raise PermissionError(
                f"Asset visibility is '{visibility}' (must be 'public') and is blocked for public export"
            )

        self.resolve_safe_path(row["rel_path"])

        effective_ttl = (
            max(30, min(int(ttl), self.max_signed_url_ttl))
            if ttl is not None
            else min(self.signed_url_ttl, self.max_signed_url_ttl)
        )
        expires_at = int(time.time()) + effective_ttl
        scope = _compute_token_scope(
            visibility=visibility,
            principal_id=principal_id,
            is_admin=is_admin,
        )
        token = _sign_media_token(self._signing_key, int(row["id"]), expires_at, scope=scope)

        return {
            "token": token,
            "media_id": row["id"],
            "entry_uid": row["uid"],
            "collection": row["collection"],
            "visibility": visibility,
            "mime_type": row["mime_type"],
            "sha256": row["sha256"],
            "expires_at": expires_at,
        }

    def verify_signed_token(self, token: str) -> tuple[Path, str]:
        """Validate an HMAC-SHA256 token, re-check current access, and return (abs_path, mime_type)."""
        media_id, _expires_at, scope = _parse_signed_token(self._signing_key, token)

        with self._connect() as con:
            row = con.execute(
                """
                SELECT m.rel_path, m.mime_type, e.uid, e.owner_id, e.visibility, e.collection
                FROM asset_media m
                JOIN asset_entry e ON e.id = m.entry_id
                WHERE m.id = %s
                """,
                (media_id,),
            ).fetchone()
            if row is None:
                raise ValueError("Media record no longer exists")
            grants = (
                self._grants_for_resource(con, "asset", str(row["uid"]))
                if scope is not None and scope.startswith("p:")
                else {}
            )

        _check_token_scope_access(
            scope=scope,
            owner_id=str(row["owner_id"]),
            visibility=str(row["visibility"]),
            grants=grants,
        )

        abs_path = self.resolve_safe_path(row["rel_path"])
        if not abs_path.is_file():
            raise ValueError("Media file missing on disk")
        return abs_path, row["mime_type"]

    def verify_files(self) -> dict[str, Any]:
        """Verify SHA-256 integrity of every cataloged media file and check referential integrity."""
        with self._connect() as con:
            rows = con.execute("SELECT id, entry_id, rel_path, sha256 FROM asset_media").fetchall()
            orphan_media_rows = [
                int(r["id"])
                for r in con.execute(
                    """
                    SELECT m.id FROM asset_media m
                    LEFT JOIN asset_entry e ON e.id = m.entry_id
                    WHERE e.id IS NULL
                    """
                ).fetchall()
            ]
            orphan_tag_row = con.execute(
                """
                SELECT COUNT(*) AS c FROM asset_tag t
                LEFT JOIN asset_entry e ON e.id = t.entry_id
                WHERE e.id IS NULL
                """
            ).fetchone()
            orphan_tag_rows = int(orphan_tag_row["c"]) if orphan_tag_row is not None else 0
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
            "orphaned_media_rows": orphan_media_rows,
            "orphaned_tag_rows": orphan_tag_rows,
            "ok": not missing and not mismatched and not orphan_media_rows and orphan_tag_rows == 0,
        }

    def import_entries(self, entries: list[dict[str, Any]]) -> dict[str, int]:
        """Idempotently import asset entries, media, and tags (for SQLite -> PostgreSQL migration)."""
        inserted_entries = 0
        skipped_entries = 0
        inserted_media = 0
        deduplicated_media = 0
        with self._connect() as con:
            for e in entries:
                clean_tags, _ = normalize_tags(e.get("tags", []), max_tags=32)
                tags_text = " ".join(clean_tags)
                media_list = e.get("media", []) or []
                raw_kind = str(e.get("kind") or "").strip().lower()
                if raw_kind in ASSET_KINDS and raw_kind != "other":
                    entry_kind = raw_kind
                elif media_list:
                    entry_kind = classify_asset_kind(
                        media_list[0].get("mime_type"), media_list[0].get("rel_path")
                    )
                else:
                    entry_kind = raw_kind if raw_kind in ASSET_KINDS else "other"

                owner_id = str(e.get("owner_id") or DEFAULT_OWNER_ID).strip() or DEFAULT_OWNER_ID
                visibility = normalize_visibility(e.get("visibility"), default="private")
                cur = con.execute(
                    """
                    INSERT INTO asset_entry (
                        uid, collection, kind, title, description, tags_text, owner_id, visibility, ts, created_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (uid) DO NOTHING
                    RETURNING id
                    """,
                    (
                        e["uid"],
                        e["collection"].strip().lower(),
                        entry_kind,
                        e["title"],
                        e.get("description", ""),
                        tags_text,
                        owner_id,
                        visibility,
                        e["ts"],
                        e["created_at"],
                    ),
                )
                row = cur.fetchone()
                if row is None:
                    existing = con.execute(
                        "SELECT id FROM asset_entry WHERE uid = %s", (e["uid"],)
                    ).fetchone()
                    assert existing is not None
                    entry_id = existing["id"]
                    skipped_entries += 1
                else:
                    entry_id = row["id"]
                    inserted_entries += 1

                for m in media_list:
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
                        inserted_media += int(mcur.rowcount)
                    else:
                        deduplicated_media += 1

                for tag in clean_tags:
                    con.execute(
                        "INSERT INTO asset_tag (entry_id, tag) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (entry_id, tag),
                    )
            con.commit()
        return {
            "inserted_entries": inserted_entries,
            "skipped_entries": skipped_entries,
            "inserted_media": inserted_media,
            "deduplicated_media": deduplicated_media,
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
        return int(row["c"]) if row is not None else 0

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
                for row, vec in zip(chunk, vectors, strict=True):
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
        """Return total, embedded (for active model), and pending asset entry counts."""
        with self._connect() as con:
            if self.embedder is None:
                row = con.execute(
                    """
                    SELECT COUNT(*) AS total,
                           COUNT(embedding) AS embedded,
                           COUNT(*) FILTER (WHERE embedding IS NULL) AS pending
                    FROM asset_entry
                    """
                ).fetchone()
            else:
                row = con.execute(
                    """
                    SELECT COUNT(*) AS total,
                           COUNT(*) FILTER (WHERE embedding IS NOT NULL AND embedding_model = %s) AS embedded,
                           COUNT(*) FILTER (WHERE embedding IS NULL OR embedding_model IS DISTINCT FROM %s) AS pending
                    FROM asset_entry
                    """,
                    (self.embedder.model_name, self.embedder.model_name),
                ).fetchone()
        return {
            "total": int(row["total"]) if row is not None else 0,
            "embedded": int(row["embedded"]) if row is not None else 0,
            "pending": int(row["pending"]) if row is not None else 0,
            "embedding_model": self.embedder.model_name if self.embedder is not None else None,
        }

    def export_snapshot(self) -> list[dict[str, Any]]:
        """Export all asset entries, kind, media, and tags inside a REPEATABLE READ transaction."""
        with pg_repeatable_read_conn(self.database_url, pool=self.pool) as con:
            entries = con.execute(
                "SELECT id, uid, collection, kind, owner_id, visibility, title, description, ts, created_at FROM asset_entry ORDER BY ts ASC, id ASC"
            ).fetchall()
            media_rows = con.execute(
                "SELECT entry_id, role, label, rel_path, mime_type, sha256, size_bytes FROM asset_media ORDER BY id ASC"
            ).fetchall()
            tag_rows = con.execute(
                "SELECT entry_id, tag FROM asset_tag ORDER BY tag ASC"
            ).fetchall()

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
            if not dry_run and src != dst:
                con.execute(
                    "SELECT id FROM asset_entry WHERE owner_id = %s FOR UPDATE",
                    (src,),
                )
            row = con.execute(
                "SELECT COUNT(*) AS c FROM asset_entry WHERE owner_id = %s",
                (src,),
            ).fetchone()
            matched = int(row["c"]) if row is not None else 0
            if dry_run or src == dst or matched == 0:
                return {"matched": matched, "updated": 0}
            cur = con.execute(
                "UPDATE asset_entry SET owner_id = %s WHERE owner_id = %s",
                (dst, src),
            )
            con.commit()
            return {"matched": matched, "updated": int(cur.rowcount)}

    def health_ping(self) -> bool:
        """Lightweight PostgreSQL connectivity check suitable for /healthz."""
        try:
            with self._connect(register_pgvector=False) as con:
                row = con.execute("SELECT 1 AS ok").fetchone()
            return bool(row and row["ok"] == 1)
        except Exception as exc:
            logger.warning("PostgreSQL asset store health ping failed: %s", exc)
            return False

    def integrity_check(self) -> bool:
        """Verify PostgreSQL connectivity and pgvector extension presence."""
        try:
            with self._connect(register_pgvector=False) as con:
                row = con.execute("SELECT 1 AS ok").fetchone()
                ext = con.execute(
                    "SELECT 1 AS ok FROM pg_extension WHERE extname = 'vector'"
                ).fetchone()
            return bool(row and row["ok"] == 1 and ext and ext["ok"] == 1)
        except Exception as exc:
            logger.warning("PostgreSQL asset store integrity check failed: %s", exc)
            return False
