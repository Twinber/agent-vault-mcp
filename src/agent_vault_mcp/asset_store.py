"""SQLite FTS5 multimedia asset catalog and HMAC-signed file delivery."""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import mimetypes
import os
import re
import sqlite3
import tempfile
import time
from collections.abc import Iterable
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .db_pool import sqlite_conn
from .memory_store import _sanitize_fts_query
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

DEFAULT_MAX_SIGNED_URL_TTL = 3600
_GENERIC_ASSET_PATH_ERROR = "Asset path is invalid or inaccessible"

ASSET_SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_entry (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    uid         TEXT UNIQUE NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'other',
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    owner_id    TEXT NOT NULL DEFAULT 'default',
    visibility  TEXT NOT NULL DEFAULT 'private',
    ts          TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_asset_ts ON asset_entry(ts);
CREATE INDEX IF NOT EXISTS idx_asset_ts_id ON asset_entry(ts DESC, id DESC);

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
CREATE INDEX IF NOT EXISTS idx_asset_media_rel_path ON asset_media(rel_path);

CREATE TABLE IF NOT EXISTS asset_tag (
    entry_id INTEGER NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
    tag      TEXT NOT NULL,
    PRIMARY KEY (entry_id, tag)
);

CREATE INDEX IF NOT EXISTS idx_asset_tag_tag ON asset_tag(tag);

CREATE VIRTUAL TABLE IF NOT EXISTS asset_fts USING fts5(
    title,
    description,
    content='asset_entry',
    content_rowid='id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS asset_ai AFTER INSERT ON asset_entry BEGIN
    INSERT INTO asset_fts(rowid, title, description)
    VALUES (new.id, new.title, new.description);
END;

CREATE TRIGGER IF NOT EXISTS asset_ad AFTER DELETE ON asset_entry BEGIN
    INSERT INTO asset_fts(asset_fts, rowid, title, description)
    VALUES('delete', old.id, old.title, old.description);
END;

CREATE TRIGGER IF NOT EXISTS asset_au AFTER UPDATE OF title, description ON asset_entry BEGIN
    INSERT INTO asset_fts(asset_fts, rowid, title, description)
    VALUES('delete', old.id, old.title, old.description);
    INSERT INTO asset_fts(rowid, title, description)
    VALUES (new.id, new.title, new.description);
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


def _escape_like_prefix(prefix: str) -> str:
    escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"{escaped}%"


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _is_within_owner_dir(
    abs_path: Path,
    assets_root: Path,
    safe_owner: str,
) -> bool:
    expected_dir = (assets_root / safe_owner).resolve()
    return abs_path != expected_dir and abs_path.is_relative_to(expected_dir)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_save_upload(
    assets_root: Path,
    filename: str,
    data: bytes,
    mime_type: str | None = None,
    *,
    owner_id: str = DEFAULT_OWNER_ID,
) -> dict[str, Any]:
    """Atomically persist uploaded bytes under assets_root/<owner_id>/<filename>."""
    safe_owner = _sanitize_segment(owner_id, DEFAULT_OWNER_ID)
    safe_name = _sanitize_segment(Path(filename).name, "upload.bin")
    dest_dir = assets_root / safe_owner
    dest_dir.mkdir(parents=True, exist_ok=True)

    digest = hashlib.sha256(data).hexdigest()
    stem = Path(safe_name).stem
    suffix = Path(safe_name).suffix

    fd, raw_tmp = tempfile.mkstemp(dir=dest_dir, prefix=".upload-", suffix=".tmp")
    tmp_path = Path(raw_tmp)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()

        deduplicated = False
        created = False
        dest = dest_dir / safe_name

        candidates: list[Path] = [
            dest_dir / safe_name,
            dest_dir / f"{stem}_{digest[:8]}{suffix}",
            dest_dir / f"{stem}_{digest[:16]}{suffix}",
        ]
        attempt = 0
        while True:
            if attempt < len(candidates):
                candidate = candidates[attempt]
            else:
                candidate = dest_dir / f"{stem}_{digest[:16]}_{attempt - len(candidates) + 1}{suffix}"
            attempt += 1

            if candidate.exists():
                try:
                    if candidate.is_file() and _sha256_file(candidate) == digest:
                        dest = candidate
                        deduplicated = True
                        created = False
                        break
                except OSError:
                    pass
                continue

            try:
                os.link(tmp_path, candidate)
                dest = candidate
                created = True
                deduplicated = False
                break
            except FileExistsError:
                continue
            except OSError:
                try:
                    fd = os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                except FileExistsError:
                    continue
                with os.fdopen(fd, "wb") as out_fh:
                    out_fh.write(data)
                    out_fh.flush()
                    os.fsync(out_fh.fileno())
                tmp_path.unlink(missing_ok=True)
                dest = candidate
                created = True
                deduplicated = False
                break
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass

    rel_path = dest.relative_to(assets_root).as_posix()
    guessed_mime = mime_type or mimetypes.guess_type(dest.name)[0] or "application/octet-stream"
    return {
        "owner_id": safe_owner,
        "rel_path": rel_path,
        "mime_type": guessed_mime,
        "sha256": digest,
        "size_bytes": len(data),
        "deduplicated": deduplicated,
        "created": created,
    }


def _dedupe_media_items(items: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Deduplicate validated media items by canonical rel_path."""
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    deduped = 0
    for item in items:
        rp = str(item["rel_path"])
        if rp in seen:
            deduped += 1
            continue
        seen.add(rp)
        out.append(item)
    return out, deduped


def _sign_media_token(
    signing_key: bytes,
    media_id: int,
    expires_at: int,
    *,
    scope: str | None = None,
) -> str:
    if scope:
        scope_b64 = _b64u_encode(scope.encode("utf-8"))
        payload = f"{media_id}.{expires_at}.{scope_b64}"
    else:
        payload = f"{media_id}.{expires_at}"
    sig = hmac.new(signing_key, payload.encode("utf-8"), hashlib.sha256).digest()
    return f"{payload}.{_b64u_encode(sig)}"


def _parse_signed_token(signing_key: bytes, token: str) -> tuple[int, int, str | None]:
    parts = token.strip().split(".")
    if len(parts) == 3:
        media_str, exp_str, sig_str = parts
        scope_b64: str | None = None
    elif len(parts) == 4:
        media_str, exp_str, scope_b64, sig_str = parts
    else:
        raise ValueError("Malformed signed token")
    try:
        media_id = int(media_str)
        expires_at = int(exp_str)
    except ValueError as exc:
        raise ValueError("Malformed token numbers") from exc

    payload = (
        f"{media_id}.{expires_at}.{scope_b64}"
        if scope_b64 is not None
        else f"{media_id}.{expires_at}"
    )
    expected_sig = hmac.new(signing_key, payload.encode("utf-8"), hashlib.sha256).digest()
    if not hmac.compare_digest(sig_str, _b64u_encode(expected_sig)):
        raise ValueError("Invalid token signature")

    if time.time() > expires_at:
        raise ValueError("Signed token has expired")

    scope: str | None = None
    if scope_b64 is not None:
        try:
            scope = _b64u_decode(scope_b64).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("Malformed token scope") from exc
    return media_id, expires_at, scope


def _compute_token_scope(
    *,
    visibility: str,
    principal_id: str | None,
    is_admin: bool,
) -> str | None:
    if visibility == "public":
        return "pub"
    if principal_id and not is_admin:
        return f"p:{principal_id}"
    return None


def _check_token_scope_access(
    *,
    scope: str | None,
    owner_id: str,
    visibility: str,
    grants: dict[str, str],
) -> None:
    if scope == "pub":
        if visibility != "public":
            raise ValueError("Signed URL access has been revoked")
        return
    if scope is not None and scope.startswith("p:"):
        bound_principal = scope[2:]
        if not can_read(owner_id, visibility, bound_principal, grants, is_admin=False):
            raise ValueError("Signed URL access has been revoked")
        return
    if scope is not None:
        raise ValueError("Malformed token scope")


class AssetStore:
    """Multimedia asset catalog with visibility-based access control and signed URLs."""

    def __init__(
        self,
        db_path: Path,
        assets_root: Path,
        signing_secret: str,
        signed_url_ttl: int = 300,
        max_signed_url_ttl: int = DEFAULT_MAX_SIGNED_URL_TTL,
    ) -> None:
        self.db_path = Path(db_path)
        self.assets_root = Path(assets_root).resolve()
        self.assets_root.mkdir(parents=True, exist_ok=True)
        self._signing_key = derive_subkey(signing_secret, "signed-url")
        self.max_signed_url_ttl = max(30, min(int(max_signed_url_ttl), DEFAULT_MAX_SIGNED_URL_TTL))
        self.signed_url_ttl = max(30, min(int(signed_url_ttl), self.max_signed_url_ttl))
        with self._connect() as con:
            con.executescript(ASSET_SCHEMA)
            self._migrate_schema(con)

    def _migrate_schema(self, con: sqlite3.Connection) -> None:
        """Apply idempotent v0.4.0/v0.6.x schema migrations and backfill asset kinds."""
        cols = {str(r["name"]) for r in con.execute("PRAGMA table_info(asset_entry)").fetchall()}
        if "kind" not in cols:
            con.execute("ALTER TABLE asset_entry ADD COLUMN kind TEXT NOT NULL DEFAULT 'other'")
        if "owner_id" not in cols:
            con.execute("ALTER TABLE asset_entry ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'default'")
        if "visibility" not in cols:
            con.execute("ALTER TABLE asset_entry ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private'")
        if "collection" in cols:
            con.execute("DROP INDEX IF EXISTS idx_asset_collection")
            con.execute("DROP TRIGGER IF EXISTS asset_ai")
            con.execute("DROP TRIGGER IF EXISTS asset_ad")
            con.execute("DROP TRIGGER IF EXISTS asset_au")
            con.execute("DROP TABLE IF EXISTS asset_fts")
            con.execute("ALTER TABLE asset_entry DROP COLUMN collection")
            con.executescript(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS asset_fts USING fts5(
                    title,
                    description,
                    content='asset_entry',
                    content_rowid='id',
                    tokenize='unicode61'
                );
                CREATE TRIGGER IF NOT EXISTS asset_ai AFTER INSERT ON asset_entry BEGIN
                    INSERT INTO asset_fts(rowid, title, description)
                    VALUES (new.id, new.title, new.description);
                END;
                CREATE TRIGGER IF NOT EXISTS asset_ad AFTER DELETE ON asset_entry BEGIN
                    INSERT INTO asset_fts(asset_fts, rowid, title, description)
                    VALUES('delete', old.id, old.title, old.description);
                END;
                CREATE TRIGGER IF NOT EXISTS asset_au AFTER UPDATE OF title, description ON asset_entry BEGIN
                    INSERT INTO asset_fts(asset_fts, rowid, title, description)
                    VALUES('delete', old.id, old.title, old.description);
                    INSERT INTO asset_fts(rowid, title, description)
                    VALUES (new.id, new.title, new.description);
                END;
                INSERT INTO asset_fts(asset_fts) VALUES('rebuild');
                """
            )
        con.execute("CREATE INDEX IF NOT EXISTS idx_asset_kind ON asset_entry(kind)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_asset_owner ON asset_entry(owner_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_asset_visibility ON asset_entry(visibility)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_asset_ts_id ON asset_entry(ts DESC, id DESC)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_asset_media_rel_path ON asset_media(rel_path)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_asset_tag_tag ON asset_tag(tag)")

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
                    CREATE TRIGGER IF NOT EXISTS asset_au AFTER UPDATE OF title, description ON asset_entry BEGIN
                        INSERT INTO asset_fts(asset_fts, rowid, title, description)
                        VALUES('delete', old.id, old.title, old.description);
                        INSERT INTO asset_fts(rowid, title, description)
                        VALUES (new.id, new.title, new.description);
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

    def _connect(self) -> AbstractContextManager[sqlite3.Connection]:
        return sqlite_conn(self.db_path)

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
            raise PermissionError("Access denied to asset")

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
            f"SELECT e.* FROM asset_entry e WHERE e.uid LIKE ? ESCAPE '\\'{vis_sql} LIMIT 5",
            [_escape_like_prefix(clean), *vis_params],
        ).fetchall()
        if not matches:
            raise ValueError(f"Asset entry not found for uid '{clean}'")
        if len(matches) > 1:
            raise ValueError(f"Ambiguous uid prefix '{clean}'")
        return matches[0]

    def save_upload(
        self,
        filename: str,
        data: bytes,
        mime_type: str | None = None,
        *,
        owner_id: str = DEFAULT_OWNER_ID,
    ) -> dict[str, Any]:
        """Atomically persist uploaded bytes inside assets_root/<owner_id>/<filename>."""
        return _atomic_save_upload(
            self.assets_root,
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
        with self._connect() as con:
            row = con.execute(
                "SELECT 1 FROM asset_media WHERE rel_path = ? OR rel_path = ? LIMIT 1",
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
            if item.get("deduplicated") is True or item.get("created") is False:
                continue
            rel = str(item.get("rel_path", "")).strip()
            if rel:
                self.delete_file_if_unreferenced(rel)

    def register(
        self,
        title: str,
        media_items: list[dict[str, Any]],
        description: str = "",
        tags: list[str] | None = None,
        ts: str | None = None,
        kind: str | None = None,
        owner_id: str = DEFAULT_OWNER_ID,
        visibility: str = "private",
        *,
        is_admin: bool = False,
        cleanup_on_error: bool = False,
    ) -> dict[str, Any]:
        """Register an asset entry, verifying ownership boundaries and recomputing hashes from disk."""
        raw_items = list(media_items or [])
        try:
            clean_title = title.strip()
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
                    if not _is_within_owner_dir(
                        abs_path, self.assets_root, safe_owner
                    ) or not abs_path.is_file():
                        raise PermissionError(_GENERIC_ASSET_PATH_ERROR)
                else:
                    if not abs_path.is_file():
                        raise ValueError(f"Asset file does not exist: {rel_path}")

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

            now_utc = datetime.now(UTC)
            entry_ts = normalize_ts_utc(ts)
            created_at = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
            seed = f"{clean_owner}\n{clean_title}\n{validated_media[0]['sha256']}\n{created_at}"
            uid = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:10]

            with self._connect() as con:
                if not is_admin:
                    for m in validated_media:
                        foreign = con.execute(
                            """
                            SELECT 1
                            FROM asset_media m
                            JOIN asset_entry e ON e.id = m.entry_id
                            WHERE m.rel_path = ? AND e.owner_id != ?
                            LIMIT 1
                            """,
                            (m["rel_path"], clean_owner),
                        ).fetchone()
                        if foreign is not None:
                            raise PermissionError(_GENERIC_ASSET_PATH_ERROR)

                counter = 0
                while con.execute("SELECT 1 FROM asset_entry WHERE uid = ?", (uid,)).fetchone():
                    counter += 1
                    uid = hashlib.sha256(f"{seed}\n{counter}".encode()).hexdigest()[:10]

                cur = con.execute(
                    """
                    INSERT INTO asset_entry (
                        uid, kind, title, description, owner_id, visibility, ts, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        uid,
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
                inserted_media = 0
                for m in validated_media:
                    mcur = con.execute(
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
                    inserted_media += max(0, int(mcur.rowcount or 0))
                for clean_tag in clean_tags:
                    con.execute(
                        "INSERT OR IGNORE INTO asset_tag (entry_id, tag) VALUES (?, ?)",
                        (entry_id, clean_tag),
                    )
        except Exception:
            if cleanup_on_error:
                self._cleanup_media_files(raw_items)
            raise

        return {
            "uid": uid,
            "kind": entry_kind,
            "owner_id": clean_owner,
            "visibility": clean_visibility,
            "title": clean_title,
            "ts": entry_ts,
            "media_count": inserted_media,
            "deduplicated_media": deduplicated_media,
            "tags": clean_tags,
        }

    def list_entries(
        self,
        tag: str | None = None,
        kind: str | None = None,
        limit: int = 20,
        offset: int = 0,
        principal_id: str | None = None,
        is_admin: bool = False,
        *,
        include_facets: bool = True,
    ) -> dict[str, Any]:
        """List asset entries filtered optionally by kind or tag."""
        clamped_limit = max(1, min(int(limit), 100))
        clamped_offset = max(0, int(offset))

        vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="e")
        base_where = f"WHERE 1=1{vis_sql}"

        where_clauses: list[str] = ["1=1"]
        params: list[Any] = []
        join_tag = ""

        if kind and kind.strip():
            where_clauses.append("e.kind = ?")
            params.append(kind.strip().lower())
        if tag and tag.strip():
            clean_tag = normalize_tag(tag)
            if clean_tag:
                join_tag = "JOIN asset_tag t ON t.entry_id = e.id"
                where_clauses.append("t.tag = ?")
                params.append(clean_tag)
            else:
                where_clauses.append("1 = 0")
        if vis_sql:
            where_clauses.append(vis_sql.removeprefix(" AND "))
            params.extend(vis_params)

        where_sql = f"WHERE {' AND '.join(where_clauses)}"
        count_sql = f"SELECT COUNT(DISTINCT e.id) FROM asset_entry e {join_tag} {where_sql}"
        sql = f"""
            SELECT e.id, e.uid, e.kind, e.title, e.ts, e.owner_id, e.visibility,
                   (SELECT COUNT(*) FROM asset_media m WHERE m.entry_id = e.id) AS media_count
            FROM asset_entry e
            {join_tag}
            {where_sql}
            ORDER BY e.ts DESC, e.id DESC
            LIMIT ? OFFSET ?
        """
        query_params = [*params, clamped_limit, clamped_offset]

        with self._connect() as con:
            if include_facets:
                kind_rows = con.execute(
                    f"SELECT e.kind, COUNT(*) AS cnt FROM asset_entry e {base_where} GROUP BY e.kind ORDER BY cnt DESC, e.kind ASC",
                    vis_params,
                ).fetchall()
                kinds_dict = {str(r["kind"]): int(r["cnt"]) for r in kind_rows}
                tag_rows = con.execute(
                    f"""
                    SELECT t.tag, COUNT(*) AS cnt
                    FROM asset_tag t
                    JOIN asset_entry e ON e.id = t.entry_id
                    {base_where}
                    GROUP BY t.tag
                    ORDER BY cnt DESC, t.tag ASC
                    LIMIT 30
                    """,
                    vis_params,
                ).fetchall()
                top_tags = [{"tag": str(r["tag"]), "count": int(r["cnt"])} for r in tag_rows]
            else:
                kinds_dict = {}
                top_tags = []

            total = int(con.execute(count_sql, params).fetchone()[0])
            rows = con.execute(sql, query_params).fetchall()
            tags_map = self._fetch_tags_map(con, [int(r["id"]) for r in rows])

        entries = [
            {
                "uid": r["uid"],
                "kind": r["kind"],
                "owner_id": r["owner_id"],
                "visibility": r["visibility"],
                "title": r["title"],
                "ts": r["ts"],
                "media_count": int(r["media_count"]),
                "tags": tags_map.get(int(r["id"]), []),
                "matched_by": ["lexical"],
            }
            for r in rows
        ]
        return {
            "total": total,
            "count": len(entries),
            "limit": clamped_limit,
            "offset": clamped_offset,
            "kinds": kinds_dict,
            "top_tags": top_tags,
            "entries": entries,
        }

    def search(
        self,
        query: str,
        kind: str | None = None,
        tag: str | None = None,
        limit: int = 10,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Search asset entries by title or description using FTS5."""
        fts_expr = _sanitize_fts_query(query)
        if not fts_expr:
            raise ValueError("query must contain searchable terms")
        clamped_limit = max(1, min(int(limit), 30))

        join_tag = ""
        params: list[Any] = [fts_expr]
        filters = ""
        if kind and kind.strip():
            filters += " AND e.kind = ?"
            params.append(kind.strip().lower())
        if tag and tag.strip():
            clean_tag = normalize_tag(tag)
            if clean_tag:
                join_tag = "JOIN asset_tag t ON t.entry_id = e.id"
                filters += " AND t.tag = ?"
                params.append(clean_tag)
            else:
                filters += " AND 1 = 0"
        vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="e")
        filters += vis_sql
        params.extend(vis_params)
        params.append(clamped_limit)

        sql = f"""
            SELECT e.id, e.uid, e.kind, e.owner_id, e.visibility, e.title, e.description, e.ts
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
                "kind": r["kind"],
                "owner_id": r["owner_id"],
                "visibility": r["visibility"],
                "title": r["title"],
                "description": r["description"],
                "ts": r["ts"],
                "tags": tags_map.get(int(r["id"]), []),
                "matched_by": ["lexical"],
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

        return {
            "uid": entry["uid"],
            "kind": entry["kind"],
            "owner_id": entry["owner_id"],
            "visibility": entry["visibility"],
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
                    SELECT e.uid, e.title, e.kind, e.owner_id, e.visibility, e.ts,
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
                        "title": str(r["title"]),
                        "kind": str(r["kind"]),
                        "owner_id": str(r["owner_id"]),
                        "visibility": str(r["visibility"]),
                        "ts": str(r["ts"]),
                        "media_count": int(r["media_count"]),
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
        """Return minimal metadata (including tags) for all asset entries ordered chronologically."""
        with self._connect() as con:
            rows = con.execute(
                "SELECT id, uid, title, description, kind, owner_id, visibility, ts FROM asset_entry ORDER BY ts ASC, id ASC"
            ).fetchall()
            tags_map = self._fetch_tags_map(con, [int(r["id"]) for r in rows])
        return [
            {
                "uid": str(r["uid"]),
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
                    WHERE e.owner_id = ?
                    GROUP BY t.tag
                    ORDER BY cnt DESC, t.tag ASC
                    """,
                    (eff_owner,),
                ).fetchall()
            else:
                vis_sql, vis_params = self._visibility_sql_clause(principal_id, is_admin, alias="e")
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
        return {str(r["tag"]): int(r["cnt"]) for r in rows}

    def rename_tag(self, old_tag: str, new_tag: str, *, owner_id: str | None = None) -> int:
        """Rewrite asset_tag rows from old_tag to new_tag avoiding PK conflicts (optionally scoped by owner_id)."""
        old = normalize_tag(old_tag)
        new = normalize_tag(new_tag)
        if not old or not new:
            raise ValueError("old_tag and new_tag must not be empty")
        if old == new:
            return 0
        eff_owner = (owner_id or "").strip()
        with self._connect() as con:
            if eff_owner:
                affected = int(
                    con.execute(
                        """
                        SELECT COUNT(*)
                        FROM asset_tag t
                        JOIN asset_entry e ON e.id = t.entry_id
                        WHERE t.tag = ? AND e.owner_id = ?
                        """,
                        (old, eff_owner),
                    ).fetchone()[0]
                )
                if affected > 0:
                    con.execute(
                        """
                        INSERT OR IGNORE INTO asset_tag (entry_id, tag)
                        SELECT t.entry_id, ?
                        FROM asset_tag t
                        JOIN asset_entry e ON e.id = t.entry_id
                        WHERE t.tag = ? AND e.owner_id = ?
                        """,
                        (new, old, eff_owner),
                    )
                    con.execute(
                        """
                        DELETE FROM asset_tag
                        WHERE tag = ? AND entry_id IN (SELECT id FROM asset_entry WHERE owner_id = ?)
                        """,
                        (old, eff_owner),
                    )
                return affected
            affected = int(
                con.execute("SELECT COUNT(*) FROM asset_tag WHERE tag = ?", (old,)).fetchone()[0]
            )
            con.execute(
                "INSERT OR IGNORE INTO asset_tag (entry_id, tag) SELECT entry_id, ? FROM asset_tag WHERE tag = ?",
                (new, old),
            )
            con.execute("DELETE FROM asset_tag WHERE tag = ?", (old,))
        return affected

    def delete_tag(self, tag: str, *, owner_id: str | None = None) -> int:
        """Remove a tag from asset_tag rows (optionally scoped by owner_id)."""
        clean_tag = normalize_tag(tag)
        if not clean_tag:
            raise ValueError("tag must not be empty")
        eff_owner = (owner_id or "").strip()
        with self._connect() as con:
            if eff_owner:
                cur = con.execute(
                    """
                    DELETE FROM asset_tag
                    WHERE tag = ? AND entry_id IN (SELECT id FROM asset_entry WHERE owner_id = ?)
                    """,
                    (clean_tag, eff_owner),
                )
                return int(cur.rowcount)
            cur = con.execute("DELETE FROM asset_tag WHERE tag = ?", (clean_tag,))
            return int(cur.rowcount)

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
            con.executemany("UPDATE asset_entry SET ts = ? WHERE id = ?", updates)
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
                SELECT m.id, m.rel_path, m.mime_type, m.sha256, e.uid, e.owner_id, e.visibility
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
                SELECT m.rel_path, m.mime_type, e.uid, e.owner_id, e.visibility
                FROM asset_media m
                JOIN asset_entry e ON e.id = m.entry_id
                WHERE m.id = ?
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
            orphan_tag_rows = int(
                con.execute(
                    """
                    SELECT COUNT(*) FROM asset_tag t
                    LEFT JOIN asset_entry e ON e.id = t.entry_id
                    WHERE e.id IS NULL
                    """
                ).fetchone()[0]
            )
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
                con.execute("BEGIN IMMEDIATE")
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
        with self._connect() as src_con, sqlite_conn(dest_path) as dst_con:
            src_con.backup(dst_con)

    def health_ping(self) -> bool:
        """Lightweight database connectivity check suitable for /healthz."""
        try:
            with self._connect() as con:
                row = con.execute("SELECT 1").fetchone()
            return row is not None and row[0] == 1
        except Exception as exc:
            logger.warning("SQLite asset store health ping failed: %s", exc)
            return False

    def integrity_check(self) -> bool:
        """Verify SQLite database integrity."""
        try:
            with self._connect() as con:
                res = con.execute("PRAGMA integrity_check").fetchone()
            return res is not None and res[0] == "ok"
        except Exception as exc:
            logger.warning("SQLite asset store integrity check failed: %s", exc)
            return False
