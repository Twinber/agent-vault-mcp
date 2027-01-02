"""CLI entrypoint for serving, backing up, restoring, migrating, backfilling, and verifying Agent Vault MCP."""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import uvicorn

from .audit_log import configure_logging
from .auth_store import AuthStore
from .config import Settings
from .db_pool import pg_conn, pg_repeatable_read_conn, sqlite_conn
from .remote_cli import register_remote_parser
from .server import build_app, build_auth_store, build_stores

logger = logging.getLogger(__name__)

_AUTH_TABLES = (
    "principals",
    "api_tokens",
    "pairing_codes",
    "oauth_clients",
    "oauth_codes",
    "oauth_refresh_tokens",
    "oauth_device_codes",
)


class _HealthzAccessFilter(logging.Filter):
    """Drop repetitive 200 OK GET /healthz probe lines from uvicorn access logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        return not ('"GET /healthz' in msg and " 200" in msg)


def _install_healthz_log_filter() -> None:
    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _HealthzAccessFilter) for f in access_logger.filters):
        access_logger.addFilter(_HealthzAccessFilter())


def _safe_extract_tar(archive_path: Path, dest_root: Path) -> None:
    """Safely extract a tar.gz archive preventing path traversal, absolute paths, and symlink escapes."""
    dest_resolved = dest_root.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as tar:
        members = tar.getmembers()
        for member in members:
            if member.islnk() or member.issym() or member.isdev():
                raise ValueError(f"Refusing unsafe tar member type: {member.name!r}")
            target = (dest_resolved / member.name).resolve()
            if not target.is_relative_to(dest_resolved):
                raise ValueError(f"Refusing tar path traversal member: {member.name!r}")
        for member in members:
            if member.isfile():
                target = (dest_resolved / member.name).resolve()
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tar.extractfile(member)
                if src is not None:
                    with src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
            elif member.isdir():
                target = (dest_resolved / member.name).resolve()
                target.mkdir(parents=True, exist_ok=True)


def _export_pg_auth_and_asset_grants(database_url: str) -> dict[str, list[dict[str, Any]]]:
    """Export all auth tables and asset resource_grant rows inside REPEATABLE READ."""
    out: dict[str, list[dict[str, Any]]] = {}
    with pg_repeatable_read_conn(database_url) as con:
        for table in _AUTH_TABLES:
            rows = con.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
            out[table] = [dict(r) for r in rows]
        asset_grants = con.execute(
            """
            SELECT resource_type, resource_uid, grantee_principal_id, permission, created_at
            FROM resource_grant
            WHERE resource_type = 'asset'
            ORDER BY resource_uid ASC, grantee_principal_id ASC
            """
        ).fetchall()
        out["asset_resource_grants"] = [dict(r) for r in asset_grants]
    return out


def _import_pg_auth_tables(database_url: str, data: dict[str, list[dict[str, Any]]]) -> dict[str, int]:
    """Idempotently import auth tables (and asset grants) into PostgreSQL."""
    counts: dict[str, int] = {}
    conflict_keys: dict[str, str] = {
        "principals": "id",
        "api_tokens": "id",
        "pairing_codes": "id",
        "oauth_clients": "client_id",
        "oauth_codes": "code_hash",
        "oauth_refresh_tokens": "id",
        "oauth_device_codes": "device_code_hash",
    }
    with pg_conn(database_url, register_pgvector=False) as con:
        for table in _AUTH_TABLES:
            rows = data.get(table) or []
            if not rows:
                counts[table] = 0
                continue
            existing_cols = {
                r["column_name"]
                for r in con.execute(
                    "SELECT column_name FROM information_schema.columns WHERE table_name = %s AND table_schema = 'public'",
                    (table,),
                ).fetchall()
            }
            inserted = 0
            pk_col = conflict_keys[table]
            for row in rows:
                filtered = {k: v for k, v in row.items() if k in existing_cols}
                if not filtered:
                    continue
                cols = list(filtered.keys())
                cols_sql = ", ".join(cols)
                ph = ", ".join(["%s"] * len(cols))
                cur = con.execute(
                    f"INSERT INTO {table} ({cols_sql}) VALUES ({ph}) ON CONFLICT ({pk_col}) DO NOTHING",  # noqa: S608
                    tuple(filtered[c] for c in cols),
                )
                if cur.rowcount == 1:
                    inserted += 1
            counts[table] = inserted

        asset_grants = data.get("asset_resource_grants") or []
        grants_inserted = 0
        for g in asset_grants:
            cur = con.execute(
                """
                INSERT INTO resource_grant (resource_type, resource_uid, grantee_principal_id, permission, created_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (resource_type, resource_uid, grantee_principal_id) DO NOTHING
                """,
                (
                    str(g.get("resource_type") or "asset"),
                    str(g["resource_uid"]),
                    str(g["grantee_principal_id"]),
                    str(g.get("permission") or "read"),
                    str(g.get("created_at") or datetime.now(UTC).isoformat()),
                ),
            )
            if cur.rowcount == 1:
                grants_inserted += 1
        counts["asset_resource_grants"] = grants_inserted
    return counts


def _cmd_serve(_args: argparse.Namespace) -> int:
    log_level = os.environ.get("AGENT_VAULT_LOG_LEVEL", "INFO")
    log_json = os.environ.get("AGENT_VAULT_LOG_FORMAT", "").strip().lower() == "json"
    configure_logging(level=log_level, json_format=log_json)
    _install_healthz_log_filter()

    settings = Settings.from_env(require_token=True)
    app = build_app(settings)

    kwargs: dict[str, Any] = {
        "host": settings.host,
        "port": settings.port,
        "log_level": log_level.lower(),
        "server_header": False,
    }
    raw_conc = os.environ.get("AGENT_VAULT_UVICORN_LIMIT_CONCURRENCY", "").strip()
    if raw_conc:
        kwargs["limit_concurrency"] = max(1, int(raw_conc))
    raw_ka = os.environ.get("AGENT_VAULT_UVICORN_TIMEOUT_KEEP_ALIVE", "").strip()
    if raw_ka:
        kwargs["timeout_keep_alive"] = max(1, int(raw_ka))
    if settings.trusted_proxies:
        kwargs["proxy_headers"] = True
        kwargs["forwarded_allow_ips"] = ",".join(settings.trusted_proxies)

    uvicorn.run(app, **kwargs)
    return 0


def _pg_subprocess_env_and_target(database_url: str) -> tuple[dict[str, str], str | None]:
    """Pass PostgreSQL password via environment instead of argv when using a URI DSN."""
    import urllib.parse

    env = dict(os.environ)
    parsed = urllib.parse.urlsplit(database_url)
    if parsed.scheme in ("postgres", "postgresql") and parsed.password is not None:
        env["PGPASSWORD"] = urllib.parse.unquote(parsed.password)
        if parsed.hostname:
            env["PGHOST"] = parsed.hostname
        if parsed.port:
            env["PGPORT"] = str(parsed.port)
        if parsed.username:
            env["PGUSER"] = urllib.parse.unquote(parsed.username)
        dbname = parsed.path.lstrip("/")
        if dbname:
            env["PGDATABASE"] = urllib.parse.unquote(dbname)
        qs = urllib.parse.parse_qs(parsed.query)
        if "sslmode" in qs and qs["sslmode"]:
            env["PGSSLMODE"] = qs["sslmode"][0]
        return env, None
    return env, database_url


def _cmd_backup(args: argparse.Namespace) -> int:
    configure_logging(level=os.environ.get("AGENT_VAULT_LOG_LEVEL", "INFO"))
    settings = Settings.from_env(require_token=False)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(args.out).resolve() / stamp
    out_dir.mkdir(parents=True, exist_ok=True)

    memory, assets, backend = build_stores(settings)
    manifest: dict[str, object] = {
        "timestamp": stamp,
        "backend": backend,
        "assets_archive": None,
    }

    if backend == "postgres":
        pg_dump_bin = shutil.which("pg_dump")
        if pg_dump_bin and not getattr(args, "json_only", False):
            dump_path = out_dir / "vault.dump"
            pg_env, target_dsn = _pg_subprocess_env_and_target(settings.database_url)
            cmd = [
                pg_dump_bin,
                "--format=custom",
                "--no-owner",
                "--no-privileges",
                f"--file={dump_path}",
            ]
            if target_dsn is not None:
                cmd.append(target_dsn)
            proc = subprocess.run(
                cmd,
                env=pg_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                logger.error("pg_dump failed: %s", proc.stderr.strip())
                raise RuntimeError(f"pg_dump failed with exit code {proc.returncode}")
            manifest["pg_dump"] = str(dump_path)
            manifest["backup_format"] = "pg_dump_custom"
        else:
            mem_any: Any = memory
            ast_any: Any = assets
            mem_dump = out_dir / "memory_dump.json"
            ast_dump = out_dir / "assets_dump.json"
            meta_dump = out_dir / "memory_metadata.json"
            auth_dump = out_dir / "auth_and_grants.json"
            mem_rows = mem_any.export_snapshot()
            ast_rows = ast_any.export_snapshot()
            meta_rows = mem_any.export_metadata()
            auth_rows = _export_pg_auth_and_asset_grants(settings.database_url)
            mem_dump.write_text(json.dumps(mem_rows, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
            ast_dump.write_text(json.dumps(ast_rows, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
            meta_dump.write_text(json.dumps(meta_rows, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
            auth_dump.write_text(json.dumps(auth_rows, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
            manifest["backup_format"] = "json_fallback"
            manifest["memory_dump"] = str(mem_dump)
            manifest["memory_count"] = len(mem_rows)
            manifest["assets_dump"] = str(ast_dump)
            manifest["assets_count"] = len(ast_rows)
            manifest["memory_metadata_dump"] = str(meta_dump)
            manifest["auth_dump"] = str(auth_dump)
    else:
        mem_any = memory
        ast_any = assets
        mem_bak = out_dir / "memory.db"
        ast_bak = out_dir / "assets.db"
        mem_any.hot_backup(mem_bak)
        ast_any.hot_backup(ast_bak)
        manifest["backup_format"] = "sqlite_hot_backup"
        manifest["memory_db_backup"] = str(mem_bak)
        manifest["assets_db_backup"] = str(ast_bak)
        if settings.auth_db_path.exists():
            auth_bak = out_dir / "auth.db"
            AuthStore(settings.auth_db_path).hot_backup(auth_bak)
            manifest["auth_db_backup"] = str(auth_bak)

    if args.include_assets and settings.assets_root.exists():
        archive_path = out_dir / "assets.tar.gz"
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(settings.assets_root, arcname="assets")
        manifest["assets_archive"] = str(archive_path)

    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


def _restore_sqlite_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dst.parent, prefix=".restore-", suffix=".db")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        shutil.copy2(src, tmp_path)
        with sqlite_conn(tmp_path) as con:
            row = con.execute("PRAGMA integrity_check").fetchone()
            if not row or row[0] != "ok":
                raise RuntimeError(f"Backup SQLite file failed integrity_check: {src}")
        for sidecar in (dst.with_name(dst.name + "-wal"), dst.with_name(dst.name + "-shm")):
            sidecar.unlink(missing_ok=True)
        os.replace(tmp_path, dst)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _cmd_restore(args: argparse.Namespace) -> int:
    configure_logging(level=os.environ.get("AGENT_VAULT_LOG_LEVEL", "INFO"))
    settings = Settings.from_env(require_token=False)
    backup_dir = Path(args.backup_dir).resolve()
    if not backup_dir.is_dir():
        raise FileNotFoundError(f"Backup directory not found: {backup_dir}")

    manifest_path = backup_dir / "manifest.json"
    manifest: dict[str, Any] = {}
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    restored: dict[str, Any] = {"backup_dir": str(backup_dir), "backend": "postgres" if settings.database_url else "sqlite"}

    if settings.database_url:
        pg_dump_file = backup_dir / "vault.dump"
        if pg_dump_file.is_file():
            pg_restore_bin = shutil.which("pg_restore")
            if not pg_restore_bin:
                raise RuntimeError("pg_restore binary is required to restore vault.dump")
            pg_env, target_dsn = _pg_subprocess_env_and_target(settings.database_url)
            cmd = [
                pg_restore_bin,
                "--clean",
                "--if-exists",
                "--no-owner",
                "--no-privileges",
            ]
            if target_dsn is not None:
                cmd.append(f"--dbname={target_dsn}")
            elif pg_env.get("PGDATABASE"):
                cmd.append(f"--dbname={pg_env['PGDATABASE']}")
            cmd.append(str(pg_dump_file))
            proc = subprocess.run(
                cmd,
                env=pg_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                logger.error("pg_restore failed: %s", proc.stderr.strip())
                raise RuntimeError(f"pg_restore failed with exit code {proc.returncode}")
            restored["format"] = "pg_dump_custom"
            restored["pg_dump"] = str(pg_dump_file)
        else:
            memory, assets, _ = build_stores(settings)
            build_auth_store(settings)
            mem_any: Any = memory
            ast_any: Any = assets
            restored["format"] = "json_fallback"
            mem_dump = backup_dir / "memory_dump.json"
            ast_dump = backup_dir / "assets_dump.json"
            meta_dump = backup_dir / "memory_metadata.json"
            auth_dump = backup_dir / "auth_and_grants.json"
            if mem_dump.is_file():
                restored["memory"] = mem_any.import_rows(json.loads(mem_dump.read_text(encoding="utf-8")))
            if ast_dump.is_file():
                restored["assets"] = ast_any.import_entries(json.loads(ast_dump.read_text(encoding="utf-8")))
            if meta_dump.is_file():
                restored["memory_metadata"] = mem_any.import_metadata(json.loads(meta_dump.read_text(encoding="utf-8")))
            if auth_dump.is_file():
                restored["auth_and_grants"] = _import_pg_auth_tables(
                    settings.database_url,
                    json.loads(auth_dump.read_text(encoding="utf-8")),
                )
    else:
        restored["format"] = "sqlite_hot_backup"
        for fname, target in (
            ("memory.db", settings.memory_db_path),
            ("assets.db", settings.assets_db_path),
            ("auth.db", settings.auth_db_path),
        ):
            src = backup_dir / fname
            if src.is_file():
                _restore_sqlite_file(src, target)
                restored[fname] = str(target)

    assets_archive = backup_dir / "assets.tar.gz"
    if args.restore_assets and assets_archive.is_file():
        _safe_extract_tar(assets_archive, settings.data_dir)
        restored["assets_archive"] = str(assets_archive)
    elif manifest.get("assets_archive") and not args.restore_assets:
        restored["assets_archive_skipped"] = True

    print(json.dumps(restored, indent=2))
    return 0


def _open_sqlite_ro(db_path: Path) -> contextlib.AbstractContextManager[sqlite3.Connection]:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return contextlib.closing(con)


def _read_sqlite_table_rows(db_path: Path, table: str, order_by: str = "") -> list[dict[str, Any]]:
    with _open_sqlite_ro(db_path) as con:
        exists = con.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table,),
        ).fetchone()
        if exists is None:
            return []
        sql = f"SELECT * FROM {table}"  # noqa: S608
        if order_by:
            sql += f" ORDER BY {order_by}"
        return [dict(r) for r in con.execute(sql).fetchall()]


def _cmd_migrate_sqlite_to_pg(args: argparse.Namespace) -> int:
    configure_logging(level=os.environ.get("AGENT_VAULT_LOG_LEVEL", "INFO"))
    settings = Settings.from_env(require_token=False)
    if not settings.database_url:
        raise RuntimeError("AGENT_VAULT_DATABASE_URL must be set to migrate into PostgreSQL")

    sqlite_dir = Path(args.sqlite_dir).resolve()
    mem_db = sqlite_dir / "memory.db"
    ast_db = sqlite_dir / "assets.db"
    auth_db = sqlite_dir / "auth.db"
    if not mem_db.is_file() or not ast_db.is_file():
        raise FileNotFoundError(f"Expected memory.db and assets.db inside {sqlite_dir}")

    memory, assets, backend = build_stores(settings)
    if backend != "postgres":
        raise RuntimeError("Backend did not resolve to postgres")
    build_auth_store(settings)
    mem_any: Any = memory
    ast_any: Any = assets

    mem_rows = _read_sqlite_table_rows(mem_db, "memory", order_by="ts ASC, id ASC")
    mem_tags_raw = _read_sqlite_table_rows(mem_db, "memory_tag")
    tag_by_uid: dict[str, list[str]] = {}
    for row in mem_tags_raw:
        tag_by_uid.setdefault(str(row["memory_uid"]), []).append(str(row["tag"]))
    for r in mem_rows:
        r.pop("id", None)
        if r.get("uid") in tag_by_uid:
            r["tags"] = tag_by_uid[r["uid"]]
    mem_import = mem_any.import_rows(mem_rows)

    with _open_sqlite_ro(ast_db) as con:
        entries = [dict(r) for r in con.execute("SELECT * FROM asset_entry ORDER BY ts ASC, id ASC").fetchall()]
        for e in entries:
            eid = e.pop("id")
            e["media"] = [
                dict(m)
                for m in con.execute(
                    "SELECT role, label, rel_path, mime_type, sha256, size_bytes FROM asset_media WHERE entry_id = ? ORDER BY id ASC",
                    (eid,),
                ).fetchall()
            ]
            e["tags"] = [
                t["tag"]
                for t in con.execute(
                    "SELECT tag FROM asset_tag WHERE entry_id = ? ORDER BY tag ASC",
                    (eid,),
                ).fetchall()
            ]
    ast_import = ast_any.import_entries(entries)

    # Transfer user_scope, user_tag, memory_asset, memory_link, and memory resource_grant rows
    mem_id_to_uid: dict[int, str] = {}
    with _open_sqlite_ro(mem_db) as con:
        for r in con.execute("SELECT id, uid FROM memory").fetchall():
            mem_id_to_uid[int(r["id"])] = str(r["uid"])
    raw_links = _read_sqlite_table_rows(mem_db, "memory_link")
    translated_links: list[dict[str, Any]] = []
    for lnk in raw_links:
        src_uid = lnk.get("src_uid") or mem_id_to_uid.get(int(lnk.get("src_id", -1)))
        dst_uid = lnk.get("dst_uid") or mem_id_to_uid.get(int(lnk.get("dst_id", -1)))
        if src_uid and dst_uid:
            translated_links.append(
                {
                    "src_uid": src_uid,
                    "dst_uid": dst_uid,
                    "similarity": float(lnk.get("similarity") or 0.0),
                    "kind": str(lnk.get("kind") or "semantic"),
                    "created_at": str(lnk.get("created_at") or datetime.now(UTC).isoformat()),
                }
            )
    mem_metadata = {
        "user_scope": _read_sqlite_table_rows(mem_db, "user_scope"),
        "user_tag": _read_sqlite_table_rows(mem_db, "user_tag"),
        "memory_asset": _read_sqlite_table_rows(mem_db, "memory_asset"),
        "memory_link": translated_links,
        "resource_grant": _read_sqlite_table_rows(mem_db, "resource_grant"),
    }
    meta_import = mem_any.import_metadata(mem_metadata)

    # Transfer auth.db + asset resource_grant rows
    auth_payload: dict[str, list[dict[str, Any]]] = {
        "asset_resource_grants": _read_sqlite_table_rows(ast_db, "resource_grant")
    }
    if auth_db.is_file():
        for table in _AUTH_TABLES:
            auth_payload[table] = _read_sqlite_table_rows(auth_db, table)
    auth_import = _import_pg_auth_tables(settings.database_url, auth_payload)

    mem_embedded = mem_any.backfill_embeddings(force=False)
    ast_embedded = ast_any.backfill_embeddings(force=False)

    report = {
        "memory_import": mem_import,
        "assets_import": ast_import,
        "memory_metadata_import": meta_import,
        "auth_and_grants_import": auth_import,
        "backfilled": {"memory": mem_embedded, "assets": ast_embedded},
        "memory_stats": memory.stats(),
        "assets_stats": ast_any.stats(),
    }
    print(json.dumps(report, indent=2))
    return 0


def _cmd_backfill_embeddings(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    if backend != "postgres":
        raise RuntimeError("backfill-embeddings requires AGENT_VAULT_DATABASE_URL (PostgreSQL backend)")
    mem_any: Any = memory
    ast_any: Any = assets

    mem_updated = mem_any.backfill_embeddings(force=args.force)
    ast_updated = ast_any.backfill_embeddings(force=args.force)
    print(
        json.dumps(
            {
                "updated": {"memory": mem_updated, "assets": ast_updated},
                "memory_stats": memory.stats(),
                "assets_stats": ast_any.stats(),
            },
            indent=2,
        )
    )
    return 0


def _cmd_reindex(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    if getattr(memory, "embedder", None) is None:
        print(json.dumps({"ok": False, "error": "No embedding provider configured"}, indent=2))
        return 2

    mem_report = memory.reindex(batch_size=args.batch_size, limit=args.limit, force=args.force)
    if backend == "postgres":
        ast_any: Any = assets
        ast_report = ast_any.reindex(batch_size=args.batch_size, limit=args.limit, force=args.force)
        ok = ("error" not in mem_report) and ("error" not in ast_report)
        payload = {"backend": backend, "ok": ok, "memory": mem_report, "assets": ast_report}
    else:
        ok = "error" not in mem_report
        payload = {"backend": backend, "ok": ok, "memory": mem_report}

    print(json.dumps(payload, indent=2))
    return 0 if ok else 1


def _cmd_weave(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, _assets, backend = build_stores(settings)
    report = memory.weave(top_k=args.top_k, min_similarity=args.min_similarity)
    print(json.dumps({"backend": backend, **report}, indent=2))
    return 0


def _resolve_cli_owner(settings: Settings, owner_arg: str) -> str:
    raw = (owner_arg or "default").strip()
    if raw == "default":
        return "default"
    try:
        auth = build_auth_store(settings)
        principal = auth.get_principal_by_slug(raw) or auth.get_principal_by_id(raw)
        if principal is not None:
            return str(principal["id"])
    except Exception:
        pass
    return raw


def _cmd_scopes_list(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, _assets, backend = build_stores(settings)
    owner_id = _resolve_cli_owner(settings, args.owner)
    report = memory.list_scopes(owner_id=owner_id)
    print(json.dumps({"backend": backend, "owner_id": owner_id, **report}, indent=2, ensure_ascii=False))
    return 0


def _cmd_scopes_create(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, _assets, backend = build_stores(settings)
    owner_id = _resolve_cli_owner(settings, args.owner)
    res = memory.create_scope(owner_id, args.name, description=args.description)
    print(json.dumps({"backend": backend, "owner_id": owner_id, **res}, indent=2, ensure_ascii=False))
    return 0


def _cmd_scopes_update(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, _assets, backend = build_stores(settings)
    owner_id = _resolve_cli_owner(settings, args.owner)
    res = memory.update_scope(owner_id, args.name, description=args.description)
    print(json.dumps({"backend": backend, "owner_id": owner_id, **res}, indent=2, ensure_ascii=False))
    return 0


def _cmd_scopes_merge(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, _assets, backend = build_stores(settings)
    owner_id = _resolve_cli_owner(settings, args.owner)
    res = memory.merge_scope(owner_id, args.old, args.new)
    print(json.dumps({"backend": backend, "owner_id": owner_id, **res}, indent=2, ensure_ascii=False))
    return 0


def _cmd_scopes_delete(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, _assets, backend = build_stores(settings)
    owner_id = _resolve_cli_owner(settings, args.owner)
    res = memory.delete_scope(owner_id, args.name)
    print(json.dumps({"backend": backend, "owner_id": owner_id, **res}, indent=2, ensure_ascii=False))
    return 0


def _cmd_tags_list(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    owner_id = _resolve_cli_owner(settings, args.owner)
    report = memory.list_tags(
        limit=args.limit,
        owner_id=owner_id,
        extra_tag_counts=assets.tag_counts(owner_id=owner_id),
    )
    print(json.dumps({"backend": backend, "owner_id": owner_id, **report}, indent=2, ensure_ascii=False))
    return 0


def _cmd_tags_create(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, _assets, backend = build_stores(settings)
    owner_id = _resolve_cli_owner(settings, args.owner)
    res = memory.create_tag(owner_id, args.tag, description=args.description)
    print(json.dumps({"backend": backend, "owner_id": owner_id, **res}, indent=2, ensure_ascii=False))
    return 0


def _cmd_tags_update(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, _assets, backend = build_stores(settings)
    owner_id = _resolve_cli_owner(settings, args.owner)
    res = memory.update_tag(owner_id, args.tag, description=args.description)
    print(json.dumps({"backend": backend, "owner_id": owner_id, **res}, indent=2, ensure_ascii=False))
    return 0


def _cmd_tags_merge(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    owner_id = _resolve_cli_owner(settings, args.owner)
    mem_res = memory.merge_tag(owner_id, args.old, args.new)
    ast_updated = assets.rename_tag(args.old, args.new, owner_id=owner_id)
    payload = {
        "backend": backend,
        "owner_id": owner_id,
        "old_tag": args.old,
        "new_tag": args.new,
        "memory": mem_res,
        "assets_updated": ast_updated,
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def _cmd_tags_delete(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    owner_id = _resolve_cli_owner(settings, args.owner)
    mem_res = memory.delete_tag(owner_id, args.tag)
    ast_updated = assets.delete_tag(args.tag, owner_id=owner_id)
    payload = {
        "backend": backend,
        "owner_id": owner_id,
        "tag": args.tag,
        "memories_updated": mem_res["memories_updated"],
        "assets_updated": ast_updated,
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def _cmd_normalize_ts(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    mem_res = memory.normalize_timestamps(dry_run=bool(args.dry_run))
    ast_res = assets.normalize_timestamps(dry_run=bool(args.dry_run))
    print(
        json.dumps(
            {
                "backend": backend,
                "dry_run": bool(args.dry_run),
                "memory": mem_res,
                "assets": ast_res,
            },
            indent=2,
        )
    )
    return 0


def _cmd_purge_asset_origins(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, _assets, backend = build_stores(settings)
    res = memory.purge_asset_origin_memories(dry_run=bool(args.dry_run))
    print(
        json.dumps(
            {"backend": backend, "dry_run": bool(args.dry_run), **res},
            indent=2,
        )
    )
    return 0


def _cmd_auth_prune(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    auth = build_auth_store(settings)
    retention = max(0, int(args.retention_days)) * 86400
    pruned = auth.prune_expired(refresh_retention_seconds=retention)
    print(json.dumps({"pruned": pruned}, indent=2))
    return 0


def _cmd_principal_create(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    auth = build_auth_store(settings)
    principal = auth.create_principal(
        slug=args.slug,
        display_name=args.display_name or "",
        role=args.role,
    )
    print(json.dumps(principal, indent=2, ensure_ascii=False))
    return 0


def _cmd_principal_list(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    auth = build_auth_store(settings)
    principals = auth.list_principals(include_disabled=not args.active_only)
    print(json.dumps({"count": len(principals), "principals": principals}, indent=2, ensure_ascii=False))
    return 0


def _cmd_principal_set_password(args: argparse.Namespace) -> int:
    from .oauth import hash_password

    settings = Settings.from_env(require_token=False)
    auth = build_auth_store(settings)
    if args.password_stdin:
        password = sys.stdin.read().rstrip("\r\n")
    else:
        password = getpass.getpass("New password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            raise ValueError("Passwords do not match")
    if not password:
        raise ValueError("Password must not be empty")
    updated = auth.set_principal_password(args.slug, hash_password(password))
    print(json.dumps(updated, indent=2, ensure_ascii=False))
    return 0


def _cmd_token_create(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    auth = build_auth_store(settings)
    scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
    issued = auth.create_token(
        principal_slug_or_id=args.principal,
        label=args.label,
        scopes=scopes,
        expires_at=args.expires_at,
        ttl_seconds=args.ttl_seconds,
    )
    print(json.dumps(issued, indent=2, ensure_ascii=False))
    return 0


def _cmd_token_list(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    auth = build_auth_store(settings)
    tokens = auth.list_tokens(
        principal_slug_or_id=args.principal,
        include_revoked=not args.active_only,
        include_expired=True,
    )
    print(json.dumps({"count": len(tokens), "tokens": tokens}, indent=2, ensure_ascii=False))
    return 0


def _cmd_token_revoke(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    auth = build_auth_store(settings)
    revoked = auth.revoke_token(args.token_id)
    print(json.dumps(revoked, indent=2, ensure_ascii=False))
    return 0


def _cmd_token_pair(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    auth = build_auth_store(settings)
    scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
    pairing = auth.create_pairing_code(
        principal_slug_or_id=args.principal,
        label=args.label,
        scopes=scopes,
        ttl_seconds=args.ttl_seconds,
    )
    print(json.dumps(pairing, indent=2, ensure_ascii=False))
    return 0


def _cmd_transfer_owner(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    auth = build_auth_store(settings)
    target = auth.get_principal_by_slug(args.to) or auth.get_principal_by_id(args.to)
    if target is None:
        raise ValueError(f"Target principal not found: {args.to}")
    from_owner = str(args.from_owner or "default").strip() or "default"
    mem_res = memory.reassign_owner(from_owner, str(target["id"]), dry_run=args.dry_run)
    ast_res = assets.reassign_owner(from_owner, str(target["id"]), dry_run=args.dry_run)
    payload = {
        "backend": backend,
        "dry_run": bool(args.dry_run),
        "from_owner_id": from_owner,
        "to_principal_slug": target["slug"],
        "to_principal_id": target["id"],
        "memory": mem_res,
        "assets": ast_res,
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def _cmd_verify(_args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    mem_ok = memory.integrity_check()
    ast_ok = assets.integrity_check()
    files_report = assets.verify_files()

    report: dict[str, object] = {
        "backend": backend,
        "memory_db_ok": mem_ok,
        "assets_db_ok": ast_ok,
        "files": files_report,
        "ok": mem_ok and ast_ok and files_report["ok"],
    }
    report["memory_stats"] = memory.stats()
    if backend == "postgres":
        ast_any: Any = assets
        report["assets_stats"] = ast_any.stats()

    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-vault", description="Agent Vault MCP CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the Streamable HTTP MCP server")
    p_serve.set_defaults(func=_cmd_serve)

    p_backup = sub.add_parser("backup", help="Create a consistent backup of databases and assets")
    p_backup.add_argument("--out", required=True, help="Output backup base directory")
    p_backup.add_argument(
        "--include-assets",
        action="store_true",
        help="Also archive the assets directory into assets.tar.gz",
    )
    p_backup.add_argument(
        "--json-only",
        action="store_true",
        help="Force JSON fallback backup on PostgreSQL even if pg_dump is installed",
    )
    p_backup.set_defaults(func=_cmd_backup)

    p_restore = sub.add_parser("restore", help="Restore databases (and optionally assets) from a backup directory")
    p_restore.add_argument("--from", dest="backup_dir", required=True, help="Backup snapshot directory")
    p_restore.add_argument(
        "--restore-assets",
        action="store_true",
        help="Extract assets.tar.gz into AGENT_VAULT_DATA_DIR safely",
    )
    p_restore.set_defaults(func=_cmd_restore)

    p_mig = sub.add_parser("migrate-sqlite-to-pg", help="Migrate SQLite memory.db, assets.db & auth.db into PostgreSQL")
    p_mig.add_argument("--sqlite-dir", required=True, help="Directory containing memory.db, assets.db (and optional auth.db)")
    p_mig.set_defaults(func=_cmd_migrate_sqlite_to_pg)

    p_bf = sub.add_parser("backfill-embeddings", help="Generate vector embeddings for rows missing them")
    p_bf.add_argument("--force", action="store_true", help="Recompute all embeddings")
    p_bf.set_defaults(func=_cmd_backfill_embeddings)

    p_rx = sub.add_parser(
        "reindex",
        help="Embed missing rows or re-embed rows generated with a previous embedding model",
    )
    p_rx.add_argument("--batch-size", type=int, default=32, help="Rows per embeddings batch")
    p_rx.add_argument("--limit", type=int, default=None, help="Maximum rows to process per store")
    p_rx.add_argument("--force", action="store_true", help="Recompute all embeddings regardless of model")
    p_rx.set_defaults(func=_cmd_reindex)

    p_weave = sub.add_parser(
        "weave",
        help="Build kNN semantic links between related memories in memory_link",
    )
    p_weave.add_argument("--top-k", type=int, default=5, help="Maximum neighbors per memory")
    p_weave.add_argument("--min-similarity", type=float, default=0.45, help="Minimum cosine similarity (0..1)")
    p_weave.set_defaults(func=_cmd_weave)

    p_scopes = sub.add_parser("scopes", help="Manage per-owner strict memory scopes")
    scopes_sub = p_scopes.add_subparsers(dest="scopes_command", required=True)

    p_sc_list = scopes_sub.add_parser("list", help="List scopes for an owner")
    p_sc_list.add_argument("--owner", default="default", help="Principal slug or ID (default: default)")
    p_sc_list.set_defaults(func=_cmd_scopes_list)

    p_sc_create = scopes_sub.add_parser("create", help="Create a new scope for an owner")
    p_sc_create.add_argument("name", help="Scope name")
    p_sc_create.add_argument("--description", default="", help="Scope description")
    p_sc_create.add_argument("--owner", default="default", help="Principal slug or ID (default: default)")
    p_sc_create.set_defaults(func=_cmd_scopes_create)

    p_sc_update = scopes_sub.add_parser("update", help="Update a scope description for an owner")
    p_sc_update.add_argument("name", help="Scope name")
    p_sc_update.add_argument("--description", required=True, help="Updated description")
    p_sc_update.add_argument("--owner", default="default", help="Principal slug or ID (default: default)")
    p_sc_update.set_defaults(func=_cmd_scopes_update)

    p_sc_merge = scopes_sub.add_parser("merge", help="Merge an old/legacy scope into an existing target scope")
    p_sc_merge.add_argument("old", help="Source scope name")
    p_sc_merge.add_argument("new", help="Target scope name")
    p_sc_merge.add_argument("--owner", default="default", help="Principal slug or ID (default: default)")
    p_sc_merge.set_defaults(func=_cmd_scopes_merge)

    p_sc_del = scopes_sub.add_parser("delete", help="Delete an unused scope for an owner")
    p_sc_del.add_argument("name", help="Scope name")
    p_sc_del.add_argument("--owner", default="default", help="Principal slug or ID (default: default)")
    p_sc_del.set_defaults(func=_cmd_scopes_delete)

    p_tags = sub.add_parser("tags", help="Manage per-owner strict tags across memories and assets")
    tags_sub = p_tags.add_subparsers(dest="tags_command", required=True)

    p_tags_list = tags_sub.add_parser("list", help="List tags with memory and asset counts for an owner")
    p_tags_list.add_argument("--owner", default="default", help="Principal slug or ID (default: default)")
    p_tags_list.add_argument("--limit", type=int, default=100, help="Maximum tags to return")
    p_tags_list.set_defaults(func=_cmd_tags_list)

    p_tags_create = tags_sub.add_parser("create", help="Create a new allowed tag for an owner")
    p_tags_create.add_argument("tag", help="Tag name")
    p_tags_create.add_argument("--description", default="", help="Optional description")
    p_tags_create.add_argument("--owner", default="default", help="Principal slug or ID (default: default)")
    p_tags_create.set_defaults(func=_cmd_tags_create)

    p_tags_update = tags_sub.add_parser("update", help="Update a tag description for an owner")
    p_tags_update.add_argument("tag", help="Tag name")
    p_tags_update.add_argument("--description", required=True, help="Updated description")
    p_tags_update.add_argument("--owner", default="default", help="Principal slug or ID (default: default)")
    p_tags_update.set_defaults(func=_cmd_tags_update)

    p_tags_merge = tags_sub.add_parser(
        "merge",
        help="Merge an old tag into an existing target tag across both memories and assets",
    )
    p_tags_merge.add_argument("old", help="Source tag to merge from")
    p_tags_merge.add_argument("new", help="Target tag to merge into")
    p_tags_merge.add_argument("--owner", default="default", help="Principal slug or ID (default: default)")
    p_tags_merge.set_defaults(func=_cmd_tags_merge)

    p_tags_del = tags_sub.add_parser("delete", help="Delete a tag and detach it from an owner's memories and assets")
    p_tags_del.add_argument("tag", help="Tag name")
    p_tags_del.add_argument("--owner", default="default", help="Principal slug or ID (default: default)")
    p_tags_del.set_defaults(func=_cmd_tags_delete)

    p_norm_ts = sub.add_parser(
        "normalize-ts",
        help="Normalize legacy memory and asset timestamps to UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)",
    )
    p_norm_ts.add_argument("--dry-run", action="store_true", help="Report rows needing normalization without writing")
    p_norm_ts.set_defaults(func=_cmd_normalize_ts)

    p_purge_origins = sub.add_parser(
        "purge-asset-origins",
        help="Remove legacy synthetic asset-origin memories (src='asset-origin' or scope='asset')",
    )
    p_purge_origins.add_argument("--dry-run", action="store_true", help="Report matched rows without deleting")
    p_purge_origins.set_defaults(func=_cmd_purge_asset_origins)

    p_auth = sub.add_parser("auth", help="Auth housekeeping commands")
    auth_sub = p_auth.add_subparsers(dest="auth_command", required=True)
    p_auth_prune = auth_sub.add_parser("prune", help="Prune expired OAuth codes, pairing codes, and stale tokens")
    p_auth_prune.add_argument(
        "--retention-days",
        type=int,
        default=7,
        help="Retention window in days for revoked/expired refresh tokens (replay detection)",
    )
    p_auth_prune.set_defaults(func=_cmd_auth_prune)

    p_principal = sub.add_parser("principal", help="Manage authenticated principals")
    principal_sub = p_principal.add_subparsers(dest="principal_command", required=True)

    p_principal_create = principal_sub.add_parser("create", help="Create a new principal")
    p_principal_create.add_argument("slug", help="Unique lowercase slug (e.g. 'alice', 'agent-alpha')")
    p_principal_create.add_argument("--display-name", default="", help="Optional display name")
    p_principal_create.add_argument("--role", default="agent", help="Principal role (default: agent)")
    p_principal_create.set_defaults(func=_cmd_principal_create)

    p_principal_list = principal_sub.add_parser("list", help="List principals")
    p_principal_list.add_argument("--active-only", action="store_true", help="Exclude disabled principals")
    p_principal_list.set_defaults(func=_cmd_principal_list)

    p_principal_pw = principal_sub.add_parser(
        "set-password",
        help="Set a local scrypt password for browser OAuth / /devices sign-in",
    )
    p_principal_pw.add_argument("slug", help="Principal slug or ID")
    p_principal_pw.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password from stdin instead of prompting interactively",
    )
    p_principal_pw.set_defaults(func=_cmd_principal_set_password)

    p_token = sub.add_parser("token", help="Manage revocable device-scoped API tokens")
    token_sub = p_token.add_subparsers(dest="token_command", required=True)

    p_token_create = token_sub.add_parser("create", help="Issue a new device token (printed once)")
    p_token_create.add_argument("--principal", required=True, help="Principal slug or ID")
    p_token_create.add_argument("--label", required=True, help="Device label (e.g. 'laptop-main')")
    p_token_create.add_argument(
        "--scopes",
        default="read,write",
        help="Comma-separated scopes: read, write, admin (default: read,write)",
    )
    p_token_create.add_argument("--ttl-seconds", type=int, default=None, help="Token lifetime in seconds")
    p_token_create.add_argument("--expires-at", default=None, help="ISO-8601 UTC expiry timestamp")
    p_token_create.set_defaults(func=_cmd_token_create)

    p_token_list = token_sub.add_parser("list", help="List issued tokens without secrets or hashes")
    p_token_list.add_argument("--principal", default=None, help="Filter by principal slug or ID")
    p_token_list.add_argument("--active-only", action="store_true", help="Exclude revoked tokens")
    p_token_list.set_defaults(func=_cmd_token_list)

    p_token_revoke = token_sub.add_parser("revoke", help="Revoke a device token by ID or unique prefix")
    p_token_revoke.add_argument("token_id", help="Token ID or unique prefix")
    p_token_revoke.set_defaults(func=_cmd_token_revoke)

    p_token_pair = token_sub.add_parser("pair", help="Generate a short-lived single-use device pairing code")
    p_token_pair.add_argument("--principal", required=True, help="Principal slug or ID")
    p_token_pair.add_argument("--label", required=True, help="Default device label for the paired token")
    p_token_pair.add_argument(
        "--scopes",
        default="read,write",
        help="Comma-separated scopes: read, write, admin (default: read,write)",
    )
    p_token_pair.add_argument(
        "--ttl-seconds",
        type=int,
        default=600,
        help="Pairing code TTL in seconds (default: 600)",
    )
    p_token_pair.set_defaults(func=_cmd_token_pair)

    p_transfer_owner = sub.add_parser(
        "transfer-owner",
        help="Transfer memories and assets from an existing owner_id (default: default) to a principal",
    )
    p_transfer_owner.add_argument("--to", required=True, help="Target principal slug or ID")
    p_transfer_owner.add_argument(
        "--from",
        dest="from_owner",
        default="default",
        help="Source owner_id (default: default)",
    )
    p_transfer_owner.add_argument(
        "--dry-run",
        action="store_true",
        help="Report matched rows and any conflicts without modifying data",
    )
    p_transfer_owner.set_defaults(func=_cmd_transfer_owner)

    p_verify = sub.add_parser("verify", help="Verify database integrity, vector stats, and asset SHA-256 hashes")
    p_verify.set_defaults(func=_cmd_verify)

    register_remote_parser(sub)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
