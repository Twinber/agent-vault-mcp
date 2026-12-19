"""CLI entrypoint for serving, backing up, migrating, backfilling, and verifying Agent Vault MCP."""

from __future__ import annotations

import argparse
import getpass
import json
import sqlite3
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

import uvicorn

from .asset_store import AssetStore
from .auth_store import AuthStore
from .config import Settings
from .memory_store import MemoryStore
from .pg_asset_store import PostgresAssetStore
from .pg_memory_store import PostgresMemoryStore
from .remote_cli import register_remote_parser
from .server import _create_origin_memory, build_app, build_auth_store, build_stores


def _cmd_serve(_args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=True)
    app = build_app(settings)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")
    return 0


def _cmd_backup(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(args.out).resolve() / stamp
    out_dir.mkdir(parents=True, exist_ok=True)

    memory, assets, backend = build_stores(settings)
    manifest: dict[str, object] = {
        "timestamp": stamp,
        "backend": backend,
        "assets_archive": None,
    }

    if backend == "postgres":
        assert isinstance(memory, PostgresMemoryStore)
        assert isinstance(assets, PostgresAssetStore)
        mem_dump = out_dir / "memory_dump.json"
        ast_dump = out_dir / "assets_dump.json"
        mem_rows = memory.export_snapshot()
        ast_rows = assets.export_snapshot()
        mem_dump.write_text(json.dumps(mem_rows, indent=2, ensure_ascii=False), encoding="utf-8")
        ast_dump.write_text(json.dumps(ast_rows, indent=2, ensure_ascii=False), encoding="utf-8")
        manifest["memory_dump"] = str(mem_dump)
        manifest["memory_count"] = len(mem_rows)
        manifest["assets_dump"] = str(ast_dump)
        manifest["assets_count"] = len(ast_rows)
    else:
        assert isinstance(memory, MemoryStore)
        assert isinstance(assets, AssetStore)
        mem_bak = out_dir / "memory.db"
        ast_bak = out_dir / "assets.db"
        memory.hot_backup(mem_bak)
        assets.hot_backup(ast_bak)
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


def _cmd_migrate_sqlite_to_pg(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    if not settings.database_url:
        raise RuntimeError("AGENT_VAULT_DATABASE_URL must be set to migrate into PostgreSQL")

    sqlite_dir = Path(args.sqlite_dir).resolve()
    mem_db = sqlite_dir / "memory.db"
    ast_db = sqlite_dir / "assets.db"
    if not mem_db.is_file() or not ast_db.is_file():
        raise FileNotFoundError(f"Expected memory.db and assets.db inside {sqlite_dir}")

    memory, assets, backend = build_stores(settings)
    if backend != "postgres":
        raise RuntimeError("Backend did not resolve to postgres")
    assert isinstance(memory, PostgresMemoryStore)
    assert isinstance(assets, PostgresAssetStore)

    with sqlite3.connect(f"file:{mem_db}?mode=ro", uri=True) as con:
        con.row_factory = sqlite3.Row
        mem_cols = {row["name"] for row in con.execute("PRAGMA table_info(memory)").fetchall()}
        select_cols = ["uid", "ts", "scope", "title", "body", "sha256", "idempotency_key", "src", "created_at"]
        for opt_col in ("status", "supersedes_uid", "superseded_by_uid", "owner_id", "visibility"):
            if opt_col in mem_cols:
                select_cols.append(opt_col)
        cols_sql = ", ".join(select_cols)
        mem_rows = [
            dict(r)
            for r in con.execute(f"SELECT {cols_sql} FROM memory ORDER BY ts ASC, id ASC").fetchall()
        ]
    mem_import = memory.import_rows(mem_rows)

    with sqlite3.connect(f"file:{ast_db}?mode=ro", uri=True) as con:
        con.row_factory = sqlite3.Row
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
                    "SELECT tag FROM asset_tag WHERE entry_id = ? ORDER BY tag ASC", (eid,)
                ).fetchall()
            ]
    ast_import = assets.import_entries(entries)

    mem_embedded = memory.backfill_embeddings(force=False)
    ast_embedded = assets.backfill_embeddings(force=False)

    report = {
        "memory_import": mem_import,
        "assets_import": ast_import,
        "backfilled": {"memory": mem_embedded, "assets": ast_embedded},
        "memory_stats": memory.stats(),
        "assets_stats": assets.stats(),
    }
    print(json.dumps(report, indent=2))
    return 0


def _cmd_backfill_embeddings(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    if backend != "postgres":
        raise RuntimeError("backfill-embeddings requires AGENT_VAULT_DATABASE_URL (PostgreSQL backend)")
    assert isinstance(memory, PostgresMemoryStore)
    assert isinstance(assets, PostgresAssetStore)

    mem_updated = memory.backfill_embeddings(force=args.force)
    ast_updated = assets.backfill_embeddings(force=args.force)
    print(
        json.dumps(
            {
                "updated": {"memory": mem_updated, "assets": ast_updated},
                "memory_stats": memory.stats(),
                "assets_stats": assets.stats(),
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
        assert isinstance(assets, PostgresAssetStore)
        ast_report = assets.reindex(batch_size=args.batch_size, limit=args.limit, force=args.force)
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


def _cmd_backfill_asset_origins(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    all_assets = assets.list_all_minimal()
    linked_uids = memory.get_linked_asset_uids()
    orphans = [entry for entry in all_assets if entry["uid"] not in linked_uids]

    if args.dry_run:
        report: dict[str, object] = {
            "dry_run": True,
            "backend": backend,
            "total_assets": len(all_assets),
            "orphan_count": len(orphans),
            "created": 0,
            "orphans": [
                {
                    "uid": o["uid"],
                    "collection": o.get("collection"),
                    "kind": o.get("kind"),
                    "title": o.get("title"),
                    "ts": o.get("ts"),
                }
                for o in orphans
            ],
        }
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    created = 0
    for entry in orphans:
        mem = _create_origin_memory(
            memory,
            entry,
            entry.get("description", ""),
            owner_id=str(entry.get("owner_id") or "default"),
            visibility=str(entry.get("visibility") or "private"),
        )
        if mem.get("created", True):
            created += 1

    remaining_linked = memory.get_linked_asset_uids()
    remaining_orphans = sum(1 for entry in all_assets if entry["uid"] not in remaining_linked)
    report = {
        "dry_run": False,
        "backend": backend,
        "total_assets": len(all_assets),
        "orphan_count": len(orphans),
        "created": created,
        "remaining_orphans": remaining_orphans,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


def _cmd_tags_audit(_args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    report = memory.audit_tags(extra_tag_counts=assets.tag_counts())
    print(json.dumps({"backend": backend, **report}, indent=2, ensure_ascii=False))
    return 0


def _cmd_tags_merge(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, assets, backend = build_stores(settings)
    mem_res = memory.merge_tag(args.old, args.new)
    ast_updated = assets.rename_tag(args.old, args.new)
    payload = {
        "backend": backend,
        "old_tag": args.old,
        "new_tag": args.new,
        "memory": mem_res,
        "assets_updated": ast_updated,
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def _cmd_tags_alias(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory, _assets, backend = build_stores(settings)
    res = memory.alias_tag(args.old, args.canonical)
    print(json.dumps({"backend": backend, **res}, indent=2, ensure_ascii=False))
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
        assert isinstance(assets, PostgresAssetStore)
        report["assets_stats"] = assets.stats()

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
    p_backup.set_defaults(func=_cmd_backup)

    p_mig = sub.add_parser("migrate-sqlite-to-pg", help="Migrate SQLite memory.db & assets.db into PostgreSQL")
    p_mig.add_argument("--sqlite-dir", required=True, help="Directory containing memory.db and assets.db")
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

    p_backfill_origins = sub.add_parser(
        "backfill-asset-origins",
        help="Create lightweight origin memories for assets that have no linked memory",
    )
    p_backfill_origins.add_argument(
        "--dry-run",
        action="store_true",
        help="Report orphan assets without creating memories or links",
    )
    p_backfill_origins.set_defaults(func=_cmd_backfill_asset_origins)

    p_tags = sub.add_parser("tags", help="Audit and govern shared tag vocabulary")
    tags_sub = p_tags.add_subparsers(dest="tags_command", required=True)

    p_tags_audit = tags_sub.add_parser("audit", help="Audit tag usage across memories and assets")
    p_tags_audit.set_defaults(func=_cmd_tags_audit)

    p_tags_merge = tags_sub.add_parser(
        "merge",
        help="Merge an old tag into a target tag across both memories and assets",
    )
    p_tags_merge.add_argument("old", help="Source tag to merge from")
    p_tags_merge.add_argument("new", help="Target tag to merge into")
    p_tags_merge.set_defaults(func=_cmd_tags_merge)

    p_tags_alias = tags_sub.add_parser("alias", help="Register an alias mapping to a canonical tag")
    p_tags_alias.add_argument("old", help="Alias tag")
    p_tags_alias.add_argument("canonical", help="Canonical tag")
    p_tags_alias.set_defaults(func=_cmd_tags_alias)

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
