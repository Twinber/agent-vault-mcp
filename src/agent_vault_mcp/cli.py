"""CLI entrypoint for serving, backing up, and verifying Agent Vault MCP."""

from __future__ import annotations

import argparse
import json
import tarfile
from datetime import datetime, timezone
from pathlib import Path

import uvicorn

from .asset_store import AssetStore
from .config import Settings
from .memory_store import MemoryStore
from .server import build_app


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

    memory = MemoryStore(settings.memory_db_path)
    assets = AssetStore(
        db_path=settings.assets_db_path,
        assets_root=settings.assets_root,
        private_collections=settings.private_collections,
        signing_secret=settings.signing_secret,
        signed_url_ttl=settings.signed_url_ttl,
    )

    mem_bak = out_dir / "memory.db"
    ast_bak = out_dir / "assets.db"
    memory.hot_backup(mem_bak)
    assets.hot_backup(ast_bak)

    manifest: dict[str, object] = {
        "timestamp": stamp,
        "memory_db_backup": str(mem_bak),
        "assets_db_backup": str(ast_bak),
        "assets_archive": None,
    }

    if args.include_assets and settings.assets_root.exists():
        archive_path = out_dir / "assets.tar.gz"
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(settings.assets_root, arcname="assets")
        manifest["assets_archive"] = str(archive_path)

    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


def _cmd_verify(_args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    memory = MemoryStore(settings.memory_db_path)
    assets = AssetStore(
        db_path=settings.assets_db_path,
        assets_root=settings.assets_root,
        private_collections=settings.private_collections,
        signing_secret=settings.signing_secret,
        signed_url_ttl=settings.signed_url_ttl,
    )
    mem_ok = memory.integrity_check()
    ast_ok = assets.integrity_check()
    files_report = assets.verify_files()
    report = {
        "memory_db_ok": mem_ok,
        "assets_db_ok": ast_ok,
        "files": files_report,
        "ok": mem_ok and ast_ok and files_report["ok"],
    }
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


def _cmd_reindex(args: argparse.Namespace) -> int:
    settings = Settings.from_env(require_token=False)
    embedder = settings.build_embedder()
    if embedder is None:
        print(json.dumps({"ok": False, "error": "AGENT_VAULT_EMBEDDINGS_URL is not set"}, indent=2))
        return 2
    memory = MemoryStore(settings.memory_db_path, embedder=embedder)
    report = memory.reindex(batch_size=args.batch_size, limit=args.limit)
    report["ok"] = "error" not in report
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-vault", description="Agent Vault MCP CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the Streamable HTTP MCP server")
    p_serve.set_defaults(func=_cmd_serve)

    p_backup = sub.add_parser("backup", help="Create a WAL-safe hot backup of databases and assets")
    p_backup.add_argument("--out", required=True, help="Output backup base directory")
    p_backup.add_argument(
        "--include-assets",
        action="store_true",
        help="Also archive the assets directory into assets.tar.gz",
    )
    p_backup.set_defaults(func=_cmd_backup)

    p_verify = sub.add_parser("verify", help="Verify SQLite integrity and asset SHA-256 hashes")
    p_verify.set_defaults(func=_cmd_verify)

    p_reindex = sub.add_parser(
        "reindex",
        help="Embed memories missing a vector (or embedded with another model) for semantic search",
    )
    p_reindex.add_argument("--batch-size", type=int, default=32, help="Memories per embeddings request")
    p_reindex.add_argument("--limit", type=int, default=None, help="Maximum memories to embed in this run")
    p_reindex.set_defaults(func=_cmd_reindex)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
