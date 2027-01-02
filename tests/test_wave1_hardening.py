"""Regression tests for Wave 1 critical fixes and security hardening."""

from __future__ import annotations

import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest

from agent_vault_mcp import db_pool
from agent_vault_mcp.cli import _restore_sqlite_file
from agent_vault_mcp.config import Settings
from agent_vault_mcp.server import build_app


def _make_settings(tmp_path: Path) -> Settings:
    return Settings(
        token=secrets.token_urlsafe(32),
        data_dir=tmp_path / "data",
        database_url=None,
        embedding_provider="none",
        embedding_model="",
        embedding_dim=8,
        model_cache_dir=tmp_path / "models",
        embedding_base_url="",
        embedding_api_key="",
        embedding_timeout=10.0,
        dedup_threshold=0.0,
        max_tags=8,
        max_upload_bytes=1024 * 1024,
        max_mcp_upload_bytes=512 * 1024,
        public_url="http://127.0.0.1:8765",
        allowed_hosts=["127.0.0.1:*", "localhost:*", "testserver"],
        signing_secret=secrets.token_urlsafe(32),
        signed_url_ttl=300,
        max_signed_url_ttl=3600,
        host="127.0.0.1",
        port=8765,
        oauth_enabled=True,
        admin_username="admin",
        admin_password=secrets.token_urlsafe(16),
    )


def test_pg_conn_registers_vector_once_per_pooled_connection() -> None:
    class _FakeInfo:
        transaction_status = db_pool.psycopg.pq.TransactionStatus.IDLE

    class _FakeConn:
        def __init__(self) -> None:
            self.autocommit = False
            self.info = _FakeInfo()

    fake_conn = _FakeConn()

    class _FakePool:
        @contextmanager
        def connection(self) -> Any:
            yield fake_conn

    calls: list[Any] = []

    def _fake_register(conn: Any) -> None:
        calls.append(conn)

    with patch.object(db_pool, "register_vector", side_effect=_fake_register):
        with db_pool.pg_conn("postgresql://unused", pool=_FakePool(), register_pgvector=True):  # type: ignore[arg-type]
            pass
        with db_pool.pg_conn("postgresql://unused", pool=_FakePool(), register_pgvector=True):  # type: ignore[arg-type]
            pass

    assert calls == [fake_conn]


def test_restore_sqlite_file_preserves_wal_on_corrupt_backup(tmp_path: Path) -> None:
    dst = tmp_path / "memory.db"
    con = sqlite3.connect(dst)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)")
    con.execute("INSERT INTO t (val) VALUES ('keep-me')")
    con.commit()
    con.close()

    wal = tmp_path / "memory.db-wal"
    shm = tmp_path / "memory.db-shm"
    wal.write_bytes(b"active-wal-marker")
    shm.write_bytes(b"active-shm-marker")

    corrupt = tmp_path / "corrupt.db"
    corrupt.write_bytes(b"not a valid sqlite database")

    with pytest.raises((sqlite3.DatabaseError, RuntimeError)):
        _restore_sqlite_file(corrupt, dst)

    assert wal.exists()
    assert wal.read_bytes() == b"active-wal-marker"
    assert shm.exists()
    assert shm.read_bytes() == b"active-shm-marker"


@pytest.mark.anyio
async def test_parse_request_params_bounded_returns_413_and_html_not_gzipped(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = build_app(settings)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Oversized form body on /login and /oauth/revoke must return 413
            big_body = "x=" + ("a" * 40_000)
            r_login = await client.post(
                "/login",
                content=big_body,
                headers={"content-type": "application/x-www-form-urlencoded"},
            )
            assert r_login.status_code == 413

            r_revoke = await client.post(
                "/oauth/revoke",
                content=big_body,
                headers={"content-type": "application/x-www-form-urlencoded"},
            )
            assert r_revoke.status_code == 413

            # Auth HTML pages must never be gzip-compressed (BREACH mitigation)
            r_get_login = await client.get("/login", headers={"Accept-Encoding": "gzip"})
            assert r_get_login.status_code == 200
            assert "content-encoding" not in {k.lower() for k in r_get_login.headers}
            assert len(r_get_login.content) > 1024
