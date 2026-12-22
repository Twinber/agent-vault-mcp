"""Concurrency and isolation regression tests (P1-O3, P1-D2) for SQLite and PostgreSQL."""

from __future__ import annotations

import base64
import hashlib
import os
import threading
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import psycopg
import pytest

from agent_vault_mcp.asset_store import AssetStore
from agent_vault_mcp.auth import AuthContext
from agent_vault_mcp.auth_store import AuthStore, PostgresAuthStore
from agent_vault_mcp.memory_store import MemoryStore
from agent_vault_mcp.multiuser import get_active_auth, reset_active_auth, set_active_auth
from agent_vault_mcp.pg_asset_store import PostgresAssetStore
from agent_vault_mcp.pg_memory_store import PostgresMemoryStore

TEST_DB_URL = os.environ.get("AGENT_VAULT_TEST_DATABASE_URL", "").strip()


def _schema_url(base_url: str, schema: str) -> str:
    parsed = urlparse(base_url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    params["options"] = f"-csearch_path={schema},public"
    return urlunparse(parsed._replace(query=urlencode(params)))


@pytest.fixture(params=["sqlite", "postgres"])
def concurrent_backend(
    request: pytest.FixtureRequest, tmp_path: Path
) -> Iterator[tuple[str, Any, Any, Any]]:
    if request.param == "sqlite":
        db_dir = tmp_path / "db"
        assets_root = tmp_path / "assets"
        mem = MemoryStore(db_dir / "memory.db")
        ast = AssetStore(
            db_path=db_dir / "assets.db",
            assets_root=assets_root,
            private_collections={"private"},
            signing_secret="concurrency-secret",
        )
        auth = AuthStore(db_dir / "auth.db")
        yield "sqlite", mem, ast, auth
        return

    if not TEST_DB_URL:
        pytest.skip("AGENT_VAULT_TEST_DATABASE_URL is not set")
    schema = f"avm_conc_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute(f'CREATE SCHEMA "{schema}"')
    schema_url = _schema_url(TEST_DB_URL, schema)
    assets_root = tmp_path / "assets"
    mem = PostgresMemoryStore(database_url=schema_url, embedding_dim=8)
    ast = PostgresAssetStore(
        database_url=schema_url,
        assets_root=assets_root,
        private_collections={"private"},
        signing_secret="concurrency-secret",
        embedding_dim=8,
    )
    auth = PostgresAuthStore(database_url=schema_url)
    try:
        yield "postgres", mem, ast, auth
    finally:
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def test_concurrent_redeem_pairing_code_single_winner(
    concurrent_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, _mem, _ast, auth = concurrent_backend
    auth.create_principal("pair-race", display_name="Pair Race")
    pairing = auth.create_pairing_code("pair-race", "device", scopes=["read"], ttl_seconds=300)
    code = pairing["code"]

    workers = 6
    barrier = threading.Barrier(workers)

    def _attempt() -> tuple[bool, str]:
        barrier.wait()
        try:
            res = auth.redeem_pairing_code(code)
            return True, res["token"]
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"

    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(lambda _: _attempt(), range(workers)))

    winners = [r for r in results if r[0]]
    assert len(winners) == 1, f"Expected exactly 1 winner, got {results}"


def test_concurrent_rotate_refresh_token_no_double_issue(
    concurrent_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, _mem, _ast, auth = concurrent_backend
    p = auth.create_principal("rot-race", display_name="Rot Race")
    client = auth.register_oauth_client("RaceClient", ["https://race.example/cb"])
    rt = auth.create_refresh_token(client["client_id"], p["id"], "sess", ["read"])

    workers = 6
    barrier = threading.Barrier(workers)

    def _attempt() -> tuple[bool, str]:
        barrier.wait()
        try:
            res = auth.rotate_refresh_and_issue_access(rt["refresh_token"], client["client_id"])
            return True, res["refresh_token"]
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"

    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(lambda _: _attempt(), range(workers)))

    winners = [r for r in results if r[0]]
    assert len(winners) == 1, f"Expected exactly 1 winner, got {results}"


def test_concurrent_oauth_code_redemption_single_winner(
    concurrent_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, _mem, _ast, auth = concurrent_backend
    p = auth.create_principal("code-race", display_name="Code Race")
    client = auth.register_oauth_client("CodeClient", ["https://code.example/cb"])
    verifier = "k" * 48
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    code = auth.create_authorization_code(
        client["client_id"], p["id"], "https://code.example/cb", ["read"], challenge
    )

    workers = 6
    barrier = threading.Barrier(workers)

    def _attempt() -> tuple[bool, str]:
        barrier.wait()
        try:
            res = auth.exchange_authorization_code(
                code, client["client_id"], "https://code.example/cb", verifier
            )
            return True, res["access_token"]
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"

    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(lambda _: _attempt(), range(workers)))

    winners = [r for r in results if r[0]]
    assert len(winners) == 1, f"Expected exactly 1 winner, got {results}"


def test_concurrent_memory_supersede_no_fork(
    concurrent_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, mem, _ast, _auth = concurrent_backend
    root = mem.append("Root Entry", "Initial state for supersede race.", scope="note", owner_id="alice")

    workers = 6
    barrier = threading.Barrier(workers)

    def _attempt(i: int) -> tuple[bool, str]:
        barrier.wait()
        try:
            res = mem.supersede(
                root["uid"],
                body=f"Competing update #{i}",
                principal_id="alice",
            )
            return True, res["uid"]
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"

    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_attempt, range(workers)))

    winners = [r for r in results if r[0]]
    assert len(winners) == 1, f"Expected exactly 1 supersede winner, got {results}"

    active = mem.index(principal_id="alice", include_superseded=False)["entries"]
    assert len(active) == 1
    assert active[0]["uid"] == winners[0][1]
    assert mem.get(root["uid"], principal_id="alice")["superseded_by_uid"] == winners[0][1]


def test_concurrent_save_upload_same_filename_no_corruption(
    concurrent_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, _mem, ast, _auth = concurrent_backend
    workers = 8
    barrier = threading.Barrier(workers)
    payloads = [f"payload-number-{i}-" * 64 for i in range(workers)]

    def _upload(i: int) -> dict[str, Any]:
        raw = payloads[i].encode("utf-8")
        barrier.wait()
        res = ast.save_upload("public", "shared_name.txt", raw, "text/plain", owner_id="alice")
        return {"res": res, "raw": raw, "expected_sha": hashlib.sha256(raw).hexdigest()}

    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_upload, range(workers)))

    for item in results:
        res = item["res"]
        assert res["sha256"] == item["expected_sha"]
        path = ast.resolve_safe_path(res["rel_path"])
        actual_bytes = path.read_bytes()
        assert hashlib.sha256(actual_bytes).hexdigest() == item["expected_sha"]
        assert actual_bytes == item["raw"]


def test_concurrent_contextvar_isolation_distinct_principals() -> None:
    workers = 12
    barrier = threading.Barrier(workers)
    ctx_a = AuthContext("pid-a", "alice", "agent", "ta", "tok-a", frozenset({"read"}))
    ctx_b = AuthContext("pid-b", "bob", "agent", "tb", "tok-b", frozenset({"read"}))

    def _run(i: int) -> tuple[str, str]:
        expected = ctx_a if i % 2 == 0 else ctx_b
        token = set_active_auth(expected)
        try:
            barrier.wait()
            for _ in range(25):
                active = get_active_auth()
                assert active is not None
                assert active.principal_id == expected.principal_id
            return expected.principal_id, get_active_auth().principal_id  # type: ignore[union-attr]
        finally:
            reset_active_auth(token)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        pairs = list(ex.map(_run, range(workers)))

    assert all(exp == got for exp, got in pairs)
    assert get_active_auth() is None
