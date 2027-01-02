"""Tests for v0.6.0 multi-user isolation, composite sha256 uniqueness, grants, and agnostic remote CLI."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx
import psycopg
import pytest
import uvicorn

from agent_vault_mcp import cli as cli_mod
from agent_vault_mcp import server as server_mod
from agent_vault_mcp.asset_store import AssetStore
from agent_vault_mcp.auth_store import AuthStore, PostgresAuthStore
from agent_vault_mcp.config import Settings
from agent_vault_mcp.memory_store import MemoryStore
from agent_vault_mcp.multiuser import (
    DEFAULT_OWNER_ID,
    GRANT_PERMISSIONS,
    VISIBILITIES,
    can_read,
    can_write,
    normalize_permission,
    normalize_resource_type,
    normalize_visibility,
)
from agent_vault_mcp.pg_asset_store import PostgresAssetStore
from agent_vault_mcp.pg_memory_store import PostgresMemoryStore

TEST_DB_URL = os.environ.get("AGENT_VAULT_TEST_DATABASE_URL", "").strip()


def _schema_url(base_url: str, schema: str) -> str:
    parsed = urlparse(base_url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    params["options"] = f"-csearch_path={schema},public"
    return urlunparse(parsed._replace(query=urlencode(params)))


@pytest.fixture(params=["sqlite", "postgres"])
def vault_backend(
    request: pytest.FixtureRequest, tmp_path: Path
) -> Iterator[tuple[str, Any, Any, Any, dict[str, Any]]]:
    if request.param == "sqlite":
        db_dir = tmp_path / "db"
        assets_root = tmp_path / "assets"
        mem = MemoryStore(db_dir / "memory.db")
        ast = AssetStore(
            db_path=db_dir / "assets.db",
            assets_root=assets_root,
            signing_secret="test-signing-secret-v06",
        )
        auth = AuthStore(db_dir / "auth.db")
        yield "sqlite", mem, ast, auth, {"data_dir": tmp_path, "assets_root": assets_root}
        return

    if not TEST_DB_URL:
        pytest.skip("AGENT_VAULT_TEST_DATABASE_URL is not set")
    schema = f"avm_v06_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute(f'CREATE SCHEMA "{schema}"')
    schema_url = _schema_url(TEST_DB_URL, schema)
    assets_root = tmp_path / "assets"
    mem = PostgresMemoryStore(database_url=schema_url, embedding_dim=8)
    ast = PostgresAssetStore(
        database_url=schema_url,
        assets_root=assets_root,
        signing_secret="test-signing-secret-v06",
        embedding_dim=8,
    )
    auth = PostgresAuthStore(database_url=schema_url)
    try:
        yield "postgres", mem, ast, auth, {"database_url": schema_url, "assets_root": assets_root}
    finally:
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _parse_sse_or_json(resp: httpx.Response) -> dict[str, Any]:
    ctype = resp.headers.get("content-type", "")
    if "application/json" in ctype:
        return resp.json()
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    raise AssertionError(f"Unexpected MCP response payload: {resp.text!r}")


def _init_mcp_session(client: httpx.Client, token: str) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    init_resp = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "0.6"},
            },
        },
    )
    assert init_resp.status_code == 200, init_resp.text
    mcp_headers = {**headers, "mcp-session-id": init_resp.headers["mcp-session-id"]}
    notif = client.post(
        "/mcp",
        headers=mcp_headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert notif.status_code == 202
    return mcp_headers


def _mcp_tool(
    client: httpx.Client,
    mcp_headers: dict[str, str],
    name: str,
    arguments: dict[str, Any],
    call_id: int = 2,
) -> tuple[bool, Any]:
    resp = client.post(
        "/mcp",
        headers=mcp_headers,
        json={
            "jsonrpc": "2.0",
            "id": call_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200, resp.text
    payload = _parse_sse_or_json(resp)
    result = payload["result"]
    is_err = bool(result.get("isError"))
    if not is_err and result.get("structuredContent") is not None:
        return False, result["structuredContent"]
    text = "\n".join(
        str(c.get("text", "")) for c in (result.get("content") or []) if isinstance(c, dict)
    ).strip()
    if not is_err and text:
        try:
            return False, json.loads(text)
        except ValueError:
            return False, text
    return is_err, text


def _start_server(
    tmp_path: Path,
    *,
    database_url: str = "",
    admin_token: str = "static-admin-token-v06",
) -> tuple[str, Any, uvicorn.Server, threading.Thread]:
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    settings = Settings(
        token=admin_token,
        data_dir=tmp_path,
        public_url=base_url,
        allowed_hosts=["127.0.0.1:*", "localhost:*"],
        database_url=database_url,
        embedding_provider="none",
    )
    app = server_mod.build_app(settings)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            r = httpx.get(f"{base_url}/healthz", timeout=1.0)
            if r.status_code == 200:
                return base_url, app, server, thread
        except httpx.HTTPError:
            pass
        time.sleep(0.05)
    server.should_exit = True
    thread.join(timeout=5.0)
    raise RuntimeError("Test server failed to start")


def _stop_server(server: uvicorn.Server, thread: threading.Thread) -> None:
    server.should_exit = True
    thread.join(timeout=5.0)


def test_multiuser_helpers() -> None:
    assert VISIBILITIES == ("private", "shared", "public")
    assert GRANT_PERMISSIONS == ("read", "write")
    assert DEFAULT_OWNER_ID == "default"

    assert normalize_visibility("PUBLIC") == "public"
    assert normalize_visibility(None) == "private"
    with pytest.raises(ValueError):
        normalize_visibility("secret")

    assert normalize_permission("WRITE") == "write"
    with pytest.raises(ValueError):
        normalize_permission("delete")

    assert normalize_resource_type("MEMORY") == "memory"
    with pytest.raises(ValueError):
        normalize_resource_type("note")

    # Owner always has read/write.
    assert can_read("alice", "private", "alice", []) is True
    assert can_write("alice", "private", "alice", []) is True

    # Admin always has read/write; missing caller fails closed (read public only).
    assert can_read("bob", "private", "alice", [], is_admin=True) is True
    assert can_write("bob", "private", "alice", [], is_admin=True) is True
    assert can_read("bob", "private", None, [], is_admin=False) is False
    assert can_read("bob", "public", None, [], is_admin=False) is True
    assert can_write("bob", "private", None, [], is_admin=False) is False
    assert can_read("bob", "private", None, [], is_admin=True) is True

    # Private blocks non-owners even with grants.
    assert can_read("bob", "private", "alice", {"alice": "write"}) is False
    assert can_write("bob", "private", "alice", {"alice": "write"}) is False

    # Public allows read but NOT write.
    assert can_read("bob", "public", "alice", []) is True
    assert can_write("bob", "public", "alice", []) is False

    # Shared respects grant permission across formats.
    assert can_read("bob", "shared", "alice", {}) is False
    assert can_read("bob", "shared", "alice", {"alice": "read"}) is True
    assert can_write("bob", "shared", "alice", {"alice": "read"}) is False
    assert can_write("bob", "shared", "alice", {"alice": "write"}) is True
    assert can_read("bob", "shared", "alice", [{"grantee_principal_id": "alice", "permission": "read"}]) is True
    assert can_write("bob", "shared", "alice", ["write"]) is True
    assert can_read("bob", "shared", "alice", ["read"]) is True
    assert can_write("bob", "shared", "alice", ["read"]) is False


def test_sqlite_legacy_migration_rebuilds_sha256_unique(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_memory.db"
    digest = hashlib.sha256(b"note\nLegacy Title\nLegacy Body").hexdigest()
    with sqlite3.connect(str(db_path)) as con:
        con.executescript(
            """
            CREATE TABLE memory (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uid TEXT UNIQUE NOT NULL,
                ts TEXT NOT NULL,
                scope TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                sha256 TEXT UNIQUE NOT NULL,
                idempotency_key TEXT UNIQUE,
                src TEXT NOT NULL DEFAULT 'mcp',
                status TEXT NOT NULL DEFAULT 'active',
                supersedes_uid TEXT,
                superseded_by_uid TEXT,
                created_at TEXT NOT NULL
            );
            CREATE VIRTUAL TABLE memory_fts USING fts5(title, body, content='memory', content_rowid='id', tokenize='unicode61');
            CREATE TABLE memory_vec (
                memory_id INTEGER PRIMARY KEY REFERENCES memory(id) ON DELETE CASCADE,
                model TEXT NOT NULL, dim INTEGER NOT NULL, vec BLOB NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE memory_link (
                src_id INTEGER NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
                dst_id INTEGER NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
                similarity REAL NOT NULL, kind TEXT NOT NULL DEFAULT 'semantic', created_at TEXT NOT NULL,
                PRIMARY KEY (src_id, dst_id)
            );
            """
        )
        con.execute(
            """
            INSERT INTO memory (uid, ts, scope, title, body, sha256, idempotency_key, src, status, created_at)
            VALUES ('leg0000001', '2026-01-01', 'note', 'Legacy Title', 'Legacy Body', ?, NULL, 'mcp', 'active', '2026-01-01T00:00:00Z')
            """,
            (digest,),
        )
        con.execute(
            """
            INSERT INTO memory (uid, ts, scope, title, body, sha256, idempotency_key, src, status, created_at)
            VALUES ('leg0000002', '2026-01-02', 'note', 'Second Title', 'Second Body', 'deadbeef00', NULL, 'mcp', 'active', '2026-01-02T00:00:00Z')
            """
        )
        con.execute(
            "INSERT INTO memory_vec (memory_id, model, dim, vec, created_at) VALUES (1, 'dummy', 1, X'0000803F', '2026-01-01T00:00:00Z')"
        )
        con.execute(
            "INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at) VALUES (1, 2, 0.9, 'semantic', '2026-01-01T00:00:00Z')"
        )

    store = MemoryStore(db_path)
    legacy = store.get("leg0000001")
    assert legacy["owner_id"] == "default"
    assert legacy["visibility"] == "private"
    assert store.search("Legacy")["count"] == 1
    assert store.stats()["links"] == 1
    assert store.stats()["embedded"] == 1

    # Two distinct owners can now store the exact same content.
    a = store.append("Legacy Title", "Legacy Body", scope="journal", owner_id="alice")
    b = store.append("Legacy Title", "Legacy Body", scope="journal", owner_id="bob")
    assert a["created"] is True
    assert b["created"] is True
    assert a["uid"] != b["uid"]


def test_postgres_legacy_migration_drops_single_sha256_unique() -> None:
    if not TEST_DB_URL:
        pytest.skip("AGENT_VAULT_TEST_DATABASE_URL is not set")
    schema = f"avm_v06_mig_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute(f'CREATE SCHEMA "{schema}"')
    schema_url = _schema_url(TEST_DB_URL, schema)
    try:
        digest = hashlib.sha256(b"note\nLegacy PG\nBody PG").hexdigest()
        with psycopg.connect(schema_url) as con:
            con.execute(
                """
                CREATE TABLE memory (
                    id BIGSERIAL PRIMARY KEY,
                    uid TEXT UNIQUE NOT NULL,
                    ts TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    sha256 TEXT UNIQUE NOT NULL,
                    idempotency_key TEXT UNIQUE,
                    src TEXT NOT NULL DEFAULT 'mcp',
                    created_at TEXT NOT NULL,
                    tsv TSVECTOR GENERATED ALWAYS AS (
                        setweight(to_tsvector('simple', coalesce(title, '')), 'A') ||
                        setweight(to_tsvector('simple', coalesce(body, '')), 'B')
                    ) STORED,
                    embedding vector(8),
                    embedding_model TEXT
                )
                """
            )
            con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, src, created_at)
                VALUES ('pgleg00001', '2026-01-01', 'note', 'Legacy PG', 'Body PG', %s, 'mcp', '2026-01-01T00:00:00Z')
                """,
                (digest,),
            )
            con.commit()

        store = PostgresMemoryStore(database_url=schema_url, embedding_dim=8)
        row = store.get("pgleg00001")
        assert row["owner_id"] == "default"
        assert row["visibility"] == "private"

        a = store.append("Legacy PG", "Body PG", scope="journal", owner_id="alice")
        b = store.append("Legacy PG", "Body PG", scope="journal", owner_id="bob")
        assert a["created"] is True
        assert b["created"] is True
        assert a["uid"] != b["uid"]
    finally:
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def test_store_composite_sha256_and_isolation(vault_backend: tuple[str, Any, Any, Any, dict[str, Any]]) -> None:
    _backend, mem, ast, auth, _extra = vault_backend
    alice = auth.create_principal("alice", display_name="Alice")
    bob = auth.create_principal("bob", display_name="Bob")

    # Identical content allowed across different owners, deduplicated per owner.
    a1 = mem.append("Shared Idea", "Same exact body text", scope="journal", owner_id=alice["id"], visibility="private")
    a2 = mem.append("Shared Idea", "Same exact body text", scope="journal", owner_id=alice["id"], visibility="private")
    b1 = mem.append("Shared Idea", "Same exact body text", scope="journal", owner_id=bob["id"], visibility="private")
    assert a1["created"] is True
    assert a2["created"] is False and a2["reason"] == "sha256"
    assert b1["created"] is True
    assert a1["uid"] != b1["uid"]

    # Bob creates public and shared memories.
    bob_pub = mem.append("Bob Public", "Public beacon alpha", scope="journal", owner_id=bob["id"], visibility="public")
    bob_sh = mem.append("Bob Shared", "Shared beacon beta", scope="journal", owner_id=bob["id"], visibility="shared")

    # Alice cannot read/search/index/digest Bob's private or ungranted shared memories.
    with pytest.raises(PermissionError):
        mem.get(b1["uid"], principal_id=alice["id"])
    with pytest.raises(PermissionError):
        mem.get(bob_sh["uid"], principal_id=alice["id"])
    with pytest.raises(PermissionError):
        mem.around(b1["uid"], principal_id=alice["id"])
    with pytest.raises(PermissionError):
        mem.supersede(bob_pub["uid"], body="hijack", principal_id=alice["id"])

    alice_idx = mem.index(principal_id=alice["id"])
    alice_uids = {e["uid"] for e in alice_idx["entries"]}
    assert alice_uids == {a1["uid"], bob_pub["uid"]}
    assert alice_idx["total"] == 2

    alice_dig = mem.digest(principal_id=alice["id"])
    assert all(e["uid"] in {a1["uid"], bob_pub["uid"]} for e in alice_dig["digest"])

    alice_search = mem.search("beacon", mode="lexical", principal_id=alice["id"])
    assert {r["uid"] for r in alice_search["results"]} == {bob_pub["uid"]}

    # Grant read access to Alice on Bob's shared memory -> visible, still not writable.
    mem.grant_access("memory", bob_sh["uid"], alice["id"], permission="read")
    assert mem.get(bob_sh["uid"], principal_id=alice["id"])["uid"] == bob_sh["uid"]
    assert {r["uid"] for r in mem.search("beacon", mode="lexical", principal_id=alice["id"])["results"]} == {
        bob_pub["uid"],
        bob_sh["uid"],
    }
    with pytest.raises(PermissionError):
        mem.supersede(bob_sh["uid"], body="no write yet", principal_id=alice["id"])

    # Upgrade to write -> supersede succeeds, preserving owner_id and inheriting grant.
    mem.grant_access("memory", bob_sh["uid"], alice["id"], permission="write")
    rev = mem.supersede(bob_sh["uid"], body="Shared beacon beta v2", principal_id=alice["id"])
    assert rev["owner_id"] == bob["id"]
    assert rev["visibility"] == "shared"
    assert mem.get(rev["uid"], principal_id=alice["id"])["body"] == "Shared beacon beta v2"

    # Revoke removes visibility again.
    rev_res = mem.revoke_access("memory", rev["uid"], alice["id"])
    assert rev_res["revoked"] is True
    with pytest.raises(PermissionError):
        mem.get(rev["uid"], principal_id=alice["id"])

    # Legacy/admin sees every active memory.
    admin_idx = mem.index(is_admin=True)
    assert admin_idx["total"] == 4
    assert mem.get(b1["uid"], is_admin=True)["uid"] == b1["uid"]

    # Asset isolation checks.
    f_priv = ast.save_upload("bob_secret.txt", b"top secret bytes", owner_id=bob["id"])
    f_pub = ast.save_upload("bob_open.txt", b"open bytes", owner_id=bob["id"])
    f_sh = ast.save_upload("bob_team.txt", b"team bytes", owner_id=bob["id"])

    ast_priv = ast.register("Bob Secret Asset", [{"rel_path": f_priv["rel_path"]}], description="secretword", owner_id=bob["id"], visibility="private")
    ast_pub = ast.register("Bob Public Asset", [{"rel_path": f_pub["rel_path"]}], description="openword", owner_id=bob["id"], visibility="public")
    ast_sh = ast.register("Bob Shared Asset", [{"rel_path": f_sh["rel_path"]}], description="teamword", owner_id=bob["id"], visibility="shared")

    assert {e["uid"] for e in ast.list_entries(principal_id=alice["id"])["entries"]} == {ast_pub["uid"]}
    assert ast.list_entries(principal_id=alice["id"])["total"] == 1
    assert ast.search("secretword", principal_id=alice["id"])["count"] == 0
    with pytest.raises(PermissionError):
        ast.get(ast_priv["uid"], principal_id=alice["id"])
    with pytest.raises(PermissionError):
        ast.get(ast_sh["uid"], principal_id=alice["id"])

    bob_priv_media_id = ast.get(ast_priv["uid"], is_admin=True)["media"][0]["media_id"]
    with pytest.raises(PermissionError):
        ast.create_signed_token(bob_priv_media_id, principal_id=alice["id"])

    ast.grant_access("asset", ast_sh["uid"], alice["id"], permission="read")
    assert ast.get(ast_sh["uid"], principal_id=alice["id"])["uid"] == ast_sh["uid"]
    assert ast.search("teamword", principal_id=alice["id"])["count"] == 1
    assert len(ast.list_grants("asset", ast_sh["uid"])) == 1

    ast.revoke_access("asset", ast_sh["uid"], alice["id"])
    with pytest.raises(PermissionError):
        ast.get(ast_sh["uid"], principal_id=alice["id"])

    # Admin/legacy sees all 3 assets.
    assert ast.list_entries(is_admin=True)["total"] == 3


@pytest.mark.parametrize("backend_kind", ["sqlite", "postgres"])
def test_e2e_http_multiuser_and_remote_cli(
    backend_kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    schema: str | None = None
    db_url = ""
    if backend_kind == "postgres":
        if not TEST_DB_URL:
            pytest.skip("AGENT_VAULT_TEST_DATABASE_URL is not set")
        schema = f"avm_v06_e2e_{uuid.uuid4().hex[:12]}"
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'CREATE SCHEMA "{schema}"')
        db_url = _schema_url(TEST_DB_URL, schema)

    admin_token = "static-admin-token-e2e"
    base_url, app, server, thread = _start_server(tmp_path / "srv", database_url=db_url, admin_token=admin_token)
    try:
        auth = app.state.auth_store
        auth.create_principal("alice", display_name="Alice")
        bob = auth.create_principal("bob", display_name="Bob")
        app.state.memory_store.create_tag(bob["id"], "cli", "CLI operations")
        app.state.memory_store.create_tag(bob["id"], "remote", "Remote vault operations")
        alice_tok = auth.create_token("alice", "alice-laptop", scopes=("read", "write"))["token"]
        bob_tok = auth.create_token("bob", "bob-laptop", scopes=("read", "write"))["token"]
        pair_code = auth.create_pairing_code("bob", "bob-cli", scopes=("read", "write"))["code"]

        with httpx.Client(base_url=base_url, timeout=15.0) as client:
            alice_h = _init_mcp_session(client, alice_tok)
            bob_h = _init_mcp_session(client, bob_tok)
            leg_h = _init_mcp_session(client, admin_token)

            err, a_priv = _mcp_tool(
                client, alice_h, "memory_append",
                {"title": "Alice Private", "body": "Private orchid secret", "scope": "journal", "visibility": "private"},
            )
            assert not err
            err, a_shared = _mcp_tool(
                client, alice_h, "memory_append",
                {"title": "Alice Shared", "body": "Shared orchid plan", "scope": "journal", "visibility": "shared"},
            )
            assert not err
            err, a_pub = _mcp_tool(
                client, alice_h, "memory_append",
                {"title": "Alice Public", "body": "Public orchid announcement", "scope": "journal", "visibility": "public"},
            )
            assert not err
            err, a_asset = _mcp_tool(
                client, alice_h, "asset_upload",
                {
                    "filename": "shared_note.txt",
                    "title": "Alice Shared File",
                    "description": "sharedassetkeyword",
                    "content_text": "hello shared world",
                    "visibility": "shared",
                },
            )
            assert not err

            # Bob cannot see Alice's private or ungranted shared memories/assets.
            err, bob_search = _mcp_tool(client, bob_h, "memory_search", {"query": "orchid"})
            assert not err
            assert {r["uid"] for r in bob_search["results"]} == {a_pub["uid"]}

            err, bob_get_priv = _mcp_tool(client, bob_h, "memory_get", {"uid": a_priv["uid"]})
            assert err

            err, bob_asset_list = _mcp_tool(client, bob_h, "asset_list", {})
            assert not err
            assert bob_asset_list["total"] == 0

            # Bob cannot grant access on Alice's resource.
            err, _ = _mcp_tool(
                client, bob_h, "resource_grant",
                {"resource_type": "memory", "resource_uid": a_shared["uid"], "principal_slug": "bob", "permission": "read"},
            )
            assert err

            # Alice grants Bob read access to shared memory and asset.
            err, g_mem = _mcp_tool(
                client, alice_h, "resource_grant",
                {"resource_type": "memory", "resource_uid": a_shared["uid"], "principal_slug": "bob", "permission": "read"},
            )
            assert not err and g_mem["granted"] is True and g_mem["principal_slug"] == "bob"

            err, g_ast = _mcp_tool(
                client, alice_h, "resource_grant",
                {"resource_type": "asset", "resource_uid": a_asset["uid"], "principal_slug": "bob", "permission": "read"},
            )
            assert not err and g_ast["granted"] is True

            err, grants_info = _mcp_tool(
                client, alice_h, "resource_grants",
                {"resource_type": "memory", "resource_uid": a_shared["uid"]},
            )
            assert not err and grants_info["count"] == 1
            assert grants_info["grants"][0]["principal_slug"] == "bob"

            # Bob now sees shared memory & shared asset.
            err, bob_search2 = _mcp_tool(client, bob_h, "memory_search", {"query": "orchid"})
            assert not err
            assert {r["uid"] for r in bob_search2["results"]} == {a_pub["uid"], a_shared["uid"]}

            err, bob_get_ast = _mcp_tool(client, bob_h, "asset_get", {"uid": a_asset["uid"]})
            assert not err and bob_get_ast["uid"] == a_asset["uid"]

            # Alice revokes both grants -> hidden from Bob again.
            err, rv_mem = _mcp_tool(
                client, alice_h, "resource_revoke",
                {"resource_type": "memory", "resource_uid": a_shared["uid"], "principal_slug": "bob"},
            )
            assert not err and rv_mem["revoked"] is True
            err, rv_ast = _mcp_tool(
                client, alice_h, "resource_revoke",
                {"resource_type": "asset", "resource_uid": a_asset["uid"], "principal_slug": "bob"},
            )
            assert not err and rv_ast["revoked"] is True

            err, _ = _mcp_tool(client, bob_h, "memory_get", {"uid": a_shared["uid"]})
            assert err
            err, _ = _mcp_tool(client, bob_h, "asset_get", {"uid": a_asset["uid"]})
            assert err

            # Legacy token sees everything.
            err, leg_idx = _mcp_tool(client, leg_h, "memory_index", {})
            assert not err
            leg_uids = {e["uid"] for e in leg_idx["entries"]}
            assert {a_priv["uid"], a_shared["uid"], a_pub["uid"]}.issubset(leg_uids)

        # Agnostic remote CLI tests against loopback server.
        profiles_file = tmp_path / "cfg" / "profiles.json"
        monkeypatch.setenv("AGENT_VAULT_PROFILES_FILE", str(profiles_file))
        monkeypatch.delenv("AGENT_VAULT_URL", raising=False)
        monkeypatch.delenv("AGENT_VAULT_TOKEN", raising=False)

        assert cli_mod.main(["remote", "profile", "set", "alice", "--url", base_url, "--token", alice_tok]) == 0
        prof_out = json.loads(capsys.readouterr().out)
        assert prof_out["saved"] is True and prof_out["is_default"] is True

        assert cli_mod.main(["remote", "profile", "list"]) == 0
        plist = json.loads(capsys.readouterr().out)
        assert plist["count"] == 1
        assert alice_tok not in json.dumps(plist)

        assert cli_mod.main(["remote", "pair", "--url", base_url, "--code", pair_code, "--profile", "bob-paired"]) == 0
        paired = json.loads(capsys.readouterr().out)
        assert paired["paired"] is True and paired["principal_slug"] == "bob"

        assert cli_mod.main(["remote", "profile", "use", "bob-paired"]) == 0
        used = json.loads(capsys.readouterr().out)
        assert used["default_profile"] == "bob-paired"

        assert cli_mod.main(["remote", "health"]) == 0
        health = json.loads(capsys.readouterr().out)
        assert health["status"] == "ok"

        assert cli_mod.main([
            "remote", "memory", "append",
            "--title", "Bob CLI Note",
            "--body", "Written via agnostic remote CLI",
            "--tags", "cli,remote",
            "--visibility", "private",
        ]) == 0
        b_cli_mem = json.loads(capsys.readouterr().out)
        assert b_cli_mem["created"] is True and b_cli_mem["visibility"] == "private"

        assert cli_mod.main(["remote", "memory", "index"]) == 0
        b_idx = json.loads(capsys.readouterr().out)
        assert any(e["uid"] == b_cli_mem["uid"] for e in b_idx["entries"])

        assert cli_mod.main(["remote", "memory", "digest"]) == 0
        b_dig = json.loads(capsys.readouterr().out)
        assert b_dig["count"] >= 1

        assert cli_mod.main(["remote", "memory", "search", "agnostic"]) == 0
        b_srch = json.loads(capsys.readouterr().out)
        assert any(r["uid"] == b_cli_mem["uid"] for r in b_srch["results"])

        assert cli_mod.main(["remote", "memory", "get", b_cli_mem["uid"]]) == 0
        b_got = json.loads(capsys.readouterr().out)
        assert b_got["title"] == "Bob CLI Note"

        assert cli_mod.main([
            "remote", "memory", "supersede", b_cli_mem["uid"],
            "--body", "Updated via agnostic remote CLI v2",
        ]) == 0
        b_sup = json.loads(capsys.readouterr().out)
        assert b_sup["supersedes_uid"] == b_cli_mem["uid"]

        # Env var override works (overrides bob-paired profile to use alice's token).
        monkeypatch.setenv("AGENT_VAULT_TOKEN", alice_tok)
        assert cli_mod.main(["remote", "memory", "get", a_priv["uid"]]) == 0
        assert json.loads(capsys.readouterr().out)["uid"] == a_priv["uid"]
        monkeypatch.delenv("AGENT_VAULT_TOKEN", raising=False)

        upload_file = tmp_path / "cli_sample.txt"
        upload_file.write_text("remote cli uploaded payload", encoding="utf-8")
        assert cli_mod.main([
            "remote", "asset", "upload", str(upload_file),
            "--title", "CLI Sample File",
            "--description", "cliartifactword",
            "--tags", "cli",
            "--visibility", "public",
        ]) == 0
        up_res = json.loads(capsys.readouterr().out)
        assert up_res["visibility"] == "public"

        assert cli_mod.main(["remote", "asset", "list"]) == 0
        assert any(e["uid"] == up_res["uid"] for e in json.loads(capsys.readouterr().out)["entries"])

        assert cli_mod.main(["remote", "asset", "search", "cliartifactword"]) == 0
        assert any(r["uid"] == up_res["uid"] for r in json.loads(capsys.readouterr().out)["results"])

        assert cli_mod.main(["remote", "asset", "get", up_res["uid"]]) == 0
        assert json.loads(capsys.readouterr().out)["title"] == "CLI Sample File"

        assert cli_mod.main(["remote", "tags"]) == 0
        tags_res = json.loads(capsys.readouterr().out)
        assert tags_res["count"] >= 1
    finally:
        _stop_server(server, thread)
        if schema is not None:
            with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
                con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


@pytest.mark.parametrize("backend_kind", ["sqlite", "postgres"])
def test_v04_to_v06_zero_data_loss_and_transfer_owner(
    backend_kind: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Seed an authentic v0.4.0 schema, upgrade to v0.6.0, verify zero data loss, dry-run & live transfer-owner."""
    d1 = hashlib.sha256(b"note\nOrigin Memory\nOriginal episodic record").hexdigest()
    d2 = hashlib.sha256(b"note\nSuperseded Memory\nEarlier version text").hexdigest()
    d3 = hashlib.sha256(b"note\nRevised Memory\nCurrent version text").hexdigest()
    asset_bytes = b"preserved binary asset payload v040"
    asset_sha = hashlib.sha256(asset_bytes).hexdigest()

    assets_root = tmp_path / "assets"
    rel_path = "private/preserved_v040.bin"
    asset_file = assets_root / rel_path
    asset_file.parent.mkdir(parents=True, exist_ok=True)
    asset_file.write_bytes(asset_bytes)

    schema: str | None = None
    db_url = ""
    if backend_kind == "sqlite":
        db_dir = tmp_path / "db"
        db_dir.mkdir(parents=True, exist_ok=True)
        mem_db = db_dir / "memory.db"
        ast_db = db_dir / "assets.db"
        with sqlite3.connect(str(mem_db)) as con:
            con.executescript(
                """
                CREATE TABLE memory (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    uid TEXT UNIQUE NOT NULL,
                    ts TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    sha256 TEXT UNIQUE NOT NULL,
                    idempotency_key TEXT UNIQUE,
                    src TEXT NOT NULL DEFAULT 'mcp',
                    status TEXT NOT NULL DEFAULT 'active',
                    supersedes_uid TEXT,
                    superseded_by_uid TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE VIRTUAL TABLE memory_fts USING fts5(title, body, content='memory', content_rowid='id', tokenize='unicode61');
                CREATE TRIGGER memory_ai AFTER INSERT ON memory BEGIN
                    INSERT INTO memory_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
                END;
                CREATE TABLE memory_vec (
                    memory_id INTEGER PRIMARY KEY REFERENCES memory(id) ON DELETE CASCADE,
                    model TEXT NOT NULL, dim INTEGER NOT NULL, vec BLOB NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE memory_link (
                    src_id INTEGER NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
                    dst_id INTEGER NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
                    similarity REAL NOT NULL, kind TEXT NOT NULL DEFAULT 'semantic', created_at TEXT NOT NULL,
                    PRIMARY KEY (src_id, dst_id)
                );
                CREATE TABLE memory_asset (
                    memory_uid TEXT NOT NULL, asset_uid TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'attachment', created_at TEXT NOT NULL,
                    PRIMARY KEY (memory_uid, asset_uid)
                );
                CREATE TABLE tag_vocab (
                    tag TEXT PRIMARY KEY, canonical_tag TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'proposed', description TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE memory_tag (
                    memory_uid TEXT NOT NULL, tag TEXT NOT NULL, PRIMARY KEY (memory_uid, tag)
                );
                """
            )
            con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, idempotency_key, src, status, created_at)
                VALUES ('v04mem0001', '2026-01-01', 'note', 'Origin Memory', 'Original episodic record', ?, NULL, 'mcp', 'active', '2026-01-01T00:00:00Z')
                """,
                (d1,),
            )
            con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, idempotency_key, src, status, superseded_by_uid, created_at)
                VALUES ('v04mem0002', '2026-01-02', 'note', 'Superseded Memory', 'Earlier version text', ?, NULL, 'mcp', 'superseded', 'v04mem0003', '2026-01-02T00:00:00Z')
                """,
                (d2,),
            )
            con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, idempotency_key, src, status, supersedes_uid, created_at)
                VALUES ('v04mem0003', '2026-01-03', 'note', 'Revised Memory', 'Current version text', ?, NULL, 'mcp', 'active', 'v04mem0002', '2026-01-03T00:00:00Z')
                """,
                (d3,),
            )
            con.execute(
                "INSERT INTO memory_vec (memory_id, model, dim, vec, created_at) VALUES (1, 'test-emb', 1, X'0000803F', '2026-01-01T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at) VALUES (1, 3, 0.91, 'semantic', '2026-01-03T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO memory_asset (memory_uid, asset_uid, role, created_at) VALUES ('v04mem0001', 'v04ast0001', 'origin', '2026-01-01T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO memory_tag (memory_uid, tag) VALUES ('v04mem0001', 'milestone')"
            )
        with sqlite3.connect(str(ast_db)) as con:
            con.executescript(
                """
                CREATE TABLE asset_entry (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    uid TEXT UNIQUE NOT NULL,
                    collection TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'other',
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    ts TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE asset_media (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_id INTEGER NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
                    role TEXT NOT NULL DEFAULT 'file',
                    label TEXT NOT NULL DEFAULT '',
                    rel_path TEXT NOT NULL,
                    mime_type TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE asset_tag (
                    entry_id INTEGER NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
                    tag TEXT NOT NULL,
                    PRIMARY KEY (entry_id, tag)
                );
                CREATE VIRTUAL TABLE asset_fts USING fts5(title, description, collection, content='asset_entry', content_rowid='id', tokenize='unicode61');
                CREATE TRIGGER asset_ai AFTER INSERT ON asset_entry BEGIN
                    INSERT INTO asset_fts(rowid, title, description, collection) VALUES (new.id, new.title, new.description, new.collection);
                END;
                """
            )
            con.execute(
                """
                INSERT INTO asset_entry (uid, collection, kind, title, description, ts, created_at)
                VALUES ('v04ast0001', 'private', 'other', 'Preserved Asset', 'v040 binary asset', '2026-01-01', '2026-01-01T00:00:00Z')
                """
            )
            con.execute(
                """
                INSERT INTO asset_media (entry_id, role, label, rel_path, mime_type, sha256, size_bytes)
                VALUES (1, 'file', 'primary', ?, 'application/octet-stream', ?, ?)
                """,
                (rel_path, asset_sha, len(asset_bytes)),
            )
            con.execute("INSERT INTO asset_tag (entry_id, tag) VALUES (1, 'archive')")

        monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(tmp_path))
        monkeypatch.delenv("AGENT_VAULT_DATABASE_URL", raising=False)
        monkeypatch.setenv("AGENT_VAULT_EMBEDDING_PROVIDER", "none")
        monkeypatch.setenv("AGENT_VAULT_SIGNING_SECRET", "test-mig-secret")
        mem = MemoryStore(mem_db)
        ast = AssetStore(
            db_path=ast_db,
            assets_root=assets_root,
            signing_secret="test-mig-secret",
        )
        auth = AuthStore(db_dir / "auth.db")
    else:
        if not TEST_DB_URL:
            pytest.skip("AGENT_VAULT_TEST_DATABASE_URL is not set")
        schema = f"avm_v04_mig_{uuid.uuid4().hex[:12]}"
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'CREATE SCHEMA "{schema}"')
        db_url = _schema_url(TEST_DB_URL, schema)
        with psycopg.connect(db_url, autocommit=True) as con:
            con.execute("CREATE EXTENSION IF NOT EXISTS vector")
            con.execute(
                """
                CREATE TABLE memory (
                    id BIGSERIAL PRIMARY KEY,
                    uid TEXT UNIQUE NOT NULL,
                    ts TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    sha256 TEXT UNIQUE NOT NULL,
                    idempotency_key TEXT UNIQUE,
                    src TEXT NOT NULL DEFAULT 'mcp',
                    created_at TEXT NOT NULL,
                    tsv TSVECTOR GENERATED ALWAYS AS (
                        setweight(to_tsvector('simple', coalesce(title, '')), 'A') ||
                        setweight(to_tsvector('simple', coalesce(body, '')), 'B')
                    ) STORED,
                    embedding vector(8),
                    embedding_model TEXT,
                    status TEXT NOT NULL DEFAULT 'active',
                    supersedes_uid TEXT,
                    superseded_by_uid TEXT
                );
                CREATE TABLE memory_link (
                    src_id BIGINT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
                    dst_id BIGINT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
                    similarity REAL NOT NULL, kind TEXT NOT NULL DEFAULT 'semantic', created_at TEXT NOT NULL,
                    PRIMARY KEY (src_id, dst_id)
                );
                CREATE TABLE memory_asset (
                    memory_uid TEXT NOT NULL, asset_uid TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'attachment', created_at TEXT NOT NULL,
                    PRIMARY KEY (memory_uid, asset_uid)
                );
                CREATE TABLE tag_vocab (
                    tag TEXT PRIMARY KEY, canonical_tag TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'proposed', description TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE memory_tag (
                    memory_uid TEXT NOT NULL, tag TEXT NOT NULL, PRIMARY KEY (memory_uid, tag)
                );
                CREATE TABLE asset_entry (
                    id BIGSERIAL PRIMARY KEY,
                    uid TEXT UNIQUE NOT NULL,
                    collection TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'other',
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    tags_text TEXT NOT NULL DEFAULT '',
                    ts TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    tsv TSVECTOR GENERATED ALWAYS AS (
                        setweight(to_tsvector('simple', coalesce(title, '')), 'A') ||
                        setweight(to_tsvector('simple', coalesce(tags_text, '')), 'B') ||
                        setweight(to_tsvector('simple', coalesce(description, '')), 'C')
                    ) STORED,
                    embedding vector(8),
                    embedding_model TEXT
                );
                CREATE TABLE asset_media (
                    id BIGSERIAL PRIMARY KEY,
                    entry_id BIGINT NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
                    role TEXT NOT NULL DEFAULT 'file',
                    label TEXT NOT NULL DEFAULT '',
                    rel_path TEXT NOT NULL,
                    mime_type TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size_bytes BIGINT NOT NULL DEFAULT 0,
                    UNIQUE(entry_id, rel_path)
                );
                CREATE TABLE asset_tag (
                    entry_id BIGINT NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
                    tag TEXT NOT NULL,
                    PRIMARY KEY (entry_id, tag)
                );
                """
            )
            con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, src, created_at, embedding, embedding_model, status)
                VALUES ('v04mem0001', '2026-01-01', 'note', 'Origin Memory', 'Original episodic record', %s, 'mcp', '2026-01-01T00:00:00Z', '[1,0,0,0,0,0,0,0]', 'test-emb', 'active')
                """,
                (d1,),
            )
            con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, src, created_at, status, superseded_by_uid)
                VALUES ('v04mem0002', '2026-01-02', 'note', 'Superseded Memory', 'Earlier version text', %s, 'mcp', '2026-01-02T00:00:00Z', 'superseded', 'v04mem0003')
                """,
                (d2,),
            )
            con.execute(
                """
                INSERT INTO memory (uid, ts, scope, title, body, sha256, src, created_at, status, supersedes_uid)
                VALUES ('v04mem0003', '2026-01-03', 'note', 'Revised Memory', 'Current version text', %s, 'mcp', '2026-01-03T00:00:00Z', 'active', 'v04mem0002')
                """,
                (d3,),
            )
            con.execute(
                "INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at) VALUES (1, 3, 0.91, 'semantic', '2026-01-03T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO memory_asset (memory_uid, asset_uid, role, created_at) VALUES ('v04mem0001', 'v04ast0001', 'origin', '2026-01-01T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO memory_tag (memory_uid, tag) VALUES ('v04mem0001', 'milestone')"
            )
            con.execute(
                """
                INSERT INTO asset_entry (uid, collection, kind, title, description, tags_text, ts, created_at)
                VALUES ('v04ast0001', 'private', 'other', 'Preserved Asset', 'v040 binary asset', 'archive', '2026-01-01', '2026-01-01T00:00:00Z')
                """
            )
            con.execute(
                """
                INSERT INTO asset_media (entry_id, role, label, rel_path, mime_type, sha256, size_bytes)
                VALUES (1, 'file', 'primary', %s, 'application/octet-stream', %s, %s)
                """,
                (rel_path, asset_sha, len(asset_bytes)),
            )
            con.execute("INSERT INTO asset_tag (entry_id, tag) VALUES (1, 'archive')")

        monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(tmp_path))
        monkeypatch.setenv("AGENT_VAULT_DATABASE_URL", db_url)
        monkeypatch.setenv("AGENT_VAULT_EMBEDDING_PROVIDER", "none")
        monkeypatch.setenv("AGENT_VAULT_EMBEDDING_DIM", "8")
        monkeypatch.setenv("AGENT_VAULT_SIGNING_SECRET", "test-mig-secret")
        mem = PostgresMemoryStore(database_url=db_url, embedding_dim=8)
        ast = PostgresAssetStore(
            database_url=db_url,
            assets_root=assets_root,
            signing_secret="test-mig-secret",
            embedding_dim=8,
        )
        auth = PostgresAuthStore(database_url=db_url)

    try:
        owner = auth.create_principal("primary", display_name="Primary Owner", role="agent")
        other = auth.create_principal("guest", display_name="Guest User", role="agent")

        # 1. Immediately after v0.6.0 migration, all rows exist under owner_id='default' with links/tags/assets intact.
        admin_idx = mem.index(is_admin=True)
        assert {e["uid"] for e in admin_idx["entries"]} == {"v04mem0001", "v04mem0003"}
        m1 = mem.get("v04mem0001", is_admin=True)
        assert m1["owner_id"] == "default"
        assert m1["tags"] == ["milestone"]
        assert any(a["asset_uid"] == "v04ast0001" for a in m1.get("asset_links", []))
        m3 = mem.get("v04mem0003", is_admin=True)
        assert m3["supersedes_uid"] == "v04mem0002"
        m2 = mem.get("v04mem0002", is_admin=True)
        assert m2["superseded_by_uid"] == "v04mem0003"
        rel = mem.related("v04mem0001", is_admin=True)
        assert any(r["uid"] == "v04mem0003" for r in rel["related"])
        a1 = ast.get("v04ast0001", is_admin=True)
        assert a1["owner_id"] == "default"
        assert a1["tags"] == ["archive"]
        assert a1["media"][0]["sha256"] == asset_sha

        # Non-admin principals cannot read default private rows prior to transfer.
        assert mem.index(principal_id=owner["id"])["total"] == 0
        assert ast.list_entries(principal_id=owner["id"])["total"] == 0

        # 2. Dry-run transfer-owner reports exact counts without mutating any row.
        assert cli_mod.main(["transfer-owner", "--to", "primary", "--dry-run"]) == 0
        dry_out = json.loads(capsys.readouterr().out)
        assert dry_out["dry_run"] is True
        assert dry_out["from_owner_id"] == "default"
        assert dry_out["to_principal_id"] == owner["id"]
        assert dry_out["memory"] == {"matched": 3, "updated": 0, "skipped_conflicts": 0}
        assert dry_out["assets"] == {"matched": 1, "updated": 0}
        assert mem.get("v04mem0001", is_admin=True)["owner_id"] == "default"
        assert ast.get("v04ast0001", is_admin=True)["owner_id"] == "default"

        # 3. Live transfer-owner transfers all 3 memories (including superseded) and 1 asset with zero data loss.
        assert cli_mod.main(["transfer-owner", "--to", "primary"]) == 0
        live_out = json.loads(capsys.readouterr().out)
        assert live_out["dry_run"] is False
        assert live_out["memory"] == {"matched": 3, "updated": 3, "skipped_conflicts": 0}
        assert live_out["assets"] == {"matched": 1, "updated": 1}

        # Owner sees all migrated memories, vectors/links/tags, superseded chain, and asset SHA-256.
        owner_idx = mem.index(principal_id=owner["id"])
        assert {e["uid"] for e in owner_idx["entries"]} == {"v04mem0001", "v04mem0003"}
        owner_m1 = mem.get("v04mem0001", principal_id=owner["id"])
        assert owner_m1["owner_id"] == owner["id"]
        assert owner_m1["tags"] == ["milestone"]
        assert any(a["asset_uid"] == "v04ast0001" for a in owner_m1.get("asset_links", []))
        assert mem.get("v04mem0002", principal_id=owner["id"])["superseded_by_uid"] == "v04mem0003"
        assert any(r["uid"] == "v04mem0003" for r in mem.related("v04mem0001", principal_id=owner["id"])["related"])
        owner_a1 = ast.get("v04ast0001", principal_id=owner["id"])
        assert owner_a1["owner_id"] == owner["id"]
        assert owner_a1["media"][0]["sha256"] == asset_sha

        # Second principal stays strictly isolated from migrated private data.
        assert mem.index(principal_id=other["id"])["total"] == 0
        assert ast.list_entries(principal_id=other["id"])["total"] == 0
        with pytest.raises(PermissionError):
            mem.get("v04mem0001", principal_id=other["id"])
        with pytest.raises(PermissionError):
            ast.get("v04ast0001", principal_id=other["id"])

        # Confirm embedding vector row itself survived intact.
        if backend_kind == "sqlite":
            with sqlite3.connect(str(tmp_path / "db" / "memory.db")) as con:
                row = con.execute("SELECT dim, model FROM memory_vec WHERE memory_id = 1").fetchone()
                assert row == (1, "test-emb")
        else:
            with psycopg.connect(db_url) as con:
                row = con.execute("SELECT embedding_model FROM memory WHERE uid = 'v04mem0001'").fetchone()
                assert row == ("test-emb",)
    finally:
        if schema is not None:
            with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
                con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def test_remote_cli_device_login_flow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Exercise `agent-vault remote login` end-to-end against loopback RFC 8628 Device Flow."""
    import re as _re

    admin_token = "static-device-login-master"
    base_url, app, server, thread = _start_server(tmp_path / "srv", admin_token=admin_token)
    try:
        from agent_vault_mcp.oauth import hash_password as _hash_pw

        auth = app.state.auth_store
        auth.create_principal("devuser", display_name="Device User", role="agent")
        auth.set_principal_password("devuser", _hash_pw("correct-horse-battery-staple"))
        auth_mem = app.state.memory_store
        created = auth_mem.append(
            title="Device Flow Memory",
            body="Accessible via OAuth device login profile",
            scope="journal",
            owner_id=auth.get_principal_by_slug("devuser")["id"],
            visibility="private",
        )

        profiles_file = tmp_path / "cfg" / "profiles.json"
        monkeypatch.setenv("AGENT_VAULT_PROFILES_FILE", str(profiles_file))
        monkeypatch.delenv("AGENT_VAULT_URL", raising=False)
        monkeypatch.delenv("AGENT_VAULT_TOKEN", raising=False)

        import sys as _sys

        captured_code: list[str] = []
        code_ready = threading.Event()
        real_stderr = _sys.stderr

        class _StderrTap:
            def write(self, s: str) -> int:
                m_code = _re.search(r"user_code=([A-Z0-9-]+)", s)
                if m_code and not captured_code:
                    captured_code.append(m_code.group(1))
                    code_ready.set()
                return real_stderr.write(s)

            def flush(self) -> None:
                real_stderr.flush()

        monkeypatch.setattr(_sys, "stderr", _StderrTap())

        def _approve_in_browser() -> None:
            assert code_ready.wait(timeout=10.0), "Device code was never printed to stderr"
            user_code = captured_code[0]
            with httpx.Client(base_url=base_url, timeout=10.0, follow_redirects=False) as client:
                login_get = client.get("/login?next=/device")
                assert login_get.status_code == 200
                m_csrf = _re.search(r"name='csrf'\s+value='([^']+)'", login_get.text)
                assert m_csrf, f"Login CSRF not found: {login_get.text[:300]}"
                login_post = client.post(
                    "/login",
                    data={
                        "csrf": m_csrf.group(1),
                        "username": "devuser",
                        "password": "correct-horse-battery-staple",
                        "next": "/device",
                    },
                )
                assert login_post.status_code in (302, 303), login_post.text

                dev_get = client.get(f"/device?user_code={user_code}")
                assert dev_get.status_code == 200
                m2 = _re.search(r"name='csrf'\s+value='([^']+)'", dev_get.text)
                assert m2
                dev_post = client.post(
                    "/device",
                    data={"user_code": user_code, "decision": "approve", "csrf": m2.group(1)},
                )
                assert dev_post.status_code == 200, dev_post.text

        approver = threading.Thread(target=_approve_in_browser, daemon=True)
        approver.start()

        rc = cli_mod.main([
            "remote", "login",
            "--url", base_url,
            "--profile", "dev-oauth",
            "--poll-interval", "0.1",
            "--timeout", "15",
        ])
        approver.join(timeout=10.0)
        assert rc == 0
        login_out = json.loads(capsys.readouterr().out)
        assert login_out["logged_in"] is True
        assert login_out["profile"] == "dev-oauth"

        saved = json.loads(profiles_file.read_text(encoding="utf-8"))
        assert saved["profiles"]["dev-oauth"]["token"].startswith("avm_")
        assert saved["profiles"]["dev-oauth"]["refresh_token"]

        assert cli_mod.main(["remote", "memory", "index"]) == 0
        idx_out = json.loads(capsys.readouterr().out)
        assert any(e["uid"] == created["uid"] for e in idx_out["entries"])
    finally:
        _stop_server(server, thread)


def test_memory_graph_parity_and_isolation(
    vault_backend: tuple[str, Any, Any, Any, dict[str, Any]],
) -> None:
    """Verify memory.graph() single-query semantics, threshold filtering, and strict scope isolation."""
    from agent_vault_mcp.auth import AuthContext
    from agent_vault_mcp.multiuser import is_admin_context

    backend, mem, _ast, auth, _extra = vault_backend
    alice = auth.create_principal("alice", display_name="Alice", role="admin")
    bob = auth.create_principal("bob", display_name="Bob", role="agent")

    # Token-scope strictness: admin ROLE with only read/write scopes is NOT cross-tenant admin.
    rw_admin_role = AuthContext(alice["id"], "alice", "admin", "t1", "rw", frozenset({"read", "write"}))
    full_admin_scope = AuthContext(alice["id"], "alice", "admin", "t2", "ops", frozenset({"read", "write", "admin"}))
    assert is_admin_context(rw_admin_role) is False
    assert is_admin_context(full_admin_scope) is True
    assert is_admin_context(None) is False

    a1 = mem.append("Alice Graph One", "alpha star node", scope="journal", owner_id=alice["id"], visibility="private")
    a2 = mem.append("Alice Graph Two", "alpha comet node", scope="project", owner_id=alice["id"], visibility="private")
    b1 = mem.append("Bob Graph Secret", "beta hidden node", scope="journal", owner_id=bob["id"], visibility="private")

    with mem._connect() as con:
        if backend == "sqlite":
            a1_id = int(con.execute("SELECT id FROM memory WHERE uid = ?", (a1["uid"],)).fetchone()[0])
            a2_id = int(con.execute("SELECT id FROM memory WHERE uid = ?", (a2["uid"],)).fetchone()[0])
            b1_id = int(con.execute("SELECT id FROM memory WHERE uid = ?", (b1["uid"],)).fetchone()[0])
            con.execute(
                "INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at) VALUES (?, ?, 0.82, 'semantic', '2026-12-20T00:00:00Z')",
                (a1_id, a2_id),
            )
            con.execute(
                "INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at) VALUES (?, ?, 0.82, 'semantic', '2026-12-20T00:00:00Z')",
                (a2_id, a1_id),
            )
            con.execute(
                "INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at) VALUES (?, ?, 0.91, 'semantic', '2026-12-20T00:00:00Z')",
                (a1_id, b1_id),
            )
        else:
            a1_id = int(con.execute("SELECT id FROM memory WHERE uid = %s", (a1["uid"],)).fetchone()["id"])
            a2_id = int(con.execute("SELECT id FROM memory WHERE uid = %s", (a2["uid"],)).fetchone()["id"])
            b1_id = int(con.execute("SELECT id FROM memory WHERE uid = %s", (b1["uid"],)).fetchone()["id"])
            con.execute(
                "INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at) VALUES (%s, %s, 0.82, 'semantic', '2026-12-20T00:00:00Z')",
                (a1_id, a2_id),
            )
            con.execute(
                "INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at) VALUES (%s, %s, 0.82, 'semantic', '2026-12-20T00:00:00Z')",
                (a2_id, a1_id),
            )
            con.execute(
                "INSERT INTO memory_link (src_id, dst_id, similarity, kind, created_at) VALUES (%s, %s, 0.91, 'semantic', '2026-12-20T00:00:00Z')",
                (a1_id, b1_id),
            )
            con.commit()

    # Alice (non-admin token scope) sees only her 2 nodes and the 1 deduplicated edge between them.
    g_alice = mem.graph(principal_id=alice["id"], is_admin=False, min_similarity=0.5)
    assert g_alice["node_count"] == 2
    assert {n["uid"] for n in g_alice["nodes"]} == {a1["uid"], a2["uid"]}
    assert g_alice["edge_count"] == 1
    assert g_alice["has_semantic_graph"] is True
    assert g_alice["edges"][0]["similarity"] == pytest.approx(0.82)

    # Admin-scoped token sees all 3 nodes and both deduplicated undirected edges.
    g_admin = mem.graph(is_admin=True, min_similarity=0.5)
    assert g_admin["node_count"] == 3
    assert g_admin["edge_count"] == 2

    # High similarity threshold filters out the 0.82 edge.
    g_strict = mem.graph(is_admin=True, min_similarity=0.9)
    assert g_strict["edge_count"] == 1

    # Scope filter restricts nodes and drops cross-scope edges.
    g_note = mem.graph(is_admin=True, scope="journal", min_similarity=0.5)
    assert {n["uid"] for n in g_note["nodes"]} == {a1["uid"], b1["uid"]}
    assert g_note["edge_count"] == 1
