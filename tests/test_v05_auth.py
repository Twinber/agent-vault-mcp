"""Tests for v0.5.0 device-scoped authentication, dual-backend AuthStore, pairing, and scope enforcement."""

from __future__ import annotations

import json
import logging
import os
import socket
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx
import psycopg
import pytest
import uvicorn

from agent_vault_mcp import cli as cli_mod
from agent_vault_mcp import server as server_mod
from agent_vault_mcp.auth import (
    TOKEN_SCOPES,
    AuthContext,
    format_iso_utc,
    generate_pairing_code,
    generate_token,
    hash_token,
    static_token_auth_context,
    normalize_pairing_code,
    normalize_principal_slug,
    normalize_scopes,
    required_scope_for_tool,
)
from agent_vault_mcp.auth_store import AuthStore, PostgresAuthStore
from agent_vault_mcp.config import Settings

TEST_DB_URL = os.environ.get("AGENT_VAULT_TEST_DATABASE_URL", "").strip()


def _schema_url(base_url: str, schema: str) -> str:
    parsed = urlparse(base_url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    params["options"] = f"-csearch_path={schema},public"
    return urlunparse(parsed._replace(query=urlencode(params)))


@pytest.fixture(params=["sqlite", "postgres"])
def auth_backend(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[tuple[str, Any, dict[str, Any]]]:
    if request.param == "sqlite":
        db_path = tmp_path / "auth.db"
        store = AuthStore(db_path)
        yield "sqlite", store, {"db_path": db_path}
        return

    if not TEST_DB_URL:
        pytest.skip("AGENT_VAULT_TEST_DATABASE_URL is not set")
    schema = f"avm_v05_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute(f'CREATE SCHEMA "{schema}"')
    schema_url = _schema_url(TEST_DB_URL, schema)
    store = PostgresAuthStore(schema_url)
    try:
        yield "postgres", store, {"database_url": schema_url}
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
                "clientInfo": {"name": "pytest", "version": "0.5"},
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


def _start_server(
    tmp_path: Path,
    *,
    database_url: str = "",
    static_token: str = "static-admin-token",
    signing_secret: str = "",
) -> tuple[uvicorn.Server, threading.Thread, str, Settings]:
    port = _free_port()
    settings = Settings(
        token=static_token,
        signing_secret=signing_secret,
        data_dir=tmp_path / "data",
        public_url=f"http://127.0.0.1:{port}",
        allowed_hosts=["127.0.0.1:*", "localhost:*"],
        host="127.0.0.1",
        port=port,
        database_url=database_url,
    )
    app = server_mod.build_app(settings)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            if httpx.get(f"{base}/healthz", timeout=1.0).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    else:
        raise RuntimeError("Test server failed to start")
    return server, thread, base, settings


def _stop_server(server: uvicorn.Server, thread: threading.Thread) -> None:
    server.should_exit = True
    thread.join(timeout=5.0)


# ---------------------------------------------------------------------------
# Unit tests for auth primitives
# ---------------------------------------------------------------------------


def test_auth_primitives() -> None:
    assert TOKEN_SCOPES == ("read", "write", "admin")

    pt, digest = generate_token()
    assert pt.startswith("avm_")
    assert len(digest) == 64
    assert hash_token(pt) == digest
    assert pt != digest

    code, code_hash, expires_at = generate_pairing_code(ttl_seconds=120)
    assert "-" in code and len(code) == 9
    assert hash_token(normalize_pairing_code(f"  {code.lower().replace('-', ' ')}  ")) == code_hash
    assert expires_at.endswith("Z")

    assert normalize_principal_slug("  Agent-Alpha_01 ") == "agent-alpha_01"
    with pytest.raises(ValueError):
        normalize_principal_slug("bad slug!")

    assert normalize_scopes(["Read, write", "READ"]) == frozenset({"read", "write"})
    with pytest.raises(ValueError):
        normalize_scopes(["superadmin"])
    with pytest.raises(ValueError):
        normalize_scopes([])

    read_ctx = AuthContext("p1", "a", "agent", "t1", "laptop", frozenset({"read"}))
    assert read_ctx.has_scope("read") is True
    assert read_ctx.has_scope("write") is False
    assert read_ctx.has_scope("admin") is False

    admin_ctx = AuthContext("p1", "a", "admin", "t2", "ops", frozenset({"admin"}))
    assert admin_ctx.has_scope("read") is True
    assert admin_ctx.has_scope("write") is True
    assert admin_ctx.has_scope("admin") is True

    static_ctx = static_token_auth_context()
    assert static_ctx.is_static_token is True
    assert static_ctx.has_scope("admin") is True

    assert required_scope_for_tool("memory_search") == "read"
    assert required_scope_for_tool("memory_index") == "read"
    assert required_scope_for_tool("asset_list") == "read"
    assert required_scope_for_tool("memory_append") == "write"
    assert required_scope_for_tool("memory_supersede") == "write"
    assert required_scope_for_tool("memory_link_asset") == "write"
    assert required_scope_for_tool("memory_unlink_asset") == "write"
    assert required_scope_for_tool("asset_register") == "write"
    assert required_scope_for_tool("asset_upload") == "write"
    # Unknown tool fails closed to admin
    assert required_scope_for_tool("nonexistent_dangerous_tool") == "admin"


# ---------------------------------------------------------------------------
# Dual-backend AuthStore tests (SQLite + PostgreSQL)
# ---------------------------------------------------------------------------


def test_auth_store_hash_only_and_lifecycle(auth_backend: tuple[str, Any, dict[str, Any]]) -> None:
    backend, store, meta = auth_backend
    assert store.integrity_check() is True

    p = store.create_principal("agent-alpha", display_name="Agent Alpha", role="agent")
    assert p["slug"] == "agent-alpha"
    assert p["disabled_at"] is None
    assert store.get_principal_by_slug("AGENT-ALPHA")["id"] == p["id"]

    with pytest.raises(ValueError, match="already exists"):
        store.create_principal("agent-alpha")

    principals = store.list_principals()
    assert [x["slug"] for x in principals] == ["agent-alpha"]

    issued = store.create_token("agent-alpha", "laptop-main", scopes=["read", "write"], ttl_seconds=3600)
    plaintext = issued["token"]
    assert plaintext.startswith("avm_")
    assert issued["scopes"] == ["read", "write"]
    assert issued["expires_at"] is not None

    # Verify DB stores ONLY hash, never plaintext
    if backend == "sqlite":
        with sqlite3.connect(str(meta["db_path"])) as con:
            row = con.execute("SELECT token_hash FROM api_tokens WHERE id = ?", (issued["id"],)).fetchone()
            assert row is not None
            assert row[0] == hash_token(plaintext)
            assert plaintext not in str(row)
    else:
        with psycopg.connect(meta["database_url"]) as con:
            row = con.execute("SELECT token_hash FROM api_tokens WHERE id = %s", (issued["id"],)).fetchone()
            assert row is not None
            assert row[0] == hash_token(plaintext)
            assert plaintext not in str(row)

    # list_tokens never returns plaintext or token_hash
    listed = store.list_tokens("agent-alpha")
    assert len(listed) == 1
    assert "token" not in listed[0]
    assert "token_hash" not in listed[0]
    assert listed[0]["last_used_at"] is None

    # Authenticate succeeds and updates last_used_at
    ctx = store.authenticate_token(plaintext)
    assert ctx is not None
    assert ctx.principal_slug == "agent-alpha"
    assert ctx.token_label == "laptop-main"
    assert ctx.scopes == frozenset({"read", "write"})
    assert ctx.is_static_token is False

    listed_after = store.list_tokens("agent-alpha")
    assert listed_after[0]["last_used_at"] is not None

    # Invalid token returns None
    assert store.authenticate_token("avm_wrong_token") is None

    # Revoke by unique prefix
    revoked = store.revoke_token(issued["id"][:10])
    assert revoked["revoked_at"] is not None
    assert store.authenticate_token(plaintext) is None
    assert store.list_tokens("agent-alpha", include_revoked=False) == []

    with pytest.raises(KeyError):
        store.revoke_token("does-not-exist")


def test_auth_store_expiry_and_disabled_principal(auth_backend: tuple[str, Any, dict[str, Any]]) -> None:
    _backend, store, _meta = auth_backend
    store.create_principal("device-user", role="agent")

    past = format_iso_utc(datetime.now(timezone.utc) - timedelta(seconds=10))
    expired_tok = store.create_token("device-user", "expired-laptop", scopes=["read"], expires_at=past)
    assert store.authenticate_token(expired_tok["token"]) is None

    active_tok = store.create_token("device-user", "valid-phone", scopes=["read"], ttl_seconds=600)
    assert store.authenticate_token(active_tok["token"]) is not None

    pairing = store.create_pairing_code("device-user", "pending-device", scopes=["read"], ttl_seconds=600)

    disabled = store.disable_principal("device-user")
    assert disabled["disabled_at"] is not None
    assert store.list_principals(include_disabled=False) == []
    assert store.authenticate_token(active_tok["token"]) is None

    with pytest.raises(ValueError, match="disabled"):
        store.create_token("device-user", "new-device", scopes=["read"])
    with pytest.raises(ValueError, match="disabled"):
        store.redeem_pairing_code(pairing["code"])


def test_auth_store_pairing_code_single_use_and_expiry(
    auth_backend: tuple[str, Any, dict[str, Any]],
) -> None:
    backend, store, meta = auth_backend
    store.create_principal("pair-agent", role="agent")

    pairing = store.create_pairing_code("pair-agent", "mobile-client", scopes=["read"], ttl_seconds=300)
    code = pairing["code"]
    assert "code_hash" not in pairing

    # Verify pairing code is stored hashed only
    expected_hash = hash_token(normalize_pairing_code(code))
    if backend == "sqlite":
        with sqlite3.connect(str(meta["db_path"])) as con:
            row = con.execute("SELECT code_hash FROM pairing_codes").fetchone()
            assert row is not None and row[0] == expected_hash
    else:
        with psycopg.connect(meta["database_url"]) as con:
            row = con.execute("SELECT code_hash FROM pairing_codes").fetchone()
            assert row is not None and row[0] == expected_hash

    # Redeem with forgiving formatting (lowercase, no hyphen, spaces)
    mangled = f"  {code.lower().replace('-', ' ')}  "
    redeemed = store.redeem_pairing_code(mangled, label="phone-renamed")
    assert redeemed["token"].startswith("avm_")
    assert redeemed["label"] == "phone-renamed"
    assert redeemed["scopes"] == ["read"]
    assert store.authenticate_token(redeemed["token"]) is not None

    # Second redemption must fail
    with pytest.raises(ValueError, match="already been redeemed"):
        store.redeem_pairing_code(code)

    # Unknown code fails
    with pytest.raises(ValueError, match="Invalid pairing code"):
        store.redeem_pairing_code("ZZZZ-9999")

    # Expired code fails
    exp_pairing = store.create_pairing_code("pair-agent", "old-device", scopes=["read"], ttl_seconds=60)
    exp_hash = hash_token(normalize_pairing_code(exp_pairing["code"]))
    past = format_iso_utc(datetime.now(timezone.utc) - timedelta(seconds=5))
    if backend == "sqlite":
        with sqlite3.connect(str(meta["db_path"])) as con:
            con.execute("UPDATE pairing_codes SET expires_at = ? WHERE code_hash = ?", (past, exp_hash))
            con.commit()
    else:
        with psycopg.connect(meta["database_url"]) as con:
            con.execute("UPDATE pairing_codes SET expires_at = %s WHERE code_hash = %s", (past, exp_hash))
            con.commit()
    with pytest.raises(ValueError, match="expired"):
        store.redeem_pairing_code(exp_pairing["code"])


# ---------------------------------------------------------------------------
# End-to-end HTTP / MCP tests (scopes, static admin token, /auth/pair)
# ---------------------------------------------------------------------------


def test_http_auth_scopes_pairing_and_static_token(
    tmp_path: Path,
) -> None:
    server, thread, base, settings = _start_server(tmp_path)
    try:
        auth = AuthStore(settings.auth_db_path)
        auth.create_principal("agent-a", display_name="Agent A")
        read_tok = auth.create_token("agent-a", "reader", scopes=["read"])["token"]
        rw_tok = auth.create_token("agent-a", "writer", scopes=["read", "write"])["token"]
        temp_tok_info = auth.create_token("agent-a", "temp", scopes=["read"])

        with httpx.Client(base_url=base, timeout=10.0) as client:
            # /healthz is unauthenticated and reports static token status
            hz = client.get("/healthz")
            assert hz.status_code == 200
            assert hz.json()["static_token_enabled"] is True

            # Unauthenticated protected endpoints return 401
            assert client.post("/assets/upload", files={"file": ("a.txt", b"hi", "text/plain")}).status_code == 401
            assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}).status_code == 401

            # X-API-Key header accepted for device token
            up_xkey = client.post(
                "/assets/upload",
                headers={"X-API-Key": rw_tok},
                data={"collection": "public"},
                files={"file": ("ok.txt", b"hello world", "text/plain")},
            )
            assert up_xkey.status_code == 201, up_xkey.text

            # Read-only token blocked on POST /assets/upload with 403
            up_ro = client.post(
                "/assets/upload",
                headers={"Authorization": f"Bearer {read_tok}"},
                data={"collection": "public"},
                files={"file": ("blocked.txt", b"nope", "text/plain")},
            )
            assert up_ro.status_code == 403
            assert up_ro.json()["required_scope"] == "write"

            # Read-only token ALLOWED on read MCP tool, BLOCKED on write MCP tool
            ro_headers = _init_mcp_session(client, read_tok)
            idx_resp = _parse_sse_or_json(
                client.post(
                    "/mcp",
                    headers=ro_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "memory_index", "arguments": {}},
                    },
                )
            )
            assert idx_resp["result"].get("isError") is not True

            app_ro = _parse_sse_or_json(
                client.post(
                    "/mcp",
                    headers=ro_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "memory_append",
                            "arguments": {"title": "Denied", "body": "Should fail", "scope": "note"},
                        },
                    },
                )
            )
            assert app_ro["result"]["isError"] is True
            assert "write" in app_ro["result"]["content"][0]["text"].lower()

            # Read+write token ALLOWED on memory_append
            rw_headers = _init_mcp_session(client, rw_tok)
            app_rw = _parse_sse_or_json(
                client.post(
                    "/mcp",
                    headers=rw_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "memory_append",
                            "arguments": {"title": "Allowed", "body": "Created with rw token", "scope": "note"},
                        },
                    },
                )
            )
            assert app_rw["result"].get("isError") is not True

            # Revoked device token returns 401
            auth.revoke_token(temp_tok_info["id"])
            assert (
                client.post(
                    "/mcp",
                    headers={"Authorization": f"Bearer {temp_tok_info['token']}"},
                    json={"jsonrpc": "2.0", "id": 5, "method": "initialize"},
                ).status_code
                == 401
            )

            # Pairing endpoint: validation errors (400), invalid code (403), valid once (201), replay (403)
            assert client.post("/auth/pair", content=b"{bad", headers={"Content-Type": "application/json"}).status_code == 400
            assert client.post("/auth/pair", json={}).status_code == 400
            assert client.post("/auth/pair", json={"code": "AAAA-BBBB"}).status_code == 403

            pairing = auth.create_pairing_code("agent-a", "paired-laptop", scopes=["read"], ttl_seconds=300)
            pair_ok = client.post("/auth/pair", json={"code": pairing["code"]})
            assert pair_ok.status_code == 201
            assert pair_ok.headers.get("cache-control") == "no-store"
            paired_token = pair_ok.json()["token"]
            assert paired_token.startswith("avm_")
            # Replay rejected
            assert client.post("/auth/pair", json={"code": pairing["code"]}).status_code == 403
            # Paired token works for read
            _init_mcp_session(client, paired_token)

            # Optional static admin token works across MCP calls
            admin_headers = _init_mcp_session(client, settings.token)
            assert client.post(
                "/mcp",
                headers=admin_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "memory_index", "arguments": {}},
                },
            ).status_code == 200
    finally:
        _stop_server(server, thread)


def test_http_without_static_token_requires_device_or_oauth_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Settings.from_env(require_token=True) succeeds with Google OIDC and empty AGENT_VAULT_TOKEN.
    monkeypatch.delenv("AGENT_VAULT_TOKEN", raising=False)
    monkeypatch.delenv("AGENT_VAULT_ADMIN_PASSWORD", raising=False)
    monkeypatch.setenv("AGENT_VAULT_GOOGLE_CLIENT_ID", "test-client-id")
    monkeypatch.setenv("AGENT_VAULT_GOOGLE_CLIENT_SECRET", "test-client-secret")
    env_settings = Settings.from_env(require_token=True)
    assert env_settings.token == ""
    assert env_settings.google_oidc_configured is True

    server, thread, base, settings = _start_server(
        tmp_path,
        static_token="",
        signing_secret="oauth-only-signing-secret",
    )
    try:
        auth = AuthStore(settings.auth_db_path)
        auth.create_principal("agent-b")
        dev_tok = auth.create_token("agent-b", "laptop", scopes=["read", "write"])["token"]

        with httpx.Client(base_url=base, timeout=10.0) as client:
            hz = client.get("/healthz")
            assert hz.status_code == 200
            assert hz.json()["static_token_enabled"] is False

            # Arbitrary static token rejected
            assert (
                client.post(
                    "/assets/upload",
                    headers={"Authorization": "Bearer static-admin-token"},
                    data={"collection": "public"},
                    files={"file": ("no.txt", b"x", "text/plain")},
                ).status_code
                == 401
            )

            # Device token accepted
            assert (
                client.post(
                    "/assets/upload",
                    headers={"Authorization": f"Bearer {dev_tok}"},
                    data={"collection": "public"},
                    files={"file": ("yes.txt", b"x", "text/plain")},
                ).status_code
                == 201
            )
    finally:
        _stop_server(server, thread)


def test_cli_principal_token_and_backup_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    data_dir = tmp_path / "data"
    monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(data_dir))
    monkeypatch.delenv("AGENT_VAULT_DATABASE_URL", raising=False)
    monkeypatch.delenv("AGENT_VAULT_TOKEN", raising=False)

    assert cli_mod.main(["principal", "create", "cli-agent", "--display-name", "CLI Agent"]) == 0
    created_p = json.loads(capsys.readouterr().out)
    assert created_p["slug"] == "cli-agent"

    assert cli_mod.main(["principal", "list"]) == 0
    plist = json.loads(capsys.readouterr().out)
    assert plist["count"] == 1

    assert (
        cli_mod.main(
            [
                "token",
                "create",
                "--principal",
                "cli-agent",
                "--label",
                "workstation",
                "--scopes",
                "read,write",
                "--ttl-seconds",
                "3600",
            ]
        )
        == 0
    )
    tok = json.loads(capsys.readouterr().out)
    assert tok["token"].startswith("avm_")

    assert cli_mod.main(["token", "list", "--principal", "cli-agent"]) == 0
    tlist = json.loads(capsys.readouterr().out)
    assert tlist["count"] == 1
    assert "token" not in tlist["tokens"][0]
    assert "token_hash" not in tlist["tokens"][0]

    assert (
        cli_mod.main(
            ["token", "pair", "--principal", "cli-agent", "--label", "tablet", "--scopes", "read", "--ttl-seconds", "300"]
        )
        == 0
    )
    pair = json.loads(capsys.readouterr().out)
    assert "-" in pair["code"]

    assert cli_mod.main(["token", "revoke", tok["id"][:8]]) == 0
    revoked = json.loads(capsys.readouterr().out)
    assert revoked["revoked_at"] is not None

    assert cli_mod.main(["token", "list", "--active-only"]) == 0
    active_list = json.loads(capsys.readouterr().out)
    assert active_list["count"] == 0

    bak_dir = tmp_path / "backups"
    assert cli_mod.main(["backup", "--out", str(bak_dir)]) == 0
    manifest = json.loads(capsys.readouterr().out)
    assert Path(manifest["auth_db_backup"]).is_file()
