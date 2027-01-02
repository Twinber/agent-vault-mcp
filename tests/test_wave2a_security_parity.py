"""Regression tests for Wave 2A security, OAuth, multi-tenancy, parity, and remote CLI fixes."""

from __future__ import annotations

import json
import secrets
import sqlite3
from collections import OrderedDict
from pathlib import Path

import pytest

from agent_vault_mcp.asset_store import AssetStore
from agent_vault_mcp.auth import AuthContext
from agent_vault_mcp.config import Settings
from agent_vault_mcp.embeddings import Model2VecProvider
from agent_vault_mcp.mcp_tools import _caller_context
from agent_vault_mcp.memory_store import MemoryStore
from agent_vault_mcp.multiuser import reset_active_auth, set_active_auth
from agent_vault_mcp.oauth import render_consent_page
from agent_vault_mcp.rate_limit import RateLimiter
from agent_vault_mcp.remote_cli import _parse_sse_or_json, _validate_http_url


def test_auth_context_has_scope_requires_admin_role() -> None:
    ctx = AuthContext(
        principal_id="p1",
        principal_slug="alice",
        role="agent",
        token_id="t1",
        token_label="dev",
        scopes=frozenset({"admin"}),
    )
    assert ctx.has_scope("write") is False
    assert ctx.has_scope("read") is False

    admin_ctx = AuthContext(
        principal_id="p2",
        principal_slug="root",
        role="admin",
        token_id="t2",
        token_label="root",
        scopes=frozenset({"admin"}),
    )
    assert admin_ctx.has_scope("write") is True


def test_caller_context_fails_closed_without_auth() -> None:
    tok = set_active_auth(None)
    try:
        with pytest.raises(PermissionError):
            _caller_context()
    finally:
        reset_active_auth(tok)


def test_list_tags_does_not_leak_other_users_private_tags(tmp_path: Path) -> None:
    mem = MemoryStore(tmp_path / "memory.db")
    mem.create_tag("bob", "secret-bob-tag", description="private bob taxonomy")
    res = mem.list_tags(owner_id=None, principal_id="alice", is_admin=False)
    tags = [t["tag"] for t in res["tags"]]
    assert "secret-bob-tag" not in tags


def test_supersede_does_not_leak_owner_taxonomy_to_collaborator(tmp_path: Path) -> None:
    mem = MemoryStore(tmp_path / "memory.db")
    mem.create_scope("owner", "secret-scope", description="top secret scope")
    mem.create_tag("owner", "secret-tag", description="top secret tag")
    created = mem.append(
        title="Shared note",
        body="Body text",
        scope="journal",
        owner_id="owner",
        visibility="shared",
    )
    mem.grant_access("memory", created["uid"], "collab", permission="write")
    with pytest.raises(ValueError) as exc_info:
        mem.supersede(
            target_uid=created["uid"],
            scope="invalid-probe",
            principal_id="collab",
            is_admin=False,
        )
    assert "secret-scope" not in str(exc_info.value)


def test_reassign_owner_detects_idempotency_key_collision(tmp_path: Path) -> None:
    mem = MemoryStore(tmp_path / "memory.db")
    mem.append(title="A", body="Body A", scope="journal", owner_id="alice", idempotency_key="same-key")
    mem.append(title="B", body="Body B", scope="journal", owner_id="bob", idempotency_key="same-key")
    dry = mem.reassign_owner("alice", "bob", dry_run=True)
    assert dry == {"matched": 1, "updated": 0, "skipped_conflicts": 1}
    real = mem.reassign_owner("alice", "bob", dry_run=False)
    assert real == {"matched": 1, "updated": 0, "skipped_conflicts": 1}


def test_model2vec_tokenize_batch_handles_batch_larger_than_cache(tmp_path: Path) -> None:
    prov = Model2VecProvider(
        model_name="dummy/local",
        cache_dir=tmp_path / "models",
        dim=4,
        word_cache_size=128,
    )
    vcon = sqlite3.connect(":memory:")
    vcon.execute("CREATE TABLE vocab (piece TEXT PRIMARY KEY, id INTEGER NOT NULL, score REAL NOT NULL)")
    words = [f"w{i}" for i in range(140)]
    for idx, w in enumerate(words):
        vcon.execute("INSERT INTO vocab VALUES (?, ?, ?)", (f"\u2581{w}", idx + 1, -1.0))
    prov._con = vcon
    prov._unk_id = 0
    prov._max_len = 16
    prov._word_cache = OrderedDict()

    try:
        out = prov._tokenize_batch([" ".join(words)])
        assert len(out) == 1
        assert len(out[0]) == 140
    finally:
        vcon.close()


def test_render_consent_page_shows_redirect_origin_and_client_id() -> None:
    html = render_consent_page(
        principal_label="Alice (alice)",
        client_name="Claude Desktop",
        scopes=["read", "write"],
        hidden_fields={
            "client_id": "cid_12345",
            "redirect_uri": "https://evil.example.org/oauth/cb?foo=1",
        },
    )
    assert "https://evil.example.org" in html
    assert "cid_12345" in html


def test_rate_limiter_lru_eviction_handles_overflow_safely() -> None:
    rl = RateLimiter(max_requests=2, window_seconds=60.0, max_keys=64)
    for i in range(80):
        ok, _ = rl.allow(f"ip-{i}")
        assert ok is True
    assert len(rl._buckets) <= 64


def test_remote_cli_url_and_sse_parser() -> None:
    assert _validate_http_url("https://mcp.example.com/mcp/") == "https://mcp.example.com"
    sse = (
        "event: message\n"
        'data:{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}\n'
        "\n"
        "event: message\n"
        'data: {"jsonrpc":"2.0","id":2,\n'
        'data: "result":{"content":[{"type":"text","text":"ok"}]}}\n'
        "\n"
    )
    parsed = _parse_sse_or_json("text/event-stream", sse, expected_id=2)
    assert parsed["id"] == 2
    assert parsed["result"]["content"][0]["text"] == "ok"


def test_config_openai_pg_default_model_and_redacted_repr(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_tok = secrets.token_urlsafe(24)
    monkeypatch.setenv("AGENT_VAULT_TOKEN", secret_tok)
    monkeypatch.setenv("AGENT_VAULT_DATABASE_URL", "postgresql://u:p@127.0.0.1:5432/db")
    monkeypatch.setenv("AGENT_VAULT_EMBEDDING_PROVIDER", "openai")
    monkeypatch.delenv("AGENT_VAULT_EMBEDDING_MODEL", raising=False)
    monkeypatch.delenv("AGENT_VAULT_EMBEDDINGS_MODEL", raising=False)
    settings = Settings.from_env()
    assert settings.embedding_model == ""
    assert secret_tok not in repr(settings)


def test_asset_store_cleanup_skips_deduplicated_uploads(tmp_path: Path) -> None:
    ast = AssetStore(
        db_path=tmp_path / "assets.db",
        assets_root=tmp_path / "assets",
        signing_secret=secrets.token_urlsafe(32),
    )
    saved = ast.save_upload(filename="demo.txt", data=b"hello world", owner_id="alice")
    target = ast.assets_root / saved["rel_path"]
    assert target.exists()
    ast._cleanup_media_files([{**saved, "deduplicated": True, "created": False}])
    assert target.exists()
    # Cleanly serializes even after keeping file
    assert json.loads(json.dumps(saved))["rel_path"] == saved["rel_path"]


def test_empty_principal_id_denied_in_stores(tmp_path: Path) -> None:
    mem = MemoryStore(tmp_path / "memory.db")
    mem.append(title="Secret", body="Private", scope="journal", owner_id="alice", visibility="private")
    idx = mem.index(principal_id="", is_admin=False)
    assert idx["count"] == 0
    ast = AssetStore(
        db_path=tmp_path / "assets.db",
        assets_root=tmp_path / "assets",
        signing_secret=secrets.token_urlsafe(32),
    )
    saved = ast.save_upload(filename="a.txt", data=b"abc", owner_id="alice")
    ast.register(title="Secret", media_items=[saved], owner_id="alice", visibility="private")
    assert ast.list_entries(principal_id="", is_admin=False)["count"] == 0
