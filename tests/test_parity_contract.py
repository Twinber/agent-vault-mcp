"""Dual-backend SQLite vs PostgreSQL parity & contract tests (P1-D3, P1-D4, P1-D1)."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import psycopg
import pytest

from agent_vault_mcp.asset_store import AssetStore
from agent_vault_mcp.auth_store import AuthStore, PostgresAuthStore
from agent_vault_mcp.memory_store import MemoryStore
from agent_vault_mcp.pg_asset_store import PostgresAssetStore
from agent_vault_mcp.pg_memory_store import PostgresMemoryStore
from agent_vault_mcp.protocols import (
    AssetStoreProtocol,
    AuthStoreProtocol,
    MemoryStoreProtocol,
)

TEST_DB_URL = os.environ.get("AGENT_VAULT_TEST_DATABASE_URL", "").strip()
VALID_PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16


def _schema_url(base_url: str, schema: str) -> str:
    parsed = urlparse(base_url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    params["options"] = f"-csearch_path={schema},public"
    return urlunparse(parsed._replace(query=urlencode(params)))


@pytest.fixture(params=["sqlite", "postgres"])
def parity_backend(
    request: pytest.FixtureRequest, tmp_path: Path
) -> Iterator[tuple[str, Any, Any, Any]]:
    if request.param == "sqlite":
        db_dir = tmp_path / "db"
        mem = MemoryStore(db_dir / "memory.db")
        ast = AssetStore(
            db_path=db_dir / "assets.db",
            assets_root=tmp_path / "assets",
            private_collections={"private"},
            signing_secret="parity-secret",
        )
        auth = AuthStore(db_dir / "auth.db")
        yield "sqlite", mem, ast, auth
        return

    if not TEST_DB_URL:
        pytest.skip("AGENT_VAULT_TEST_DATABASE_URL is not set")
    schema = f"avm_parity_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute(f'CREATE SCHEMA "{schema}"')
    schema_url = _schema_url(TEST_DB_URL, schema)
    mem = PostgresMemoryStore(database_url=schema_url, embedding_dim=4)
    ast = PostgresAssetStore(
        database_url=schema_url,
        assets_root=tmp_path / "assets",
        private_collections={"private"},
        signing_secret="parity-secret",
        embedding_dim=4,
    )
    auth = PostgresAuthStore(database_url=schema_url)
    try:
        yield "postgres", mem, ast, auth
    finally:
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


class _TaggedFakeEmbedder:
    dim = 4

    def __init__(self, model_name: str, base_vec: list[float]) -> None:
        self.model_name = model_name
        self._base_vec = base_vec

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [list(self._base_vec) for _ in texts]

    def embed_query(self, _text: str) -> list[float]:
        return list(self._base_vec)


def test_store_protocols_and_health_ping(
    parity_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, mem, ast, auth = parity_backend
    assert isinstance(mem, MemoryStoreProtocol)
    assert isinstance(ast, AssetStoreProtocol)
    assert isinstance(auth, AuthStoreProtocol)
    assert mem.health_ping() is True
    assert ast.health_ping() is True
    assert auth.health_ping() is True
    assert mem.integrity_check() is True
    assert ast.integrity_check() is True
    assert auth.integrity_check() is True


def test_parity_audit_tags_transitive_alias_and_index_scope(
    parity_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, mem, _ast, _auth = parity_backend

    mem.append("A", "Body A", scope="project", tags=["alpha-tag", "alph-tag", "only-project"])
    mem.append("B", "Body B", scope="note", tags=["alpha-tag", "only-note"])

    # audit_tags parity: singletons is sorted list[str], similarity rounded to 4 decimals
    audit = mem.audit_tags(extra_tag_counts={"asset-only": 1, "alpha-tag": 2})
    assert isinstance(audit["singletons"], list)
    assert audit["singletons"] == sorted(audit["singletons"])
    assert "asset-only" in audit["singletons"]
    assert "only-note" in audit["singletons"]
    assert "only-project" in audit["singletons"]
    pair = next(p for p in audit["similar_pairs"] if {p["tag_a"], p["tag_b"]} == {"alpha-tag", "alph-tag"})
    assert round(pair["similarity"], 4) == pair["similarity"]

    # Transitive alias flattening parity: old1 -> old2, then old2 -> canon => old1 -> canon
    mem.alias_tag("old-one", "old-two")
    mem.alias_tag("old-two", "alpha-tag")
    assert mem.resolve_tags(["old-one"], persist=False)["tags"] == ["alpha-tag"]

    # index(scope=...) filters top_tags by scope in both SQLite and PG
    idx_proj = mem.index(scope="project")
    top_proj = {item["tag"] for item in idx_proj["top_tags"]}
    assert "only-project" in top_proj
    assert "only-note" not in top_proj

    # include_facets=False omits expensive facet aggregations while preserving total & filtered entries
    idx_no_facets = mem.index(scope="project", include_facets=False)
    assert idx_no_facets["total"] == 2
    assert len(idx_no_facets["entries"]) == 1
    assert idx_no_facets["scopes"] == {}
    assert idx_no_facets["top_tags"] == []


def test_parity_append_idempotency_scope_and_payload(
    parity_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, mem, _ast, _auth = parity_backend

    # Same idempotency_key across different owners must NOT collide
    a1 = mem.append("Alice", "Alice body", scope="note", tags=["t1"], idempotency_key="shared-key", owner_id="alice")
    b1 = mem.append("Bob", "Bob body", scope="note", tags=["t2"], idempotency_key="shared-key", owner_id="bob")
    assert a1["created"] is True
    assert b1["created"] is True
    assert a1["uid"] != b1["uid"]

    # Repeating idempotency_key for SAME owner returns consistent status & tags payload
    a1_dup = mem.append("Alice", "Different", scope="note", idempotency_key="shared-key", owner_id="alice")
    assert a1_dup["created"] is False
    assert a1_dup["reason"] == "idempotency_key"
    assert a1_dup["uid"] == a1["uid"]
    assert a1_dup["status"] == "active"
    assert a1_dup["tags"] == ["t1"]


def test_parity_search_default_mode_matched_by_and_around_keyset(
    parity_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, mem, ast, _auth = parity_backend

    uids: list[str] = []
    for i in range(6):
        r = mem.append(
            f"Event {i}",
            f"Chronicle entry number {i} for keyset window.",
            scope="note",
            ts=f"2026-01-0{i + 1}",
            owner_id="alice",
        )
        uids.append(r["uid"])

    # Default search mode aligned to 'relevant' across SQLite and PG
    res = mem.search("Chronicle", mode="lexical", principal_id="alice")
    assert res["count"] == 6

    # Verify default mode parameter signature is 'relevant' on both backends
    import inspect

    assert inspect.signature(mem.search).parameters["mode"].default == "relevant"

    # around() bounded keyset window around middle entry
    ctx = mem.around(uids[2], window=1, principal_id="alice")
    assert [e["uid"] for e in ctx["entries"]] == [uids[1], uids[2], uids[3]]

    # AssetStore.search includes matched_by on both backends
    up = ast.save_upload("public", "hero.png", VALID_PNG_BYTES, "image/png", owner_id="alice")
    ast.register(
        title="Hero Graphic",
        collection="public",
        media_items=[{"rel_path": up["rel_path"]}],
        description="Banner for parity search.",
        owner_id="alice",
        visibility="public",
    )
    a_res = ast.search("Banner", principal_id="alice")
    assert a_res["count"] == 1
    assert "matched_by" in a_res["results"][0]
    assert "lexical" in a_res["results"][0]["matched_by"]

    # Asset resolve_safe_path, public_only hard block, verify_files
    with pytest.raises(ValueError):
        ast.resolve_safe_path("../../etc/passwd")
    priv_up = ast.save_upload("private", "priv.png", VALID_PNG_BYTES, "image/png", owner_id="alice")
    priv_entry = ast.register(
        title="Priv Img",
        collection="private",
        media_items=[{"rel_path": priv_up["rel_path"]}],
        owner_id="alice",
        visibility="private",
    )
    priv_mid = ast.get(priv_entry["uid"], principal_id="alice")["media"][0]["media_id"]
    with pytest.raises(PermissionError):
        ast.create_signed_token(priv_mid, public_only=True, principal_id="alice")
    vf = ast.verify_files()
    assert vf["ok"] is True
    assert vf["orphaned_media_rows"] == []
    assert vf["orphaned_tag_rows"] == 0


def test_parity_supersede_blocks_visibility_change_by_non_owner(
    parity_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, mem, _ast, _auth = parity_backend
    orig = mem.append("Team Doc", "Initial draft", scope="note", owner_id="alice", visibility="shared")
    mem.grant_access("memory", orig["uid"], "bob", permission="write")

    # Bob has write grant, NOT owner/admin -> cannot escalate/flip visibility to public or private
    with pytest.raises(PermissionError):
        mem.supersede(orig["uid"], body="Flipped", visibility="public", principal_id="bob")
    with pytest.raises(PermissionError):
        mem.supersede(orig["uid"], body="Flipped", visibility="private", principal_id="bob")

    # Same visibility or None succeeds
    ok = mem.supersede(orig["uid"], body="Updated draft", visibility=None, principal_id="bob")
    assert ok["visibility"] == "shared"
    assert ok["owner_id"] == "alice"


def test_parity_tag_visibility_and_like_escape_memory(
    parity_backend: tuple[str, Any, Any, Any],
) -> None:
    _kind, mem, ast, _auth = parity_backend
    mem.append("Alice Secret", "Hidden", scope="note", tags=["secret-alpha"], owner_id="alice", visibility="private")
    mem.append("Bob Open", "Visible", scope="note", tags=["open-beta"], owner_id="bob", visibility="public")

    bob_tags = {t["tag"] for t in mem.list_tags(principal_id="bob")["tags"]}
    assert "open-beta" in bob_tags
    assert "secret-alpha" not in bob_tags

    # Wildcards escaped in memory uid prefix resolution (raises ValueError not found)
    with pytest.raises(ValueError, match="not found"):
        mem.get("%", principal_id="bob")
    with pytest.raises(ValueError, match="not found"):
        mem.get("_" * 4, principal_id="bob")
    with pytest.raises(ValueError, match="not found"):
        mem.get("%", principal_id="alice")
    with pytest.raises(ValueError, match="not found"):
        mem.get("_" * 4, principal_id="alice")

    # Non-empty tag normalizing to empty string (e.g. "%") returns 0 results (never drops filter)
    assert mem.search("Alice", mode="lexical", tag="%", principal_id="alice")["count"] == 0
    assert mem.search("Alice", mode="lexical", tag="   ", principal_id="alice")["count"] >= 1
    assert mem.search("Alice", mode="lexical", tag=None, principal_id="alice")["count"] >= 1
    assert mem.index(tag="%", principal_id="alice")["count"] == 0
    assert mem.index(tag="   ", principal_id="alice")["count"] >= 1
    assert mem.index(tag=None, principal_id="alice")["count"] >= 1

    up = ast.save_upload("public", "tagcheck.txt", b"hello tag filter", owner_id="alice")
    ast.register(
        title="TagCheck",
        collection="public",
        media_items=[{"role": "file", "rel_path": up["rel_path"]}],
        tags=["alpha"],
        owner_id="alice",
    )
    assert ast.list_entries(tag="%", principal_id="alice")["total"] == 0
    assert ast.list_entries(tag="   ", principal_id="alice")["total"] >= 1
    assert ast.list_entries(tag=None, principal_id="alice")["total"] >= 1
    assert ast.search("TagCheck", tag="%", principal_id="alice")["count"] == 0
    assert ast.search("TagCheck", tag="   ", principal_id="alice")["count"] >= 1
    assert ast.search("TagCheck", tag=None, principal_id="alice")["count"] >= 1


def test_pg_vector_search_filters_by_model_and_repeatable_read_export() -> None:
    if not TEST_DB_URL:
        pytest.skip("AGENT_VAULT_TEST_DATABASE_URL is not set")
    schema = f"avm_pg_vec_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute("CREATE EXTENSION IF NOT EXISTS vector")
        con.execute(f'CREATE SCHEMA "{schema}"')
    schema_url = _schema_url(TEST_DB_URL, schema)
    try:
        emb_a = _TaggedFakeEmbedder("model-a", [1.0, 0.0, 0.0, 0.0])
        emb_b = _TaggedFakeEmbedder("model-b", [0.0, 1.0, 0.0, 0.0])
        store_a = PostgresMemoryStore(schema_url, embedder=emb_a, embedding_dim=4)
        store_b = PostgresMemoryStore(schema_url, embedder=emb_b, embedding_dim=4)

        m_a = store_a.append("Doc A", "Embedded with model A", scope="note", owner_id="alice")
        m_b = store_b.append("Doc B", "Embedded with model B", scope="note", owner_id="alice")

        res_a = store_a.search("unrelated query", mode="semantic", principal_id="alice")
        assert [r["uid"] for r in res_a["results"]] == [m_a["uid"]]
        res_b = store_b.search("unrelated query", mode="semantic", principal_id="alice")
        assert [r["uid"] for r in res_b["results"]] == [m_b["uid"]]

        # export_snapshot & export_metadata succeed under REPEATABLE READ READ ONLY
        snap = store_a.export_snapshot()
        assert len(snap) == 2
        meta = store_a.export_metadata()
        assert "memory_asset" in meta
        assert "tag_vocab" in meta
        assert "memory_link" in meta
        assert "resource_grant" in meta

        # Verify pg_repeatable_read_conn truly sets repeatable read + read only
        from agent_vault_mcp.db_pool import pg_repeatable_read_conn

        with pg_repeatable_read_conn(schema_url) as con:
            iso = con.execute("SHOW transaction_isolation").fetchone()
            ro = con.execute("SHOW transaction_read_only").fetchone()
            assert iso is not None and iso["transaction_isolation"] == "repeatable read"
            assert ro is not None and ro["transaction_read_only"] == "on"
    finally:
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
