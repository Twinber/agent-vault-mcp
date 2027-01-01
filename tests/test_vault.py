"""Comprehensive unit and end-to-end HTTP/MCP tests for agent-vault-mcp."""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from agent_vault_mcp.asset_store import AssetStore, _sign_media_token
from agent_vault_mcp.cli import main as cli_main
from agent_vault_mcp.config import Settings
from agent_vault_mcp.memory_store import MemoryStore
from agent_vault_mcp.server import build_app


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


def test_memory_store_lifecycle(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")

    r1 = store.append(
        title="Deploy checkpoint",
        body="Verified Streamable HTTP transport and SQLite WAL mode.",
        scope="project",
        ts="2026-01-10",
        idempotency_key="evt-001",
    )
    assert r1["created"] is True

    # Idempotency by idempotency_key
    r1_dup = store.append(
        title="Different title",
        body="Different body",
        scope="project",
        idempotency_key="evt-001",
    )
    assert r1_dup["created"] is False
    assert r1_dup["reason"] == "idempotency_key"
    assert r1_dup["uid"] == r1["uid"]

    # Idempotency by content sha256
    r1_hash_dup = store.append(
        title="Deploy checkpoint",
        body="Verified Streamable HTTP transport and SQLite WAL mode.",
        scope="project",
    )
    assert r1_hash_dup["created"] is False
    assert r1_hash_dup["reason"] == "sha256"
    assert r1_hash_dup["uid"] == r1["uid"]

    # Add additional memories for search, around, and digest
    r2 = store.append("Garden note", "Planted resilient succulents near the terrace.", scope="journal", ts="2026-01-11")
    r3 = store.append("Audio calibration", "Measured studio loudness at -14 LUFS.", scope="technical", ts="2026-01-12")
    r4 = store.append("Release day", "Published v0.1.0 container image.", scope="project", ts="2026-01-13")

    search_res = store.search("Streamable HTTP", mode="relevant")
    assert search_res["count"] == 1
    assert search_res["results"][0]["uid"] == r1["uid"]

    recent_res = store.search("studio OR terrace OR container", mode="recent", limit=2)
    assert recent_res["count"] >= 1

    fetched = store.get(r2["uid"][:6])
    assert fetched["uid"] == r2["uid"]
    assert "succulents" in fetched["body"]

    ctx = store.around(r3["uid"], window=1)
    uids = [e["uid"] for e in ctx["entries"]]
    assert uids == [r2["uid"], r3["uid"], r4["uid"]]

    dig = store.digest(budget=400)
    assert dig["count"] >= 3
    roles = [item["role"] for item in dig["digest"]]
    assert "recent" in roles

    idx = store.index(limit=10)
    assert idx["total"] == 4
    assert idx["scopes"]["project"] == 2
    assert len(idx["entries"]) == 4
    assert "body" not in idx["entries"][0]

    backup_db = tmp_path / "backup" / "memory.db"
    store.hot_backup(backup_db)
    assert MemoryStore(backup_db).integrity_check() is True


def test_asset_store_privacy_and_signing(tmp_path: Path) -> None:
    store = AssetStore(
        db_path=tmp_path / "assets.db",
        assets_root=tmp_path / "assets",
        signing_secret="test-signing-secret",
        signed_url_ttl=60,
    )

    with pytest.raises(ValueError):
        store.resolve_safe_path("../outside.txt")
    with pytest.raises(ValueError):
        store.resolve_safe_path("/etc/passwd")

    pub_up = store.save_upload("public", "banner.png", b"PNGDATA_PUBLIC", "image/png")
    priv_up = store.save_upload("private", "diary.png", b"PNGDATA_PRIVATE", "image/png")

    pub_entry = store.register(
        title="Public Banner",
        collection="public",
        description="Hero artwork for docs",
        tags=["artwork", "banner"],
        visibility="public",
        media_items=[{"rel_path": pub_up["rel_path"], "role": "image", "label": "Hero"}],
    )
    priv_entry = store.register(
        title="Private Snapshot",
        collection="private",
        description="Personal archive image",
        tags=["personal"],
        visibility="private",
        media_items=[{"rel_path": priv_up["rel_path"], "role": "image", "label": "Private"}],
    )

    assert store.list_entries(collection="public")["count"] == 1
    assert store.list_entries(tag="personal")["count"] == 1
    assert store.search("Hero artwork")["count"] == 1

    priv_full = store.get(priv_entry["uid"])
    assert priv_full["visibility"] == "private"
    assert "is_private" not in priv_full
    priv_media_id = priv_full["media"][0]["media_id"]

    # Hard block when public_only=True on non-public visibility
    with pytest.raises(PermissionError):
        store.create_signed_token(priv_media_id, public_only=True)

    # Allowed when public_only=False (authenticated vault access)
    priv_tok = store.create_signed_token(priv_media_id, public_only=False)
    path, mime = store.verify_signed_token(priv_tok["token"])
    assert path.read_bytes() == b"PNGDATA_PRIVATE"
    assert mime == "image/png"

    # Tampered token rejected
    with pytest.raises(ValueError):
        store.verify_signed_token(priv_tok["token"] + "tamper")

    # TTL clamping (min 30s, max 3600s)
    min_tok = store.create_signed_token(priv_media_id, public_only=False, ttl=-10)
    assert min_tok["expires_at"] >= int(time.time()) + 25
    max_tok = store.create_signed_token(priv_media_id, public_only=False, ttl=86400 * 30)
    assert max_tok["expires_at"] <= int(time.time()) + 3605

    # Real expired signed token MUST be rejected
    expired_token = _sign_media_token(
        store._signing_key, priv_media_id, int(time.time()) - 10, scope="pub"
    )
    with pytest.raises(ValueError, match="expired"):
        store.verify_signed_token(expired_token)

    pub_full = store.get(pub_entry["uid"])
    pub_tok = store.create_signed_token(pub_full["media"][0]["media_id"], public_only=True)
    pub_path, _ = store.verify_signed_token(pub_tok["token"])
    assert pub_path.read_bytes() == b"PNGDATA_PUBLIC"

    assert store.verify_files()["ok"] is True


def test_end_to_end_http_and_mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    port = _free_port()
    token = "e2e-secret-token-xyz"
    settings = Settings(
        token=token,
        data_dir=tmp_path / "vault_data",
        public_url=f"http://127.0.0.1:{port}",
        allowed_hosts=["127.0.0.1:*", "localhost:*"],
        host="127.0.0.1",
        port=port,
    )
    app = build_app(settings)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    try:
        # Wait for server readiness
        for _ in range(40):
            try:
                r = httpx.get(f"{base}/healthz", timeout=1.0)
                if r.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Uvicorn test server failed to start")

        with httpx.Client(base_url=base, timeout=10.0) as client:
            hz = client.get("/healthz")
            assert hz.status_code == 200
            assert hz.json() == {"status": "ok"}
            assert client.post("/mcp", json={}).status_code == 401
            assert client.post("/assets/upload").status_code == 401

            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json, text/event-stream",
            }

            # 1. Initialize MCP session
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
                        "clientInfo": {"name": "pytest-client", "version": "1.0"},
                    },
                },
            )
            assert init_resp.status_code == 200
            session_id = init_resp.headers["mcp-session-id"]
            mcp_headers = {**headers, "mcp-session-id": session_id}

            # 2. notifications/initialized
            notif_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            assert notif_resp.status_code == 202

            # 3. tools/list
            list_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            tools = _parse_sse_or_json(list_resp)["result"]["tools"]
            tool_names = {t["name"] for t in tools}
            assert tool_names == {
                "memory_index",
                "memory_digest",
                "memory_search",
                "memory_get",
                "memory_around",
                "memory_related",
                "memory_graph",
                "memory_append",
                "memory_supersede",
                "memory_link_asset",
                "memory_unlink_asset",
                "vault_scopes",
                "vault_scope_manage",
                "vault_tags",
                "vault_tag_manage",
                "asset_list",
                "asset_search",
                "asset_get",
                "asset_signed_url",
                "asset_register",
                "asset_upload",
                "resource_grant",
                "resource_revoke",
                "resource_grants",
            }

            # 4. Call memory_append & memory_search
            app_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "memory_append",
                        "arguments": {
                            "title": "E2E Memory",
                            "body": "Remote Streamable HTTP test succeeded cleanly.",
                            "scope": "technical",
                            "idempotency_key": "e2e-mem-1",
                        },
                    },
                },
            )
            app_payload = json.loads(_parse_sse_or_json(app_resp)["result"]["content"][0]["text"])
            assert app_payload["created"] is True

            search_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "memory_search", "arguments": {"query": "Streamable"}},
                },
            )
            search_payload = json.loads(_parse_sse_or_json(search_resp)["result"]["content"][0]["text"])
            assert search_payload["count"] == 1

            # 5. Upload an asset & register it via MCP
            up_resp = client.post(
                "/assets/upload",
                headers={"Authorization": f"Bearer {token}"},
                data={"collection": "private"},
                files={"file": ("secret_plan.png", b"SECRET_IMAGE_BYTES", "image/png")},
            )
            assert up_resp.status_code == 201
            up_data = up_resp.json()

            reg_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "asset_register",
                        "arguments": {
                            "title": "Secret Plan",
                            "collection": "private",
                            "media_items": [{"rel_path": up_data["rel_path"], "role": "image"}],
                        },
                    },
                },
            )
            reg_payload = json.loads(_parse_sse_or_json(reg_resp)["result"]["content"][0]["text"])
            entry_uid = reg_payload["uid"]

            get_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "asset_get", "arguments": {"uid": entry_uid}},
                },
            )
            get_payload = json.loads(_parse_sse_or_json(get_resp)["result"]["content"][0]["text"])
            media_id = get_payload["media"][0]["media_id"]

            # 6. Verify public_only=True is blocked for private collection
            blocked_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "asset_signed_url",
                        "arguments": {"media_id": media_id, "public_only": True},
                    },
                },
            )
            assert _parse_sse_or_json(blocked_resp)["result"]["isError"] is True

            # 7. Sign & download with public_only=False
            signed_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "asset_signed_url",
                        "arguments": {"media_id": media_id, "public_only": False},
                    },
                },
            )
            signed_payload = json.loads(_parse_sse_or_json(signed_resp)["result"]["content"][0]["text"])
            dl_resp = client.get(signed_payload["url"])
            assert dl_resp.status_code == 200
            assert dl_resp.content == b"SECRET_IMAGE_BYTES"
            assert dl_resp.headers["x-content-type-options"] == "nosniff"
            assert "sandbox" in dl_resp.headers.get("content-security-policy", "")

        # 8. CLI backup & verify
        monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(settings.data_dir))
        backup_dir = tmp_path / "cli_backups"
        assert cli_main(["backup", "--out", str(backup_dir), "--include-assets"]) == 0
        assert cli_main(["verify"]) == 0
    finally:
        server.should_exit = True
        thread.join(timeout=3)


def test_rrf_fusion_and_model2vec_spanish(tmp_path: Path) -> None:
    import math
    import os

    from agent_vault_mcp.embeddings import Model2VecProvider
    from agent_vault_mcp.hybrid import fuse_rrf

    lex = [
        {"uid": "a1", "ts": "2026-01-01", "title": "Lex only"},
        {"uid": "b2", "ts": "2026-01-02", "title": "Both match"},
    ]
    vec = [
        {"uid": "c3", "ts": "2026-01-03", "title": "Vec only", "vector_similarity": 0.91},
        {"uid": "b2", "ts": "2026-01-02", "title": "Both match", "vector_similarity": 0.88},
    ]
    fused = fuse_rrf(lex, vec, limit=3)
    assert [r["uid"] for r in fused] == ["b2", "c3", "a1"]
    assert fused[0]["matched_by"] == ["lexical", "vector"]

    cache_dir = Path(os.environ.get("AGENT_VAULT_TEST_MODEL_CACHE", str(tmp_path / "models")))
    provider = Model2VecProvider(
        model_name="minishlab/potion-multilingual-128M",
        cache_dir=cache_dir,
        dim=256,
    )
    docs = provider.embed_documents([
        "Derrama extraordinaria de la comunidad para pagar la póliza del seguro del edificio.",
        "Receta tradicional de tortilla de patatas con cebolla.",
    ])
    q = provider.embed_query("gasto extraordinario de vecinos por el seguro")
    assert len(q) == 256

    def _cos(a: list[float], b: list[float]) -> float:
        dot = sum(x * y for x, y in zip(a, b, strict=True))
        na = math.sqrt(sum(x * x for x in a))
        nb = math.sqrt(sum(y * y for y in b))
        return dot / (na * nb)

    assert _cos(q, docs[0]) > _cos(q, docs[1]) + 0.15


def test_postgres_pgvector_hybrid_optional(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    import uuid
    from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

    import psycopg

    base_db_url = os.environ.get("AGENT_VAULT_TEST_DATABASE_URL", "").strip()
    if not base_db_url:
        pytest.skip("Set AGENT_VAULT_TEST_DATABASE_URL to run live pgvector integration test")

    schema = f"avm_pg_opt_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(base_db_url, autocommit=True) as con:
        con.execute(f'CREATE SCHEMA "{schema}"')
    parsed = urlparse(base_db_url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    params["options"] = f"-csearch_path={schema},public"
    db_url = urlunparse(parsed._replace(query=urlencode(params)))

    try:
        _run_postgres_pgvector_hybrid_optional(tmp_path, monkeypatch, db_url)
    finally:
        with psycopg.connect(base_db_url, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def _run_postgres_pgvector_hybrid_optional(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, db_url: str
) -> None:
    import os

    from agent_vault_mcp.embeddings import Model2VecProvider
    from agent_vault_mcp.pg_asset_store import PostgresAssetStore
    from agent_vault_mcp.pg_memory_store import PostgresMemoryStore

    # Seed SQLite first to verify migrate-sqlite-to-pg end-to-end
    sqlite_dir = tmp_path / "sqlite_src"
    mem_sq = MemoryStore(sqlite_dir / "memory.db")
    mem_sq.append(
        title="Cuota extraordinaria del edificio",
        body="Pago único de 180 euros para cubrir la póliza del seguro comunitario.",
        scope="journal",
        ts="2026-12-12",
    )
    mem_sq.append(
        title="Concierto acústico en la playa",
        body="Guitarra eléctrica y voces al atardecer junto al mar.",
        scope="project",
        ts="2026-12-11",
    )

    ast_sq = AssetStore(
        db_path=sqlite_dir / "assets.db",
        assets_root=tmp_path / "assets",
        signing_secret="pg-test-secret",
    )
    up = ast_sq.save_upload("public", "stage.png", b"STAGE_PNG_BYTES", "image/png")
    ast_sq.register(
        title="Trío abrazado tras el último acorde",
        collection="public",
        description="Fotografía sobre el escenario al terminar el concierto con guitarra y piano.",
        tags=["concierto", "escenario", "trio"],
        media_items=[{"rel_path": up["rel_path"], "role": "image"}],
    )

    cache_dir = Path(os.environ.get("AGENT_VAULT_TEST_MODEL_CACHE", str(tmp_path / "models")))
    monkeypatch.setenv("AGENT_VAULT_DATABASE_URL", db_url)
    monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENT_VAULT_EMBEDDING_PROVIDER", "model2vec")
    monkeypatch.setenv("AGENT_VAULT_EMBEDDING_MODEL", "minishlab/potion-multilingual-128M")
    monkeypatch.setenv("AGENT_VAULT_EMBEDDING_DIM", "256")
    monkeypatch.setenv("AGENT_VAULT_MODEL_CACHE_DIR", str(cache_dir))

    assert cli_main(["migrate-sqlite-to-pg", "--sqlite-dir", str(sqlite_dir)]) == 0
    assert cli_main(["verify"]) == 0

    embedder = Model2VecProvider(
        model_name="minishlab/potion-multilingual-128M",
        cache_dir=cache_dir,
        dim=256,
    )
    pg_mem = PostgresMemoryStore(db_url, embedder=embedder, embedding_dim=256)
    pg_ast = PostgresAssetStore(
        db_url,
        assets_root=tmp_path / "assets",
        signing_secret="pg-test-secret",
        embedder=embedder,
        embedding_dim=256,
    )

    # Pure semantic memory search (no shared keywords)
    res_mem = pg_mem.search("gasto de vecinos por la aseguradora", mode="hybrid", limit=2)
    assert res_mem["count"] >= 1
    assert "Cuota extraordinaria" in res_mem["results"][0]["title"]
    assert "vector" in res_mem["results"][0]["matched_by"]

    # Weave & related graph on PostgreSQL
    pg_mem.append(
        title="Póliza del seguro comunitario",
        body="Pago anual aprobado por los vecinos para cubrir el edificio.",
        scope="journal",
        ts="2026-12-12",
        on_duplicate="allow",
    )
    woven = pg_mem.weave(top_k=3, min_similarity=0.35)
    assert woven["links_total"] >= 2
    first_uid = res_mem["results"][0]["uid"]
    rel = pg_mem.related(first_uid, limit=3, min_similarity=0.35)
    assert rel["count"] >= 1

    # Semantic duplicate skip & warn
    dup_skip = pg_mem.append(
        title="Póliza del seguro comunitario copia",
        body="Pago anual aprobado por los vecinos para cubrir el edificio.",
        scope="journal",
        dedup_threshold=0.90,
        on_duplicate="skip",
    )
    assert dup_skip["created"] is False
    assert dup_skip["reason"] == "semantic_duplicate"

    # Private visibility isolation
    priv_res = pg_mem.append(
        title="Nota privada del seguro",
        body="Detalle interno del seguro del edificio.",
        scope="personal",
        visibility="private",
        on_duplicate="allow",
    )
    assert priv_res["visibility"] == "private"
    assert "is_private" not in priv_res
    assert all(
        r["uid"] != priv_res["uid"]
        for r in pg_mem.search("seguro", principal_id="other-user")["results"]
    )

    # Resilient append + degraded lexical search when embedder fails
    from agent_vault_mcp.embeddings import EmbeddingError

    class BrokenEmbedder:
        model_name = "broken-v1"
        dim = 256

        def embed_documents(self, _t: list[str]) -> list[list[float]]:
            raise EmbeddingError("down")

        def embed_query(self, _t: str) -> list[float]:
            raise EmbeddingError("down")

    broken_mem = PostgresMemoryStore(db_url, embedder=BrokenEmbedder(), embedding_dim=256)
    res_down = broken_mem.append("Registro resiliente", "Se guarda aunque el embedder caiga.", scope="journal")
    assert res_down["created"] is True
    assert res_down["embedded"] is False
    deg = broken_mem.search("resiliente", mode="hybrid")
    assert deg["count"] == 1
    assert "degraded" in deg

    # Restore embeddings via reindex
    assert pg_mem.reindex(batch_size=8)["pending"] == 0

    # Pure semantic asset search
    res_ast = pg_ast.search("foto abrazados después de tocar música", limit=2)
    assert res_ast["count"] >= 1
    assert "Trío" in res_ast["results"][0]["title"]

    # CLI reindex & weave & backup
    assert cli_main(["reindex", "--batch-size", "8"]) == 0
    assert cli_main(["weave", "--top-k", "3", "--min-similarity", "0.35"]) == 0
    assert cli_main(["backup", "--out", str(tmp_path / "pg_backups")]) == 0
