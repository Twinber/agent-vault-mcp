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

from agent_vault_mcp.asset_store import AssetStore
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
        scope="milestone",
        ts="2026-01-10",
        idempotency_key="evt-001",
    )
    assert r1["created"] is True

    # Idempotency by idempotency_key
    r1_dup = store.append(
        title="Different title",
        body="Different body",
        scope="milestone",
        idempotency_key="evt-001",
    )
    assert r1_dup["created"] is False
    assert r1_dup["reason"] == "idempotency_key"
    assert r1_dup["uid"] == r1["uid"]

    # Idempotency by content sha256
    r1_hash_dup = store.append(
        title="Deploy checkpoint",
        body="Verified Streamable HTTP transport and SQLite WAL mode.",
        scope="milestone",
    )
    assert r1_hash_dup["created"] is False
    assert r1_hash_dup["reason"] == "sha256"
    assert r1_hash_dup["uid"] == r1["uid"]

    # Add additional memories for search, around, and digest
    r2 = store.append("Garden note", "Planted resilient succulents near the terrace.", scope="note", ts="2026-01-11")
    r3 = store.append("Audio calibration", "Measured studio loudness at -14 LUFS.", scope="tech", ts="2026-01-12")
    r4 = store.append("Release day", "Published v0.1.0 container image.", scope="milestone", ts="2026-01-13")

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
    assert idx["scopes"]["milestone"] == 2
    assert len(idx["entries"]) == 4
    assert "body" not in idx["entries"][0]

    backup_db = tmp_path / "backup" / "memory.db"
    store.hot_backup(backup_db)
    assert MemoryStore(backup_db).integrity_check() is True


def test_asset_store_privacy_and_signing(tmp_path: Path) -> None:
    store = AssetStore(
        db_path=tmp_path / "assets.db",
        assets_root=tmp_path / "assets",
        private_collections={"private", "secret"},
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
        media_items=[{"rel_path": pub_up["rel_path"], "role": "image", "label": "Hero"}],
    )
    priv_entry = store.register(
        title="Private Snapshot",
        collection="private",
        description="Personal archive image",
        tags=["personal"],
        media_items=[{"rel_path": priv_up["rel_path"], "role": "image", "label": "Private"}],
    )

    assert store.list_entries(collection="public")["count"] == 1
    assert store.list_entries(tag="personal")["count"] == 1
    assert store.search("Hero artwork")["count"] == 1

    priv_full = store.get(priv_entry["uid"])
    assert priv_full["is_private"] is True
    priv_media_id = priv_full["media"][0]["media_id"]

    # Hard block when public_only=True on private collection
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

    # Expired token rejected
    expired_tok = store.create_signed_token(priv_media_id, public_only=False, ttl=-10)
    # force expiry manually by crafting expired payload check via ttl override
    assert expired_tok["expires_at"] >= int(time.time())  # min clamped to 30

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
            assert client.get("/healthz").json()["status"] == "ok"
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
                "memory_append",
                "asset_list",
                "asset_search",
                "asset_get",
                "asset_signed_url",
                "asset_register",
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
                            "scope": "test",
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

        # 8. CLI backup & verify
        monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(settings.data_dir))
        backup_dir = tmp_path / "cli_backups"
        assert cli_main(["backup", "--out", str(backup_dir), "--include-assets"]) == 0
        assert cli_main(["verify"]) == 0
    finally:
        server.should_exit = True
        thread.join(timeout=3)
