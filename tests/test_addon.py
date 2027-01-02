"""Unit & integration tests for the Antigravity Agent Vault plugin (v0.4.4)."""

from __future__ import annotations

import http.client
import importlib.util
import io
import json
import os
import secrets
import stat
import sys
import threading
import time
import urllib.parse
import zipfile
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
ADDON_ROOT = REPO_ROOT / "addons" / "antigravity" / "agent-vault"
ADDON_MCP_DIR = ADDON_ROOT / "mcp_server"

if str(ADDON_MCP_DIR) not in sys.path:
    sys.path.insert(0, str(ADDON_MCP_DIR))

import cache as addon_cache  # noqa: E402
import media_server as addon_media_server  # noqa: E402
import profiles as addon_profiles  # noqa: E402
import server as addon_server  # noqa: E402
import taxonomy as addon_taxonomy  # noqa: E402
import vault_client as addon_client  # noqa: E402

from agent_vault_mcp import taxonomy as core_taxonomy  # noqa: E402

# Minimal valid 1x1 PNG bytes for magic-byte verification tests.
_VALID_PNG = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0"
    b"\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _http_req(
    origin: str,
    path_and_query: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlparse(origin)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=5)
    try:
        conn.request(method, path_and_query, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, body
    finally:
        conn.close()


class _FakeVaultHTTPServer:
    """Minimal loopback Streamable HTTP MCP server for testing VaultMCPClient."""

    def __init__(self) -> None:
        self.deleted_sessions: list[str] = []
        self.post_count = 0
        self.connections_seen: list[int] = []
        self.redirect_target: str | None = None
        self.asset_bytes = b"hello-signed-asset"
        self.session_id = "sess-test-123"
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                parent.post_count += 1
                parent.connections_seen.append(id(self.connection))
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b"{}"
                payload = json.loads(raw.decode("utf-8"))
                method = payload.get("method")
                req_id = payload.get("id")
                if method == "initialize":
                    body = json.dumps(
                        {"jsonrpc": "2.0", "id": req_id, "result": {"capabilities": {}}}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("mcp-session-id", parent.session_id)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if method == "notifications/initialized":
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if method == "tools/call":
                    tool_name = (payload.get("params") or {}).get("name", "")
                    if tool_name == "missing_tool":
                        body = json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {"code": -32601, "message": "Unknown tool: missing_tool"},
                            }
                        ).encode("utf-8")
                    else:
                        result_obj = {"ok": True, "tool": tool_name}
                        body = json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "content": [{"type": "text", "text": json.dumps(result_obj)}],
                                    "isError": False,
                                },
                            }
                        ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_DELETE(self) -> None:
                sid = self.headers.get("mcp-session-id", "")
                parent.deleted_sessions.append(sid)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self) -> None:
                if self.path == "/redirect-evil" and parent.redirect_target:
                    self.send_response(302)
                    self.send_header("Location", parent.redirect_target)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path.startswith("/assets/signed/"):
                    data = parent.asset_bytes
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


# ---------------------------------------------------------------------------
# LocalMediaServer security, active-content policy, and Range 206/416
# ---------------------------------------------------------------------------


def test_local_media_server_hmac_per_file_and_headers(tmp_path: Path) -> None:
    root = tmp_path / "media"
    root.mkdir()
    img = root / "pic.png"
    img.write_bytes(_VALID_PNG)
    other = root / "other.png"
    other.write_bytes(_VALID_PNG)

    srv = addon_media_server.LocalMediaServer([root])
    try:
        # Missing signature -> 403
        st, _, _ = _http_req(srv.origin, f"/media?path={urllib.parse.quote(str(img))}")
        assert st == 403

        # Valid per-file signed URL -> 200 with strict headers & NO CORS wildcard
        signed = srv.sign_url(img)
        pq = urllib.parse.urlparse(signed).path + "?" + urllib.parse.urlparse(signed).query
        st, hdrs, body = _http_req(srv.origin, pq)
        assert st == 200
        assert body == _VALID_PNG
        assert hdrs["content-type"] == "image/png"
        assert hdrs["content-security-policy"] == "default-src 'none'; sandbox"
        assert hdrs["x-content-type-options"] == "nosniff"
        assert "access-control-allow-origin" not in hdrs
        assert hdrs.get("cross-origin-resource-policy") != "cross-origin"
        assert "content-disposition" not in hdrs

        # Swapping `path` to another file with the same signature -> 403
        tampered = pq.replace("pic.png", "other.png")
        assert tampered != pq
        st, _, _ = _http_req(srv.origin, tampered)
        assert st == 403

        # Expired token -> 403
        exp_past = str(int(time.time()) - 5)
        sig_past = srv._sign_payload(img.resolve(), int(exp_past), "0")
        qs_past = urllib.parse.urlencode({"path": str(img), "exp": exp_past, "dl": "0", "sig": sig_past})
        st, _, _ = _http_req(srv.origin, f"/media?{qs_past}")
        assert st == 403

        # Path traversal attempt -> 403
        outside = tmp_path / "secret.txt"
        outside.write_text("top-secret", encoding="utf-8")
        trav_q = urllib.parse.urlencode(
            {"path": str(root / ".." / "secret.txt"), "exp": str(int(time.time()) + 60), "dl": "0", "sig": "deadbeef"}
        )
        st, _, _ = _http_req(srv.origin, f"/media?{trav_q}")
        assert st == 403

        # OPTIONS rejected (no permissive CORS preflight)
        st, hdrs, _ = _http_req(srv.origin, pq, method="OPTIONS")
        assert st == 405
        assert "access-control-allow-origin" not in hdrs
    finally:
        srv.close()


@pytest.mark.parametrize(
    ("filename", "payload"),
    [
        ("evil.svg", b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"),
        ("evil.svgz", b"\x1f\x8b\x08\x00"),
        ("doc.pdf", b"%PDF-1.4\n"),
        ("page.html", b"<html><script>alert(1)</script></html>"),
        ("data.xml", b"<?xml version='1.0'?><a/>"),
        ("style.xsl", b"<xsl:stylesheet/>"),
        ("app.js", b"alert(1)"),
        ("spoof.png", b"<script>alert(1)</script>"),  # bad magic bytes!
    ],
)
def test_local_media_server_forces_attachment_for_active_or_spoofed_types(
    tmp_path: Path, filename: str, payload: bytes
) -> None:
    root = tmp_path / "media"
    root.mkdir()
    f = root / filename
    f.write_bytes(payload)
    srv = addon_media_server.LocalMediaServer([root])
    try:
        signed = srv.sign_url(f, download=False)
        parsed = urllib.parse.urlparse(signed)
        st, hdrs, _ = _http_req(srv.origin, f"{parsed.path}?{parsed.query}")
        assert st == 200
        assert hdrs["content-type"] == "application/octet-stream"
        assert hdrs.get("content-disposition", "").startswith("attachment;")
        assert hdrs["content-security-policy"] == "default-src 'none'; sandbox"
        assert hdrs["x-content-type-options"] == "nosniff"
    finally:
        srv.close()


def test_local_media_server_range_206_416_and_head(tmp_path: Path) -> None:
    root = tmp_path / "media"
    root.mkdir()
    vid = root / "clip.mp4"
    vid.write_bytes(b"0123456789abcdef")
    srv = addon_media_server.LocalMediaServer([root])
    try:
        signed = srv.sign_url(vid)
        parsed = urllib.parse.urlparse(signed)
        pq = f"{parsed.path}?{parsed.query}"

        st, hdrs, body = _http_req(srv.origin, pq, headers={"Range": "bytes=4-9"})
        assert st == 206
        assert body == b"456789"
        assert hdrs["content-range"] == "bytes 4-9/16"

        st, hdrs, body = _http_req(srv.origin, pq, headers={"Range": "bytes=99-120"})
        assert st == 416
        assert hdrs["content-range"] == "bytes */16"
        assert body == b""

        st, hdrs, body = _http_req(srv.origin, pq, method="HEAD")
        assert st == 200
        assert hdrs["content-length"] == "16"
        assert body == b""
    finally:
        srv.close()


# ---------------------------------------------------------------------------
# _ensure_media_local traversal sanitization, permissions & locking
# ---------------------------------------------------------------------------


def test_ensure_media_local_sanitizes_sha256_and_sets_private_perms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    media_dir = tmp_path / "media_cache"
    monkeypatch.setattr(addon_server, "MEDIA_CACHE_DIR", media_dir)

    evil_sha = "../../etc/passwd"
    built = addon_server._build_local_media_path(42, "../../evil/foo.png", evil_sha)
    assert built.resolve().is_relative_to(media_dir.resolve())
    assert ".." not in built.name
    assert "/" not in built.name

    fake = _FakeVaultHTTPServer()
    try:
        cli = addon_client.VaultMCPClient(fake.origin, "tok")
        signed_url = f"{fake.origin}/assets/signed/abc"
        with (
            patch.object(addon_server, "_get_vault_client", return_value=cli),
            patch.object(addon_server, "_vault_call", return_value={"url": signed_url}),
        ):
            dest = addon_server._ensure_media_local(42, "../../evil/foo.png", evil_sha)
        assert dest.resolve().is_relative_to(media_dir.resolve())
        assert dest.read_bytes() == fake.asset_bytes
        if os.name == "posix":
            assert stat.S_IMODE(media_dir.stat().st_mode) == 0o700
            assert stat.S_IMODE(dest.stat().st_mode) == 0o600
        cli.close()
    finally:
        fake.close()


def test_ensure_media_local_per_media_lock_avoids_double_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    media_dir = tmp_path / "media_cache"
    monkeypatch.setattr(addon_server, "MEDIA_CACHE_DIR", media_dir)
    signed_calls = 0
    count_lock = threading.Lock()
    fake = _FakeVaultHTTPServer()
    try:
        cli = addon_client.VaultMCPClient(fake.origin, "tok")

        def _fake_vault_call(name: str, args: dict[str, object]) -> dict[str, str]:
            nonlocal signed_calls
            time.sleep(0.05)
            with count_lock:
                signed_calls += 1
            return {"url": f"{fake.origin}/assets/signed/locktest"}

        with (
            patch.object(addon_server, "_get_vault_client", return_value=cli),
            patch.object(addon_server, "_vault_call", side_effect=_fake_vault_call),
            ThreadPoolExecutor(max_workers=4) as pool,
        ):
            results = list(
                pool.map(lambda _: addon_server._ensure_media_local(7, "a.bin", "abcdef123456"), range(4))
            )
        assert len({str(p) for p in results}) == 1
        assert signed_calls == 1
        cli.close()
    finally:
        fake.close()


# ---------------------------------------------------------------------------
# VaultMCPClient SSRF/file:// rejection, keep-alive, DELETE /mcp, retry scope
# ---------------------------------------------------------------------------


def test_vault_client_rejects_file_scheme_cross_origin_and_redirect(tmp_path: Path) -> None:
    fake = _FakeVaultHTTPServer()
    try:
        cli = addon_client.VaultMCPClient(fake.origin, "tok")
        dest = tmp_path / "out.bin"

        with pytest.raises(ValueError, match="Disallowed URL scheme"):
            cli.download_signed("file:///etc/passwd", dest)

        with pytest.raises(ValueError, match="Disallowed URL scheme"):
            cli.download_signed("ftp://127.0.0.1/secret", dest)

        with pytest.raises(ValueError, match="cross-origin"):
            cli.download_signed("http://127.0.0.1:1/assets/signed/x", dest)

        fake.redirect_target = "http://evil.example.com/steal"
        with pytest.raises(ValueError, match="cross-origin redirect"):
            cli.download_signed(f"{fake.origin}/redirect-evil", dest)

        assert not dest.exists()
        cli.close()
    finally:
        fake.close()


def test_vault_client_keepalive_and_delete_on_close() -> None:
    fake = _FakeVaultHTTPServer()
    try:
        cli = addon_client.VaultMCPClient(fake.origin, "tok")
        res1 = cli.call_tool("memory_index", {"limit": 1})
        res2 = cli.call_tool("asset_list", {"limit": 1})
        assert res1["ok"] is True
        assert res2["ok"] is True
        # initialize + notifications/initialized + 2 tool calls reused one TCP socket
        assert len(set(fake.connections_seen)) == 1
        cli.close()
        assert fake.deleted_sessions == [fake.session_id]
    finally:
        fake.close()


def test_vault_call_retries_only_on_session_or_transport_errors() -> None:
    class DummyClient:
        def __init__(self, exc: Exception) -> None:
            self.session_id: str | None = "sid-1"
            self.calls = 0
            self._exc = exc

        def call_tool(self, name: str, args: dict[str, object]) -> dict[str, object]:
            self.calls += 1
            if self.calls == 1:
                raise self._exc
            return {"ok": True}

    # Permission error -> NOT retried
    perm_cli = DummyClient(RuntimeError("HTTP 403 from MCP endpoint: Forbidden"))
    with patch.object(addon_server, "_get_vault_client", return_value=perm_cli):
        with pytest.raises(RuntimeError, match="403"):
            addon_server._vault_call("memory_get", {"uid": "x"})
    assert perm_cli.calls == 1
    assert perm_cli.session_id == "sid-1"

    # Session expired -> cleared & retried once
    exp_cli = DummyClient(addon_client.SessionExpiredError("session expired"))
    with patch.object(addon_server, "_get_vault_client", return_value=exp_cli):
        assert addon_server._vault_call("memory_get", {"uid": "x"}) == {"ok": True}
    assert exp_cli.calls == 2

    # Transport error -> cleared & retried once
    tr_cli = DummyClient(addon_client.TransportError("reset"))
    with patch.object(addon_server, "_get_vault_client", return_value=tr_cli):
        assert addon_server._vault_call("memory_get", {"uid": "x"}) == {"ok": True}
    assert tr_cli.calls == 2


# ---------------------------------------------------------------------------
# memory_graph fallback restriction & asset_preview_text
# ---------------------------------------------------------------------------


def test_memory_graph_fallback_restricted_to_tool_not_found() -> None:
    addon_server.clear_all_caches()

    # Transient timeout must NOT trigger N+1 fallback
    with patch.object(
        addon_server,
        "_vault_call",
        side_effect=addon_client.TransportError("timed out"),
    ) as mock_call:
        with pytest.raises(addon_client.TransportError):
            addon_server.memory_graph()
        assert mock_call.call_count == 1

    # ToolNotFoundError DOES trigger legacy fallback cleanly
    def _legacy(name: str, args: dict[str, object]) -> dict[str, object]:
        if name == "memory_graph":
            raise addon_client.ToolNotFoundError("Unknown tool: memory_graph")
        if name == "memory_index":
            return {
                "total": 1,
                "entries": [
                    {"uid": "m1", "ts": "2026-01-01", "scope": "journal", "visibility": "private", "title": "Hello"}
                ],
            }
        if name == "memory_related":
            return {"related": []}
        raise AssertionError(f"Unexpected call {name}")

    with patch.object(addon_server, "_vault_call", side_effect=_legacy):
        graph = addon_server.memory_graph()
    assert len(graph["nodes"]) == 1
    assert graph["nodes"][0]["uid"] == "m1"


def test_asset_preview_text_truncation_and_binary_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    media_dir = tmp_path / "media"
    media_dir.mkdir()
    monkeypatch.setattr(addon_server, "MEDIA_CACHE_DIR", media_dir)

    text_file = media_dir / "1_abcdef123456_sample.svg"
    # Multi-byte UTF-8 characters near boundary
    text_file.write_bytes(("á" * 200).encode("utf-8"))
    with patch.object(addon_server, "_ensure_media_local", return_value=text_file):
        res = addon_server.asset_preview_text(1, "sample.svg", "abcdef123456", max_bytes=257)
    assert res["ok"] is True
    assert res["truncated"] is True
    assert res["is_active_type"] is True
    assert "\ufffd" not in res["text"]

    bin_file = media_dir / "2_abcdef123456_bin.dat"
    bin_file.write_bytes(b"abc\x00def")
    with patch.object(addon_server, "_ensure_media_local", return_value=bin_file):
        res_bin = addon_server.asset_preview_text(2, "bin.dat", "abcdef123456", max_bytes=256)
    assert res_bin["ok"] is False
    assert res_bin["binary"] is True


# ---------------------------------------------------------------------------
# LRU+TTL cache, disk quota eviction, taxonomy parity, bootstrap, thumbs
# ---------------------------------------------------------------------------


def test_lru_ttl_cache_and_disk_quota_eviction(tmp_path: Path) -> None:
    c: addon_cache.LRUTTLCache[int] = addon_cache.LRUTTLCache(max_size=2, ttl_seconds=0.15)
    c.set("a", 1)
    c.set("b", 2)
    assert c.get("a") == 1  # refresh 'a'
    c.set("c", 3)  # evicts 'b'
    assert c.get("b") is None
    assert c.get("a") == 1
    time.sleep(0.2)
    assert c.get("a") is None

    qdir = tmp_path / "quota"
    qdir.mkdir()
    f1 = qdir / "old.bin"
    f2 = qdir / "mid.bin"
    f3 = qdir / "new.bin"
    f1.write_bytes(b"x" * 100)
    os.utime(f1, (1000, 1000))
    f2.write_bytes(b"y" * 100)
    os.utime(f2, (2000, 2000))
    f3.write_bytes(b"z" * 100)
    os.utime(f3, (3000, 3000))

    removed = addon_cache.enforce_dir_quota(qdir, max_bytes=150)
    assert removed == 2
    assert not f1.exists()
    assert not f2.exists()
    assert f3.exists()


@pytest.mark.parametrize(
    ("mime", "filename"),
    [
        ("image/svg+xml", "icon.svg"),
        ("", "diagram.svg"),
        ("image/png", "photo.png"),
        ("video/mp4", "clip.mp4"),
        ("audio/mpeg", "song.mp3"),
        ("application/pdf", "paper.pdf"),
        ("text/plain", "script.py"),
        ("", "Dockerfile"),
        ("", "bundle.tar"),
        ("application/octet-stream", "unknown.bin"),
    ],
)
def test_taxonomy_kind_parity_with_core_server(mime: str, filename: str) -> None:
    assert addon_taxonomy.classify_kind(mime, filename) == core_taxonomy.classify_asset_kind(
        mime, filename
    )


def test_asset_thumbs_skips_oversized_remote_video(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    addon_server.clear_all_caches()
    monkeypatch.setattr(addon_server, "MEDIA_CACHE_DIR", tmp_path / "media")
    monkeypatch.setattr(addon_server, "MAX_VIDEO_THUMB_BYTES", 1024)

    big_video_entry = {
        "uid": "vid-big",
        "media": [
            {
                "media_id": 99,
                "rel_path": "big.mp4",
                "mime_type": "video/mp4",
                "sha256": "deadbeef1234",
                "size_bytes": 10 * 1024 * 1024,
            }
        ],
    }
    with (
        patch.object(addon_server, "_asset_get_cached", return_value=big_video_entry),
        patch.object(addon_server, "_ensure_media_local") as mock_dl,
    ):
        res = addon_server.asset_thumbs(["vid-big"])
    assert res == {"thumbs": {}}
    mock_dl.assert_not_called()


def test_bootstrap_omits_media_token_derives_overview_and_tool_surface(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = addon_profiles.ProfileStore(tmp_path)
    monkeypatch.setattr(addon_server, "PROFILE_STORE", store)
    monkeypatch.setattr(addon_server, "MEDIA_CACHE_DIR", tmp_path / "media")
    monkeypatch.setattr(addon_server, "THUMB_CACHE_DIR", tmp_path / "thumbs")
    store.upsert_profile("Primary Vault", "http://127.0.0.1:8765", secrets.token_urlsafe(24))

    model_visible = [
        t["name"]
        for t in addon_server.MCP_TOOLS
        if ((t.get("_meta") or {}).get("ui") or {}).get("visibility") != ["app"]
    ]
    app_only = [
        t["name"]
        for t in addon_server.MCP_TOOLS
        if ((t.get("_meta") or {}).get("ui") or {}).get("visibility") == ["app"]
    ]
    assert len(model_visible) == 26
    assert len(app_only) == 20
    assert "agent_vault_open" in model_visible
    for expected in (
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
        "resource_grant",
        "resource_revoke",
        "resource_grants",
        "asset_list",
        "asset_search",
        "asset_get",
        "asset_signed_url",
        "asset_register",
        "asset_upload",
        "asset_download",
    ):
        assert expected in model_visible
    assert "agent_vault_taxonomy_list" in app_only
    assert "agent_vault_scope_manage" in app_only
    assert "agent_vault_tag_manage" in app_only

    srv = addon_server.AgentVaultMCPAppServer()
    try:
        addon_server._VAULT_ENTRY_CACHE.set("stale", {"uid": "stale"})
        with (
            patch.object(
                addon_server,
                "memory_list",
                return_value={
                    "memories": [],
                    "total": 0,
                    "total_available": 12,
                    "offset": 0,
                    "has_more": False,
                    "scopes": [],
                    "top_tags": [],
                },
            ) as mock_mem,
            patch.object(
                addon_server,
                "asset_list",
                return_value={
                    "entries": [],
                    "total": 7,
                    "offset": 0,
                    "has_more": False,
                    "kinds": [{"kind": "image", "count": 7}],
                    "top_tags": [{"tag": "art", "count": 4}],
                },
            ) as mock_ast,
        ):
            payload = srv._bootstrap_payload()

        assert "media_token" not in payload
        assert "media_origin" not in payload
        assert payload["overview"]["memory"]["total"] == 12
        assert payload["overview"]["assets"]["total"] == 7
        assert "collections" not in payload["overview"]["assets"]
        assert mock_mem.call_args.kwargs["limit"] == 50
        assert mock_ast.call_args.kwargs["limit"] == 50
        assert addon_server._VAULT_ENTRY_CACHE.get("stale") is None
    finally:
        srv.close()


def test_memory_get_parallelizes_around_and_related() -> None:
    barrier = threading.Barrier(2, timeout=2.0)

    def _fake_vault(name: str, args: dict[str, object]) -> dict[str, object]:
        if name == "memory_get":
            return {"uid": "m1", "ts": "2026-01-01", "scope": "journal", "visibility": "private", "title": "T", "body": "B"}
        if name == "memory_around":
            barrier.wait()
            return {"entries": [{"uid": "m1", "title": "T", "ts": "2026-01-01", "is_target": True}]}
        if name == "memory_related":
            barrier.wait()
            return {"related": [], "source": "graph"}
        raise AssertionError(f"Unexpected call {name}")

    with (
        patch.object(addon_server, "_vault_call", side_effect=_fake_vault),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        res = addon_server.memory_get("m1", io_pool=pool)
    assert res["memory"]["uid"] == "m1"
    assert res["memory"]["related_source"] == "graph"


def test_addon_versions_synced() -> None:
    plugin_json = json.loads((ADDON_ROOT / "plugin.json").read_text(encoding="utf-8"))
    pkg_json = json.loads((ADDON_ROOT / "ui" / "package.json").read_text(encoding="utf-8"))
    state_js = (ADDON_ROOT / "ui" / "src" / "state.js").read_text(encoding="utf-8")
    app_js = (ADDON_ROOT / "ui" / "src" / "app.js").read_text(encoding="utf-8")

    assert plugin_json["version"] == "0.4.4"
    assert addon_server.APP_VERSION == "0.4.4"
    assert addon_client.CLIENT_VERSION == "0.4.4"
    assert pkg_json["version"] == "0.4.4"
    assert "'0.4.4'" in state_js
    assert "'0.4.4'" in app_js


def test_write_private_file_and_download_without_os_fchmod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delattr(os, "fchmod", raising=False)

    cache_target = tmp_path / "private.bin"
    addon_cache.write_private_file(cache_target, b"hello")
    assert cache_target.read_bytes() == b"hello"

    payload = b"signed-payload-bytes"

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{port}"
        client = addon_client.VaultMCPClient(origin, "test-token")
        dl_target = tmp_path / "downloads" / "asset.bin"
        client.download_signed(f"{origin}/assets/signed/abc", dl_target)
        assert dl_target.read_bytes() == payload
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def test_send_unicode_safe_on_cp1252_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = io.BytesIO()
    cp1252_stdout = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", cp1252_stdout)

    server = addon_server.AgentVaultMCPAppServer.__new__(addon_server.AgentVaultMCPAppServer)
    server._write_lock = threading.Lock()
    expected = "\u2194 (\u2194) and emoji \U0001f680"
    server._send({"jsonrpc": "2.0", "id": 1, "result": {"text": expected}})

    decoded = raw.getvalue().decode("cp1252")
    assert json.loads(decoded)["result"]["text"] == expected


def test_configure_stdio_utf8_reconfigures_streams(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str | None, str | None]] = []

    class _FakeStream:
        def __init__(self, name: str, exc: Exception | None = None) -> None:
            self._name = name
            self._exc = exc

        def reconfigure(self, *, encoding: str | None = None, errors: str | None = None) -> None:
            if self._exc is not None:
                raise self._exc
            calls.append((self._name, encoding, errors))

    class _NoReconfigure:
        pass

    monkeypatch.setattr(sys, "stdin", _FakeStream("stdin"))
    monkeypatch.setattr(sys, "stdout", _FakeStream("stdout", exc=OSError("unsupported")))
    monkeypatch.setattr(sys, "stderr", _NoReconfigure())

    addon_server._configure_stdio_utf8()
    assert calls == [("stdin", "utf-8", "replace")]


def test_profile_store_crud_permissions_and_no_secret_leak(tmp_path: Path) -> None:
    store = addon_profiles.ProfileStore(tmp_path)
    tok_a = secrets.token_urlsafe(24)
    rt_a = secrets.token_urlsafe(24)
    tok_b = secrets.token_urlsafe(24)

    empty = store.list_public()
    assert empty["active_profile_id"] is None
    assert empty["profiles"] == []

    p1, pub1 = store.upsert_profile(
        "Alpha Vault",
        "https://alpha.example.com/mcp",
        tok_a,
        refresh_token=rt_a,
        client_id="cid-alpha",
        auth_type="device",
    )
    assert p1["url"] == "https://alpha.example.com"
    assert p1["has_refresh_token"] is True
    assert p1["active"] is True
    assert "token" not in p1
    assert "refresh_token" not in p1
    assert pub1["active_profile_id"] == p1["id"]

    if os.name == "posix":
        mode = stat.S_IMODE(store.path.stat().st_mode)
        assert mode == 0o600

    p2, pub2 = store.upsert_profile("Beta Vault", "https://beta.example.com", tok_b, auth_type="token")
    assert pub2["active_profile_id"] == p2["id"]
    assert len(pub2["profiles"]) == 2
    serialized = json.dumps(pub2)
    assert tok_a not in serialized
    assert rt_a not in serialized
    assert tok_b not in serialized

    renamed = store.rename(p2["id"], "Beta Renamed")
    assert any(p["label"] == "Beta Renamed" for p in renamed["profiles"])

    switched = store.switch(p1["id"])
    assert switched["active_profile_id"] == p1["id"]

    was_active, after_del = store.delete(p1["id"])
    assert was_active is True
    assert after_del["active_profile_id"] == p2["id"]
    assert len(after_del["profiles"]) == 1


def test_bootstrap_onboarding_and_profile_cache_partitioning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = addon_profiles.ProfileStore(tmp_path)
    monkeypatch.setattr(addon_server, "PROFILE_STORE", store)
    monkeypatch.setattr(addon_server, "MEDIA_CACHE_DIR", tmp_path / "media")
    monkeypatch.setattr(addon_server, "THUMB_CACHE_DIR", tmp_path / "thumbs")
    addon_server._reset_active_profile_state()

    srv = addon_server.AgentVaultMCPAppServer()
    try:
        empty_payload = srv._bootstrap_payload()
        assert empty_payload["configured"] is False
        assert empty_payload["needs_onboarding"] is True
        assert empty_payload["profiles"]["profiles"] == []

        p1, _ = store.upsert_profile("First", "http://127.0.0.1:8001", secrets.token_urlsafe(20))
        path_p1 = addon_server._build_local_media_path(1, "photo.png", "abcdef123456")
        assert path_p1.parent == (tmp_path / "media" / p1["id"]).resolve()

        addon_server._VAULT_ENTRY_CACHE.set("k1", {"uid": "k1"})
        p2, _ = store.upsert_profile("Second", "http://127.0.0.1:8002", secrets.token_urlsafe(20))
        assert p2["id"] != p1["id"]
        path_p2 = addon_server._build_local_media_path(1, "photo.png", "abcdef123456")
        assert path_p2.parent == (tmp_path / "media" / p2["id"]).resolve()
        assert path_p1 != path_p2

        _text, is_err, structured = srv.execute_tool("agent_vault_profile_switch", {"profile_id": p1["id"]})
        assert is_err is False
        assert structured is not None
        assert structured["active_profile_id"] == p1["id"]
        assert addon_server._VAULT_ENTRY_CACHE.get("k1") is None
    finally:
        srv.close()


def test_device_flow_pair_and_auto_refresh_on_401(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = addon_profiles.ProfileStore(tmp_path)
    monkeypatch.setattr(addon_server, "PROFILE_STORE", store)
    monkeypatch.setattr(addon_server, "MEDIA_CACHE_DIR", tmp_path / "media")
    monkeypatch.setattr(addon_server, "THUMB_CACHE_DIR", tmp_path / "thumbs")
    addon_server._reset_active_profile_state()

    access_tok = secrets.token_urlsafe(24)
    new_access_tok = secrets.token_urlsafe(24)
    refresh_tok = secrets.token_urlsafe(24)
    new_refresh_tok = secrets.token_urlsafe(24)
    paired_tok = secrets.token_urlsafe(24)
    poll_state = {"calls": 0}

    class _OAuthHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, body: dict[str, object]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else ""
            if self.path == "/oauth/register":
                reg_body = json.loads(raw)
                assert isinstance(reg_body.get("redirect_uris"), list) and len(reg_body["redirect_uris"]) >= 1
                self._send_json(201, {"client_id": "dcr-client-1"})
                return
            if self.path == "/oauth/device/code":
                self._send_json(
                    200,
                    {
                        "device_code": "dev-123",
                        "user_code": "ABCD-EFGH",
                        "verification_uri": f"http://{self.headers.get('Host', '127.0.0.1')}/device",
                        "interval": 1,
                        "expires_in": 600,
                    },
                )
                return
            if self.path == "/oauth/token":
                params = dict(urllib.parse.parse_qsl(raw))
                if params.get("grant_type") == addon_profiles.DEVICE_GRANT_TYPE:
                    poll_state["calls"] += 1
                    if poll_state["calls"] == 1:
                        self._send_json(400, {"error": "authorization_pending"})
                        return
                    if poll_state["calls"] == 2:
                        self._send_json(400, {"error": "slow_down"})
                        return
                    self._send_json(
                        200,
                        {
                            "access_token": access_tok,
                            "refresh_token": refresh_tok,
                            "expires_in": 3600,
                        },
                    )
                    return
                if params.get("grant_type") == "refresh_token":
                    assert params.get("client_id") == "dcr-client-1"
                    assert params.get("refresh_token") == refresh_tok
                    self._send_json(
                        200,
                        {
                            "access_token": new_access_tok,
                            "refresh_token": new_refresh_tok,
                            "expires_in": 3600,
                        },
                    )
                    return
            if self.path == "/auth/pair":
                self._send_json(200, {"token": paired_tok, "label": "Paired Test"})
                return
            self._send_json(404, {"error": "not_found"})

    http_srv = ThreadingHTTPServer(("127.0.0.1", 0), _OAuthHandler)
    origin = f"http://127.0.0.1:{http_srv.server_address[1]}"
    thread = threading.Thread(target=http_srv.serve_forever, daemon=True)
    thread.start()
    app_srv = addon_server.AgentVaultMCPAppServer()
    try:
        started = addon_profiles.start_device_flow(origin, client_name="Test App")
        assert started["client_id"] == "dcr-client-1"
        assert started["user_code"] == "ABCD-EFGH"

        assert addon_profiles.poll_device_flow(origin, started["device_code"], client_id="dcr-client-1")["status"] == "pending"
        assert addon_profiles.poll_device_flow(origin, started["device_code"], client_id="dcr-client-1")["status"] == "slow_down"
        _txt, is_err, approved = app_srv.execute_tool(
            "agent_vault_profile_device_poll",
            {"label": "OAuth Vault", "url": origin, "device_code": started["device_code"], "client_id": "dcr-client-1"},
        )
        assert is_err is False
        assert approved is not None
        assert approved["status"] == "approved"
        assert access_tok not in json.dumps(approved)

        # Auto-refresh on 401
        call_tokens: list[str] = []

        def _fake_call(self: addon_client.VaultMCPClient, name: str, arguments: dict[str, object] | None = None) -> dict[str, object]:
            call_tokens.append(self.token)
            if self.token == access_tok:
                raise addon_client.UnauthorizedError("expired")
            return {"ok": True}

        with patch.object(addon_client.VaultMCPClient, "call_tool", _fake_call):
            res = addon_server._vault_call("memory_index", {"limit": 1})
        assert res == {"ok": True}
        assert call_tokens == [access_tok, new_access_tok]
        assert store.get_active()["token"] == new_access_tok  # type: ignore[index]
        assert store.get_active()["refresh_token"] == new_refresh_tok  # type: ignore[index]

        # Pairing code redemption
        paired = addon_profiles.redeem_pairing_code(origin, "CODE-1234", label="My Pair")
        assert paired["token"] == paired_tok

        # Reconnect in-place when upserting same (label, url)
        existing_id = store.get_active()["id"]  # type: ignore[index]
        reconnected, pub_after = store.upsert_profile(
            "oauth vault", origin, secrets.token_urlsafe(24), auth_type="device"
        )
        assert reconnected["id"] == existing_id
        assert len(pub_after["profiles"]) == 1
    finally:
        app_srv.close()
        http_srv.shutdown()
        http_srv.server_close()
        thread.join(timeout=2)


def test_concurrent_401_triggers_single_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = addon_profiles.ProfileStore(tmp_path)
    monkeypatch.setattr(addon_server, "PROFILE_STORE", store)
    addon_server._reset_active_profile_state()

    old_tok = secrets.token_urlsafe(24)
    new_tok = secrets.token_urlsafe(24)
    old_rt = secrets.token_urlsafe(24)
    new_rt = secrets.token_urlsafe(24)
    store.upsert_profile(
        "Concurrent Vault",
        "http://127.0.0.1:9999",
        old_tok,
        refresh_token=old_rt,
        client_id="dcr-client-conc",
        auth_type="device",
    )

    refresh_calls = {"count": 0}
    refresh_guard = threading.Lock()
    barrier = threading.Barrier(2, timeout=2.0)

    def _fake_refresh(url: str, rt: str, *, client_id: str = "") -> dict[str, object]:
        time.sleep(0.05)
        with refresh_guard:
            refresh_calls["count"] += 1
        return {"access_token": new_tok, "refresh_token": new_rt, "expires_in": 3600}

    def _fake_call(
        self: addon_client.VaultMCPClient,
        name: str,
        arguments: dict[str, object] | None = None,
    ) -> dict[str, object]:
        if self.token == old_tok:
            barrier.wait()
            raise addon_client.UnauthorizedError("expired")
        assert self.token == new_tok
        return {"ok": True, "tool": name}

    with (
        patch.object(addon_server, "refresh_access_token", side_effect=_fake_refresh),
        patch.object(addon_client.VaultMCPClient, "call_tool", _fake_call),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        f1 = pool.submit(addon_server._vault_call, "memory_list", {})
        f2 = pool.submit(addon_server._vault_call, "asset_list", {})
        r1, r2 = f1.result(), f2.result()

    assert r1 == {"ok": True, "tool": "memory_list"}
    assert r2 == {"ok": True, "tool": "asset_list"}
    assert refresh_calls["count"] == 1
    assert store.get_active()["token"] == new_tok  # type: ignore[index]
    assert store.get_active()["refresh_token"] == new_rt  # type: ignore[index]


def test_mcp_config_has_no_legacy_env_variables() -> None:
    cfg = json.loads((ADDON_ROOT / "mcp_config.json").read_text(encoding="utf-8"))
    viewer = cfg["mcpServers"]["viewer"]
    assert "variables" not in viewer
    assert "env" not in viewer
    assert "--data-dir=${PLUGIN_DATA}" in viewer["args"]


def test_make_thumb_data_uri_concurrent_threads(tmp_path: Path) -> None:
    thumbnails_mod = pytest.importorskip("thumbnails")
    if thumbnails_mod.Image is None:
        pytest.skip("Pillow not installed")

    media_dir = tmp_path / "media"
    thumb_dir = tmp_path / "thumbs"
    media_dir.mkdir()
    files: list[Path] = []
    for idx in range(6):
        p = media_dir / f"img_{idx}.png"
        p.write_bytes(_VALID_PNG)
        files.append(p)

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(
            pool.map(
                lambda fp: thumbnails_mod.make_thumb_data_uri(
                    fp,
                    media_root=media_dir,
                    thumb_cache_dir=thumb_dir,
                    max_w=128,
                    max_h=128,
                    quality=76,
                ),
                files,
            )
        )

    assert all(r.startswith("data:image/jpeg;base64,") for r in results)
    written = list(thumb_dir.glob("*.jpg"))
    assert len(written) == len(files)


def test_package_addon_zip_deterministic_and_clean(tmp_path: Path) -> None:
    script_path = REPO_ROOT / "addons" / "antigravity" / "package_addon.py"
    spec = importlib.util.spec_from_file_location("package_addon", script_path)
    assert spec is not None and spec.loader is not None
    packager = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packager)

    r1 = packager.package_addon(ADDON_ROOT, tmp_path / "run1")
    r2 = packager.package_addon(ADDON_ROOT, tmp_path / "run2")

    zip1 = Path(r1["zip_path"])
    zip2 = Path(r2["zip_path"])
    sha_file = Path(r1["sha256_path"])

    assert r1["sha256"] == r2["sha256"]
    assert zip1.read_bytes() == zip2.read_bytes()
    assert sha_file.read_text(encoding="utf-8") == f"{r1['sha256']}  {zip1.name}\n"

    with zipfile.ZipFile(zip1) as zf:
        names = set(zf.namelist())
        assert names
        assert all(name.startswith("agent-vault/") for name in names)
        for required in (
            "agent-vault/plugin.json",
            "agent-vault/mcp_config.json",
            "agent-vault/README.md",
            "agent-vault/assets/logo.svg",
            "agent-vault/skills/agent-vault/SKILL.md",
            "agent-vault/ui/dist/agent-vault.html",
            "agent-vault/mcp_server/server.py",
            "agent-vault/mcp_server/profiles.py",
        ):
            assert required in names, f"Missing {required} in packaged zip"
        for name in names:
            assert "node_modules" not in name
            assert "/ui/src/" not in name
            assert "/ui/test/" not in name
            assert "package.json" not in name
            assert "__pycache__" not in name
            assert not name.endswith(".pyc")

    with pytest.raises(ValueError, match="does not match expected version"):
        packager.package_addon(ADDON_ROOT, tmp_path / "run3", expected_version="0.0.0-mismatch")


def test_agent_tool_proxy_and_cache_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = addon_profiles.ProfileStore(tmp_path)
    monkeypatch.setattr(addon_server, "PROFILE_STORE", store)
    monkeypatch.setattr(addon_server, "MEDIA_CACHE_DIR", tmp_path / "media")
    monkeypatch.setattr(addon_server, "THUMB_CACHE_DIR", tmp_path / "thumbs")
    store.upsert_profile("Primary Vault", "http://127.0.0.1:8765", secrets.token_urlsafe(24))

    srv = addon_server.AgentVaultMCPAppServer()
    try:
        calls: list[tuple[str, dict[str, object]]] = []

        def _fake_call(
            name: str,
            arguments: dict[str, object] | None = None,
            *,
            profile: str | None = None,
        ) -> dict[str, object]:
            args_dict = dict(arguments or {})
            calls.append((name, args_dict))
            if name == "vault_scopes":
                return {"scopes": [{"name": "journal", "description": "Daily notes", "memory_count": 2}]}
            if name == "vault_tags":
                return {"tags": [{"tag": "python", "memory_count": 1, "asset_count": 2, "total_count": 3}]}
            return {"ok": True, "tool": name}

        addon_server._VAULT_ENTRY_CACHE.set("cached", {"uid": "cached"})
        with patch.object(addon_server, "_vault_call", side_effect=_fake_call):
            _t, is_err, digest = srv.execute_tool("memory_digest", {"budget": 400})
            assert is_err is False and digest == {"ok": True, "tool": "memory_digest"}
            assert addon_server._VAULT_ENTRY_CACHE.get("cached") is not None

            _t, is_err, _app = srv.execute_tool(
                "memory_append",
                {"title": "T", "body": "B", "scope": "journal"},
            )
            assert is_err is False
            assert addon_server._VAULT_ENTRY_CACHE.get("cached") is None

            _t, is_err, tax = srv.execute_tool("agent_vault_taxonomy_list", {})
            assert is_err is False and tax is not None
            assert tax["supported"] is True
            assert tax["scopes"][0]["name"] == "journal"
            assert tax["tags"][0]["asset_count"] == 2

            addon_server._VAULT_ENTRY_CACHE.set("cached2", {"uid": "cached2"})
            _t, is_err, _sc = srv.execute_tool("agent_vault_scope_manage", {"action": "create", "name": "research"})
            assert is_err is False
            assert addon_server._VAULT_ENTRY_CACHE.get("cached2") is None

            addon_server._VAULT_ENTRY_CACHE.set("cached3", {"uid": "cached3"})
            _t, is_err, _tg = srv.execute_tool("agent_vault_tag_manage", {"action": "create", "tag": "docs"})
            assert is_err is False
            assert addon_server._VAULT_ENTRY_CACHE.get("cached3") is None

        # Graceful fallback when server does not yet expose vault_scopes/vault_tags
        with patch.object(
            addon_server,
            "_vault_call",
            side_effect=addon_client.ToolNotFoundError("Unknown tool: vault_scopes"),
        ):
            _t, is_err, tax_fb = srv.execute_tool("agent_vault_taxonomy_list", {})
            assert is_err is False and tax_fb is not None
            assert tax_fb["supported"] is False
    finally:
        srv.close()


def test_asset_upload_file_path_and_download_sha256(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    payload = b"binary-asset-payload-123456"
    expected_sha = hashlib.sha256(payload).hexdigest()
    src_file = tmp_path / "photo.bin"
    src_file.write_bytes(payload)

    store = addon_profiles.ProfileStore(tmp_path)
    monkeypatch.setattr(addon_server, "PROFILE_STORE", store)
    monkeypatch.setattr(addon_server, "MEDIA_CACHE_DIR", tmp_path / "media")
    monkeypatch.setattr(addon_server, "THUMB_CACHE_DIR", tmp_path / "thumbs")
    addon_server._reset_active_profile_state()

    upload_seen: dict[str, object] = {}

    class _AssetHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            if self.path == "/assets/upload":
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                upload_seen["content_type"] = self.headers.get("Content-Type", "")
                upload_seen["has_payload"] = payload in body
                resp = json.dumps(
                    {
                        "rel_path": "owner/photo.bin",
                        "mime_type": "application/octet-stream",
                        "sha256": expected_sha,
                        "size_bytes": len(payload),
                    }
                ).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/assets/signed/ok":
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path == "/assets/signed/bad":
                bad = b"corrupted"
                self.send_response(200)
                self.send_header("Content-Length", str(len(bad)))
                self.end_headers()
                self.wfile.write(bad)
                return
            self.send_response(404)
            self.end_headers()

    http_srv = ThreadingHTTPServer(("127.0.0.1", 0), _AssetHandler)
    origin = f"http://127.0.0.1:{http_srv.server_address[1]}"
    thread = threading.Thread(target=http_srv.serve_forever, daemon=True)
    thread.start()

    store.upsert_profile("Local Vault", origin, secrets.token_urlsafe(24))
    app_srv = addon_server.AgentVaultMCPAppServer()
    try:
        signed_flags: list[bool] = []
        reg_captured: list[dict[str, object]] = []

        def _fake_vault_call(
            name: str,
            arguments: dict[str, object] | None = None,
            *,
            profile: str | None = None,
        ) -> dict[str, object]:
            args_dict = dict(arguments or {})
            if name == "asset_register":
                reg_captured.append(args_dict)
                return {"uid": "ast-1", "visibility": args_dict["visibility"]}
            if name == "asset_get":
                return {
                    "uid": "ast-1",
                    "visibility": "public",
                    "media": [{"media_id": 7, "rel_path": "owner/photo.bin", "sha256": expected_sha}],
                }
            if name == "asset_signed_url":
                signed_flags.append(bool(args_dict.get("public_only")))
                suffix = "bad" if args_dict.get("public_only") else "ok"
                return {"url": f"{origin}/assets/signed/{suffix}"}
            raise AssertionError(f"Unexpected call {name}")

        with patch.object(addon_server, "_vault_call", side_effect=_fake_vault_call):
            _txt, is_err, up_res = app_srv.execute_tool(
                "asset_upload",
                {
                    "file_path": str(src_file),
                    "title": "Uploaded Bin",
                    "visibility": "public",
                    "tags": ["bin"],
                },
            )
            assert is_err is False and up_res is not None
            assert upload_seen["has_payload"] is True
            assert "multipart/form-data" in str(upload_seen["content_type"])
            assert reg_captured[0]["visibility"] == "public"
            assert reg_captured[0]["media_items"][0]["rel_path"] == "owner/photo.bin"  # type: ignore[index]

            out_ok = tmp_path / "dl_ok.bin"
            _txt, is_err, dl_res = app_srv.execute_tool(
                "asset_download",
                {"uid": "ast-1", "dest_path": str(out_ok), "public_only": False},
            )
            assert is_err is False and dl_res is not None
            assert out_ok.read_bytes() == payload
            assert dl_res["sha256"] == expected_sha
            assert signed_flags[-1] is False

            # SHA-256 mismatch deletes file and reports error
            out_bad = tmp_path / "dl_bad.bin"
            txt_bad, is_err_bad, _dl_bad = app_srv.execute_tool(
                "asset_download",
                {"uid": "ast-1", "dest_path": str(out_bad), "public_only": True},
            )
            assert is_err_bad is True
            assert "SHA-256" in txt_bad
            assert not out_bad.exists()
            assert signed_flags[-1] is True
    finally:
        app_srv.close()
        http_srv.shutdown()
        http_srv.server_close()
        thread.join(timeout=2)


def test_profile_store_resolve_rules(tmp_path: Path) -> None:
    store = addon_profiles.ProfileStore(tmp_path)
    assert store.resolve(None) is None
    assert store.resolve("   ") is None
    with pytest.raises(ValueError, match="Unknown vault profile"):
        store.resolve("ghost")

    p_alpha, _ = store.upsert_profile("Alpha", "https://alpha.example.com", secrets.token_urlsafe(16), activate=True)
    p_beta, _ = store.upsert_profile("Beta", "https://beta.example.com", secrets.token_urlsafe(16), activate=False)

    assert store.resolve(None)["id"] == p_alpha["id"]  # type: ignore[index]
    assert store.resolve("  ")["id"] == p_alpha["id"]  # type: ignore[index]
    assert store.resolve("beta")["id"] == p_beta["id"]  # type: ignore[index]
    assert store.resolve("BETA")["id"] == p_beta["id"]  # type: ignore[index]
    assert store.resolve(p_beta["id"])["id"] == p_beta["id"]  # type: ignore[index]

    with pytest.raises(ValueError, match=r"Alpha.*Beta|Beta.*Alpha"):
        store.resolve("nonexistent")

    # Duplicate label across two servers fails closed and instructs using exact ID.
    p_beta2, _ = store.upsert_profile("Beta", "https://beta2.example.com", secrets.token_urlsafe(16), activate=False)
    with pytest.raises(ValueError, match="Ambiguous vault profile label"):
        store.resolve("beta")
    assert store.resolve(p_beta2["id"])["id"] == p_beta2["id"]  # type: ignore[index]


def test_mcp_tools_expose_optional_profile_without_extra_tools() -> None:
    model_visible = [
        t for t in addon_server.MCP_TOOLS
        if (t.get("_meta") or {}).get("ui", {}).get("visibility") != ["app"]
    ]
    app_only = [
        t for t in addon_server.MCP_TOOLS
        if (t.get("_meta") or {}).get("ui", {}).get("visibility") == ["app"]
    ]
    assert len(model_visible) == 26
    assert len(app_only) == 20
    for tool in model_visible:
        props = (tool.get("inputSchema") or {}).get("properties") or {}
        if tool["name"] == "agent_vault_open":
            assert "profile" not in props
        else:
            assert "profile" in props
            assert "profile" not in ((tool.get("inputSchema") or {}).get("required") or [])


def test_execute_tool_per_profile_routing_and_refresh(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib

    store = addon_profiles.ProfileStore(tmp_path)
    monkeypatch.setattr(addon_server, "PROFILE_STORE", store)
    monkeypatch.setattr(addon_server, "DATA_DIR", tmp_path)
    monkeypatch.setattr(addon_server, "MEDIA_CACHE_DIR", tmp_path / "media")
    monkeypatch.setattr(addon_server, "THUMB_CACHE_DIR", tmp_path / "thumbs")
    addon_server._reset_active_profile_state()

    tok_a = secrets.token_urlsafe(18)
    tok_b_old = secrets.token_urlsafe(18)
    tok_b_new = secrets.token_urlsafe(18)
    rt_b = secrets.token_urlsafe(18)
    payload = b"beta-file-bytes"
    payload_sha = hashlib.sha256(payload).hexdigest()

    seen: dict[str, list[dict[str, object]]] = {"alpha": [], "beta": []}

    def _make_handler(tag: str, valid_tokens: set[str], refresh_target: tuple[str, str] | None = None):
        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, obj: dict[str, object], extra_headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_DELETE(self) -> None:
                self.send_response(204)
                self.end_headers()

            def do_GET(self) -> None:
                if self.path == "/assets/signed/beta":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length)
                if self.path == "/oauth/token" and refresh_target is not None:
                    old_rt, new_tok = refresh_target
                    if old_rt.encode("utf-8") in raw_body:
                        valid_tokens.add(new_tok)
                        self._send_json(200, {"access_token": new_tok, "refresh_token": old_rt})
                        return
                    self._send_json(400, {"error": "invalid_grant"})
                    return
                auth = self.headers.get("Authorization", "")
                if auth not in {f"Bearer {t}" for t in valid_tokens}:
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if self.path == "/assets/upload":
                    seen[tag].append({"kind": "upload", "has_payload": payload in raw_body})
                    self._send_json(
                        201,
                        {
                            "rel_path": f"{tag}/item.bin",
                            "mime_type": "application/octet-stream",
                            "sha256": payload_sha,
                            "size_bytes": len(payload),
                        },
                    )
                    return
                if self.path == "/mcp":
                    req = json.loads(raw_body.decode("utf-8"))
                    method = req.get("method")
                    if method == "notifications/initialized":
                        self.send_response(202)
                        self.end_headers()
                        return
                    if method == "initialize":
                        self._send_json(
                            200,
                            {"jsonrpc": "2.0", "id": req.get("id"), "result": {"capabilities": {"tools": {}}}},
                            {"mcp-session-id": f"sess-{tag}"},
                        )
                        return
                    if method == "tools/call":
                        params = req.get("params") or {}
                        tname = str(params.get("name") or "")
                        targs = dict(params.get("arguments") or {})
                        seen[tag].append({"tool": tname, "args": targs, "token": auth})
                        if tname == "memory_digest":
                            body_obj = {"owner": tag, "has_profile_arg": "profile" in targs}
                        elif tname == "asset_register":
                            body_obj = {"uid": f"{tag}-ast-1", "owner": tag}
                        elif tname == "asset_get":
                            body_obj = {
                                "uid": targs.get("uid"),
                                "visibility": "private",
                                "media": [{"media_id": 9, "rel_path": f"{tag}/item.bin", "sha256": payload_sha}],
                            }
                        elif tname == "asset_signed_url":
                            origin = f"http://127.0.0.1:{self.server.server_address[1]}"  # type: ignore[attr-defined]
                            body_obj = {"url": f"{origin}/assets/signed/{tag}"}
                        else:
                            body_obj = {"ok": True, "owner": tag}
                        self._send_json(
                            200,
                            {
                                "jsonrpc": "2.0",
                                "id": req.get("id"),
                                "result": {"content": [{"type": "text", "text": json.dumps(body_obj)}]},
                            },
                        )
                        return
                self.send_response(404)
                self.end_headers()

        return _Handler

    alpha_tokens = {tok_a}
    beta_tokens = {tok_b_old}
    srv_a = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler("alpha", alpha_tokens))
    srv_b = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler("beta", beta_tokens, refresh_target=(rt_b, tok_b_new)))
    url_a = f"http://127.0.0.1:{srv_a.server_address[1]}"
    url_b = f"http://127.0.0.1:{srv_b.server_address[1]}"
    th_a = threading.Thread(target=srv_a.serve_forever, daemon=True)
    th_b = threading.Thread(target=srv_b.serve_forever, daemon=True)
    th_a.start()
    th_b.start()

    p_alpha, _ = store.upsert_profile("Alpha", url_a, tok_a, activate=True)
    p_beta, _ = store.upsert_profile("Beta", url_b, tok_b_old, refresh_token=rt_b, auth_type="device", activate=False)
    app_srv = addon_server.AgentVaultMCPAppServer()
    try:
        # 1. Explicit profile="Beta" routes to Beta and strips `profile` arg; Alpha stays active.
        _txt, is_err, res_b = app_srv.execute_tool("memory_digest", {"budget": 400, "profile": "Beta"})
        assert is_err is False and res_b is not None
        assert res_b["owner"] == "beta"
        assert res_b["has_profile_arg"] is False
        assert store.get_active()["id"] == p_alpha["id"]  # type: ignore[index]

        # 2. Omitting profile still routes to active profile (Alpha).
        _txt, is_err, res_a = app_srv.execute_tool("memory_digest", {"budget": 400})
        assert is_err is False and res_a is not None
        assert res_a["owner"] == "alpha"

        # 3. Unknown profile fails closed.
        txt_g, is_err_g, _res_g = app_srv.execute_tool("memory_digest", {"profile": "Ghost"})
        assert is_err_g is True
        assert "Unknown vault profile" in txt_g
        assert "Alpha" in txt_g and "Beta" in txt_g

        # 4. Non-string profile fails closed.
        txt_t, is_err_t, _res_t = app_srv.execute_tool("memory_digest", {"profile": 123})
        assert is_err_t is True and "string" in txt_t

        # 5. asset_upload & asset_download route to Beta when profile="beta".
        src_file = tmp_path / "beta.bin"
        src_file.write_bytes(payload)
        _txt, is_err, up_res = app_srv.execute_tool(
            "asset_upload",
            {"file_path": str(src_file), "title": "Beta File", "profile": "beta"},
        )
        assert is_err is False and up_res is not None
        assert up_res["owner"] == "beta"
        assert any(c.get("kind") == "upload" and c.get("has_payload") for c in seen["beta"])

        dl_path = tmp_path / "beta_dl.bin"
        _txt, is_err, dl_res = app_srv.execute_tool(
            "asset_download",
            {"uid": "beta-ast-1", "dest_path": str(dl_path), "profile": "Beta"},
        )
        assert is_err is False and dl_res is not None
        assert dl_path.read_bytes() == payload

        # 6. 401 refresh for profile="Beta" rotates Beta's token only; Alpha stays untouched and active.
        beta_tokens.discard(tok_b_old)
        _txt, is_err, res_b2 = app_srv.execute_tool("memory_digest", {"budget": 200, "profile": "Beta"})
        assert is_err is False and res_b2 is not None
        assert res_b2["owner"] == "beta"
        assert store.get_by_id(p_beta["id"])["token"] == tok_b_new  # type: ignore[index]
        assert store.get_by_id(p_alpha["id"])["token"] == tok_a  # type: ignore[index]
        assert store.get_active()["id"] == p_alpha["id"]  # type: ignore[index]
    finally:
        app_srv.close()
        srv_a.shutdown()
        srv_b.shutdown()
        srv_a.server_close()
        srv_b.server_close()
        th_a.join(timeout=2)
        th_b.join(timeout=2)


def _multiprocess_upsert_worker(data_dir_str: str, idx: int) -> None:
    store = addon_profiles.ProfileStore(Path(data_dir_str))
    store.upsert_profile(
        f"Vault {idx}",
        f"https://vault-{idx}.example.com",
        f"tok-{idx}",
        activate=False,
    )


def test_profile_store_cross_process_flock_preserves_all_writes(tmp_path: Path) -> None:
    import multiprocessing

    ctx = multiprocessing.get_context("spawn")
    procs = [
        ctx.Process(target=_multiprocess_upsert_worker, args=(str(tmp_path), i))
        for i in range(6)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=15)
        assert p.exitcode == 0

    store = addon_profiles.ProfileStore(tmp_path)
    pub = store.list_public()
    labels = {p["label"] for p in pub["profiles"]}
    assert labels == {f"Vault {i}" for i in range(6)}
    assert (tmp_path / ".profiles.lock").is_file()
