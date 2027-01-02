"""Unit tests for v0.6.7 structural refactor tracks (remote CLI 24-tool parity, SHA-256 downloads)."""

from __future__ import annotations

import argparse
import hashlib
import http.server
import secrets
import threading
from pathlib import Path
from typing import Any

import pytest

from agent_vault_mcp import remote_cli
from agent_vault_mcp.remote_client import download_verified_file


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    remote_cli.register_remote_parser(sub)
    return parser


def test_remote_cli_24_tool_dispatch(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    dummy_tok = secrets.token_urlsafe(12)

    def _fake_call(url: str, token: str, tool: str, args: dict[str, Any]) -> tuple[bool, Any]:
        assert url == "https://vault.example.com"
        assert token == dummy_tok
        calls.append((tool, args))
        return False, {"ok": True, "tool": tool}

    monkeypatch.setenv("AGENT_VAULT_URL", "https://vault.example.com")
    monkeypatch.setenv("AGENT_VAULT_TOKEN", dummy_tok)
    monkeypatch.setattr(remote_cli, "mcp_call_tool", _fake_call)

    parser = _build_parser()
    cases = [
        (["remote", "memory", "around", "abc123", "--window", "3", "--include-superseded"], "memory_around", {"uid": "abc123", "window": 3, "include_superseded": True}),
        (["remote", "memory", "related", "abc123", "--limit", "4", "--min-similarity", "0.5"], "memory_related", {"uid": "abc123", "limit": 4, "min_similarity": 0.5, "include_superseded": False}),
        (["remote", "memory", "graph", "--scope", "project", "--limit", "100", "--max-edges-per-node", "2"], "memory_graph", {"scope": "project", "limit": 100, "min_similarity": 0.45, "max_edges_per_node": 2, "include_superseded": False}),
        (["remote", "memory", "link-asset", "mem1", "ast1", "--role", "reference"], "memory_link_asset", {"memory_uid": "mem1", "asset_uid": "ast1", "role": "reference"}),
        (["remote", "memory", "unlink-asset", "mem1", "ast1"], "memory_unlink_asset", {"memory_uid": "mem1", "asset_uid": "ast1"}),
        (["remote", "asset", "register", "Spec", "--path", "owner/spec.md", "--mime", "text/markdown", "--tags", "docs,spec"], "asset_register", {"title": "Spec", "media_items": [{"path": "owner/spec.md", "mime_type": "text/markdown"}], "description": "", "visibility": "private", "tags": ["docs", "spec"]}),
        (["remote", "asset", "signed-url", "42", "--public-only", "--ttl", "120"], "asset_signed_url", {"media_id": 42, "public_only": True, "ttl_seconds": 120}),
        (["remote", "scopes"], "vault_scopes", {}),
        (["remote", "scopes", "list"], "vault_scopes", {}),
        (["remote", "scopes", "create", "research", "--description", "Notes"], "vault_scope_manage", {"action": "create", "name": "research", "description": "Notes"}),
        (["remote", "scopes", "merge", "old", "new"], "vault_scope_manage", {"action": "merge", "name": "old", "target_name": "new"}),
        (["remote", "scopes", "delete", "obsolete"], "vault_scope_manage", {"action": "delete", "name": "obsolete"}),
        (["remote", "tags"], "vault_tags", {"limit": 50}),
        (["remote", "tags", "list", "--limit", "10"], "vault_tags", {"limit": 10}),
        (["remote", "tags", "update", "arch", "--description", "Architecture"], "vault_tag_manage", {"action": "update", "tag": "arch", "description": "Architecture"}),
        (["remote", "tags", "merge", "old-tag", "new-tag"], "vault_tag_manage", {"action": "merge", "tag": "old-tag", "target_tag": "new-tag"}),
        (["remote", "tags", "delete", "stale"], "vault_tag_manage", {"action": "delete", "tag": "stale"}),
        (["remote", "grants", "list", "memory", "mem1"], "resource_grants", {"resource_type": "memory", "resource_uid": "mem1"}),
        (["remote", "grants", "grant", "asset", "ast1", "alice", "--permission", "write"], "resource_grant", {"resource_type": "asset", "resource_uid": "ast1", "principal_slug": "alice", "permission": "write"}),
        (["remote", "grants", "revoke", "memory", "mem1", "alice"], "resource_revoke", {"resource_type": "memory", "resource_uid": "mem1", "principal_slug": "alice"}),
    ]

    for argv, expected_tool, expected_args in cases:
        calls.clear()
        args = parser.parse_args(argv)
        rc = args.func(args)
        assert rc == 0, argv
        assert calls == [(expected_tool, expected_args)], argv
        capsys.readouterr()


def test_download_verified_file_and_sha256_mismatch(tmp_path: Path) -> None:
    payload = b"agent-vault-verified-bytes"
    good_sha = hashlib.sha256(payload).hexdigest()

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/file":
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        dest = tmp_path / "ok.bin"
        res = download_verified_file(f"http://127.0.0.1:{port}/file", dest, expected_sha256=good_sha)
        assert res["verified"] is True
        assert dest.read_bytes() == payload

        bad_dest = tmp_path / "bad.bin"
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            download_verified_file(f"http://127.0.0.1:{port}/file", bad_dest, expected_sha256="0" * 64)
        assert not bad_dest.exists()
        assert list(tmp_path.glob(".avm-dl-*.tmp")) == []
    finally:
        server.shutdown()
        server.server_close()


def test_remote_cli_asset_download_flow(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    payload = b"signed-download-content"
    good_sha = hashlib.sha256(payload).hexdigest()
    dummy_tok = secrets.token_urlsafe(12)

    def _fake_call(_url: str, _token: str, tool: str, args: dict[str, Any]) -> tuple[bool, Any]:
        if tool == "asset_get":
            return False, {"uid": args["uid"], "media": [{"id": 7, "sha256": good_sha}]}
        if tool == "asset_signed_url":
            return False, {"url": "/assets/signed/fake-token"}
        raise AssertionError(f"Unexpected tool: {tool}")

    monkeypatch.setenv("AGENT_VAULT_URL", "http://127.0.0.1:9999")
    monkeypatch.setenv("AGENT_VAULT_TOKEN", dummy_tok)
    monkeypatch.setattr(remote_cli, "mcp_call_tool", _fake_call)
    captured: dict[str, Any] = {}

    def _fake_dl(url: str, dest: Path, *, expected_sha256: str = "", timeout: float = 60.0) -> dict[str, Any]:
        captured.update({"url": url, "dest": dest, "sha": expected_sha256})
        dest.write_bytes(payload)
        return {"downloaded": True, "path": str(dest), "sha256": expected_sha256, "verified": True}

    monkeypatch.setattr(remote_cli, "download_verified_file", _fake_dl)

    out_path = tmp_path / "dl.bin"
    args = _build_parser().parse_args(["remote", "asset", "download", "ast99", "--out", str(out_path), "--public-only"])
    assert args.func(args) == 0
    assert captured["url"] == "http://127.0.0.1:9999/assets/signed/fake-token"
    assert captured["sha"] == good_sha
    assert out_path.read_bytes() == payload
