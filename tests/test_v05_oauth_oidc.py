"""Tests for MCP OAuth 2.1 (PKCE + DCR), Device Flow (RFC 8628), Google OIDC, and zero-data-loss migration."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import jwt
import psycopg
import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa

from agent_vault_mcp.asset_store import AssetStore
from agent_vault_mcp.auth_store import AuthStore, PostgresAuthStore
from agent_vault_mcp.config import Settings
from agent_vault_mcp.memory_store import MemoryStore
from agent_vault_mcp.oauth import (
    DEVICE_GRANT_TYPE,
    clear_jwks_cache,
    derive_slug_from_email,
    hash_password,
    is_google_email_allowed,
    sanitize_next_path,
    validate_redirect_uri,
    verify_password,
    verify_pkce_s256,
)
from agent_vault_mcp.pg_asset_store import PostgresAssetStore
from agent_vault_mcp.pg_memory_store import PostgresMemoryStore
from agent_vault_mcp.server import build_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return verifier, challenge


def _parse_mcp_response(resp: httpx.Response) -> dict[str, Any]:
    ctype = resp.headers.get("content-type", "")
    if "application/json" in ctype:
        return resp.json()
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    raise AssertionError(f"Unparseable MCP response: {resp.text!r}")


def _extract_csrf(html_text: str) -> str:
    m = re.search(r"name='csrf'\s+value='([^']+)'", html_text)
    assert m, f"CSRF input not found in HTML: {html_text[:400]}"
    return m.group(1)


def _mcp_call(client: httpx.Client, token: str, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
    }
    init = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "oauth-test", "version": "1.0"},
            },
        },
    )
    assert init.status_code == 200, init.text
    sid = init.headers["mcp-session-id"]
    mcp_headers = {**headers, "mcp-session-id": sid}
    notif = client.post(
        "/mcp",
        headers=mcp_headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert notif.status_code == 202
    call = client.post(
        "/mcp",
        headers=mcp_headers,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool_name, "arguments": args}},
    )
    assert call.status_code == 200, call.text
    payload = _parse_mcp_response(call)
    result = payload["result"]
    assert not result.get("isError"), result
    return json.loads(result["content"][0]["text"])


class _MockGoogleOIDC:
    """Loopback mock Google OAuth2/OIDC server with RSA-signed id_token and JWKS."""

    def __init__(self, client_id: str = "mock-google-client-id") -> None:
        self.client_id = client_id
        self.priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk_dict = jwt.algorithms.RSAAlgorithm.to_jwk(self.priv_key.public_key(), as_dict=True)
        jwk_dict["kid"] = "mock-google-kid"
        jwk_dict["alg"] = "RS256"
        jwk_dict["use"] = "sig"
        self.jwks = {"keys": [jwk_dict]}
        self.last_nonce: str = ""
        self.user_profile: dict[str, Any] = {
            "sub": "google-sub-123",
            "email": "owner@example.com",
            "name": "Vault Owner",
            "email_verified": True,
        }
        self.last_authorize_params: dict[str, str] = {}
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def do_POST(self) -> None:
                if self.path == "/token":
                    length = int(self.headers.get("content-length", "0"))
                    _ = self.rfile.read(length)
                    now = int(time.time())
                    claims: dict[str, Any] = {
                        "iss": "https://accounts.google.com",
                        "aud": parent.client_id,
                        "sub": parent.user_profile.get("sub", "google-sub-123"),
                        "email": parent.user_profile.get("email", "owner@example.com"),
                        "email_verified": parent.user_profile.get("email_verified", True),
                        "name": parent.user_profile.get("name", "Vault Owner"),
                        "nonce": parent.last_nonce,
                        "iat": now,
                        "exp": now + 600,
                    }
                    if "hd" in parent.user_profile:
                        claims["hd"] = parent.user_profile["hd"]
                    id_token = jwt.encode(
                        claims,
                        parent.priv_key,
                        algorithm="RS256",
                        headers={"kid": "mock-google-kid"},
                    )
                    body = json.dumps(
                        {
                            "access_token": "mock-google-access-token",
                            "token_type": "Bearer",
                            "id_token": id_token,
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_GET(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path == "/jwks":
                    body = json.dumps(parent.jwks).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if parsed.path == "/userinfo":
                    auth = self.headers.get("Authorization", "")
                    if auth != "Bearer mock-google-access-token":
                        self.send_response(401)
                        self.end_headers()
                        return
                    body = json.dumps(parent.user_profile).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _start_app(settings: Settings) -> tuple[uvicorn.Server, threading.Thread, str]:
    app = build_app(settings)
    cfg = uvicorn.Config(app, host="127.0.0.1", port=settings.port, log_level="warning")
    server = uvicorn.Server(cfg)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{settings.port}"
    for _ in range(50):
        try:
            r = httpx.get(f"{base}/healthz", timeout=1.0)
            if r.status_code == 200:
                return server, thread, base
        except httpx.HTTPError:
            time.sleep(0.08)
    raise RuntimeError("Server did not start in time")


def _pg_db_url_with_schema(base_url: str, schema: str) -> str:
    sep = "&" if "?" in base_url else "?"
    return f"{base_url}{sep}options=-csearch_path%3D{schema}%2Cpublic"


def test_oauth_helpers() -> None:
    v, c = _make_pkce()
    assert verify_pkce_s256(v, c) is True
    assert verify_pkce_s256("wrong-" + v, c) is False
    assert verify_pkce_s256("short", c) is False

    assert validate_redirect_uri("https://example.com/oauth-callback") == "https://example.com/oauth-callback"
    assert validate_redirect_uri("http://127.0.0.1:9999/cb") == "http://127.0.0.1:9999/cb"
    for bad in ("http://evil.example/cb", "javascript:alert(1)", "https://example.com/cb#frag", "https://u:p@example.com/cb"):
        with pytest.raises(ValueError):
            validate_redirect_uri(bad)

    assert sanitize_next_path("/oauth/authorize?client_id=1") == "/oauth/authorize?client_id=1"
    for bad_next in ("https://evil.example", "//evil.example", "http://evil.example/x", "/\\evil"):
        assert sanitize_next_path(bad_next) == "/devices"

    pw_hash = hash_password("correct-horse-battery-staple")
    assert verify_password("correct-horse-battery-staple", pw_hash) is True
    assert verify_password("wrong", pw_hash) is False

    assert is_google_email_allowed("a@example.com", set(), set()) is False
    assert is_google_email_allowed("a@example.com", {"a@example.com"}, set()) is True
    assert is_google_email_allowed("b@example.com", {"a@example.com"}, set()) is False
    assert is_google_email_allowed("b@corp.example", set(), {"corp.example"}) is False
    assert is_google_email_allowed("b@corp.example", set(), {"corp.example"}, hosted_domain="corp.example") is True
    assert is_google_email_allowed("x@other.example", {"*"}, set()) is True
    assert derive_slug_from_email("Alice.Smith+bot@example.com") == "alice.smith-bot"


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
def test_oauth_pkce_refresh_device_oidc_and_memory_preservation(
    backend: str,
    tmp_path: Path,
) -> None:
    schema_name = ""
    base_pg_url = os.environ.get("AGENT_VAULT_TEST_DATABASE_URL", "").strip()
    db_url = ""
    if backend == "postgres":
        if not base_pg_url:
            pytest.skip("Set AGENT_VAULT_TEST_DATABASE_URL for PostgreSQL OAuth tests")
        schema_name = f"test_oauth_{secrets.token_hex(6)}"
        with psycopg.connect(base_pg_url, autocommit=True) as con:
            con.execute(f"CREATE SCHEMA {schema_name}")
        db_url = _pg_db_url_with_schema(base_pg_url, schema_name)

    clear_jwks_cache()
    mock_google = _MockGoogleOIDC()
    port = _free_port()
    data_dir = tmp_path / f"vault_{backend}"
    legacy_tok = "legacy-static-secret-token"

    try:
        # 1. Seed pre-existing memories, supersede chain, assets, links, and tags BEFORE auth/OAuth tokens exist.
        if backend == "sqlite":
            mem_store = MemoryStore(data_dir / "db" / "memory.db")
            ast_store = AssetStore(
                data_dir / "db" / "assets.db",
                data_dir / "assets",
                private_collections={"private"},
                signing_secret="test-sign",
            )
            auth_seed = AuthStore(data_dir / "db" / "auth.db")
        else:
            mem_store = PostgresMemoryStore(db_url)
            ast_store = PostgresAssetStore(
                db_url,
                data_dir / "assets",
                private_collections={"private"},
                signing_secret="test-sign",
            )
            auth_seed = PostgresAuthStore(db_url)

        m1 = mem_store.append("Origin Note", "Historic memory before OAuth rollout.", scope="milestone", tags=["core"])
        m1_v2 = mem_store.supersede(m1["uid"], body="Updated memory preserving history.")
        up = ast_store.save_upload("public", "diagram.txt", b"architecture diagram text", "text/plain")
        a1 = ast_store.register(
            title="Vault Diagram",
            collection="public",
            media_items=[{"rel_path": up["rel_path"], "role": "file"}],
            tags=["core"],
        )
        mem_store.link_asset(m1_v2["uid"], a1["uid"], role="origin")
        cli_principal = auth_seed.create_principal("cli-agent", display_name="CLI Agent", role="admin")
        cli_token = auth_seed.create_token(cli_principal["slug"], "seed-cli", scopes=["read", "write", "admin"])["token"]

        settings = Settings(
            token=legacy_tok,
            data_dir=data_dir,
            public_url=f"http://127.0.0.1:{port}",
            allowed_hosts=["127.0.0.1:*", "localhost:*"],
            host="127.0.0.1",
            port=port,
            database_url=db_url,
            oauth_enabled=True,
            oauth_access_ttl=3600,
            oauth_refresh_ttl=86400,
            admin_username="admin",
            admin_password="local-admin-password-123",
            google_client_id="mock-google-client-id",
            google_client_secret="mock-google-client-secret",
            google_allowed_emails={"member@example.com"},
            google_allowed_domains=set(),
            google_admin_emails={"owner@example.com"},
            google_auto_provision=True,
            google_auth_endpoint=f"{mock_google.base_url}/auth",
            google_token_endpoint=f"{mock_google.base_url}/token",
            google_userinfo_endpoint=f"{mock_google.base_url}/userinfo",
            google_jwks_url=f"{mock_google.base_url}/jwks",
        )
        server, thread, base = _start_app(settings)
        try:
            with httpx.Client(base_url=base, timeout=10.0, follow_redirects=False) as client:
                # 2. Discovery metadata & WWW-Authenticate header
                hz = client.get("/healthz").json()
                assert hz == {"status": "ok"}

                unauth = client.post("/mcp", json={})
                assert unauth.status_code == 401
                assert "resource_metadata=" in unauth.headers.get("www-authenticate", "")

                prm = client.get("/.well-known/oauth-protected-resource").json()
                assert prm["resource"] == f"{base}/mcp"
                assert prm["authorization_servers"] == [base]
                assert client.get("/.well-known/oauth-protected-resource/mcp").status_code == 200

                asm = client.get("/.well-known/oauth-authorization-server").json()
                assert asm["code_challenge_methods_supported"] == ["S256"]
                assert DEVICE_GRANT_TYPE in asm["grant_types_supported"]

                # 3. RFC 7591 Dynamic Client Registration
                bad_reg = client.post(
                    "/oauth/register",
                    json={"client_name": "Evil", "redirect_uris": ["http://evil.example/cb"]},
                )
                assert bad_reg.status_code == 400

                reg_resp = client.post(
                    "/oauth/register",
                    json={
                        "client_name": "IDE Client",
                        "redirect_uris": ["https://example.com/oauth-callback"],
                    },
                )
                assert reg_resp.status_code == 201
                client_id = reg_resp.json()["client_id"]

                # 4. OAuth 2.1 Authorization Code + PKCE via local password login
                verifier, challenge = _make_pkce()
                auth_qs = urllib.parse.urlencode(
                    {
                        "response_type": "code",
                        "client_id": client_id,
                        "redirect_uri": "https://example.com/oauth-callback",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "scope": "read write admin",
                        "state": "st-1",
                    }
                )
                r_auth = client.get(f"/oauth/authorize?{auth_qs}")
                assert r_auth.status_code == 302
                assert r_auth.headers["location"].startswith("/login?next=")

                # Open redirect protection on /login (with CSRF token)
                login_page = client.get("/login")
                assert login_page.status_code == 200
                login_csrf = _extract_csrf(login_page.text)
                r_login_redir = client.post(
                    "/login",
                    data={
                        "csrf": login_csrf,
                        "username": "admin",
                        "password": "local-admin-password-123",
                        "next": "https://evil.example/phish",
                    },
                )
                assert r_login_redir.status_code == 302
                assert r_login_redir.headers["location"] == "/devices"

                # Consent page with session cookie
                r_consent = client.get(f"/oauth/authorize?{auth_qs}")
                assert r_consent.status_code == 200
                csrf = _extract_csrf(r_consent.text)
                r_approve = client.post(
                    "/oauth/authorize",
                    data={
                        "csrf": csrf,
                        "response_type": "code",
                        "client_id": client_id,
                        "redirect_uri": "https://example.com/oauth-callback",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "scope": "read write admin",
                        "state": "st-1",
                        "decision": "approve",
                    },
                )
                assert r_approve.status_code == 302
                loc = urllib.parse.urlparse(r_approve.headers["location"])
                code = urllib.parse.parse_qs(loc.query)["code"][0]
                assert urllib.parse.parse_qs(loc.query)["state"][0] == "st-1"

                # Wrong PKCE verifier rejected
                bad_tok = client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "client_id": client_id,
                        "redirect_uri": "https://example.com/oauth-callback",
                        "code_verifier": "wrong-" + verifier,
                    },
                )
                assert bad_tok.status_code == 400

                # Valid exchange
                tok_resp = client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "client_id": client_id,
                        "redirect_uri": "https://example.com/oauth-callback",
                        "code_verifier": verifier,
                    },
                )
                assert tok_resp.status_code == 200
                assert tok_resp.headers["cache-control"] == "no-store"
                pkce_tokens = tok_resp.json()
                pkce_access = pkce_tokens["access_token"]
                pkce_refresh = pkce_tokens["refresh_token"]

                # Replay of used auth code rejected
                replay = client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "client_id": client_id,
                        "redirect_uri": "https://example.com/oauth-callback",
                        "code_verifier": verifier,
                    },
                )
                assert replay.status_code == 400

                # 5. Refresh token rotation + replay-family revocation
                rot = client.post(
                    "/oauth/token",
                    data={"grant_type": "refresh_token", "refresh_token": pkce_refresh, "client_id": client_id},
                )
                assert rot.status_code == 200
                new_refresh = rot.json()["refresh_token"]
                assert new_refresh != pkce_refresh

                reuse_old = client.post(
                    "/oauth/token",
                    data={"grant_type": "refresh_token", "refresh_token": pkce_refresh, "client_id": client_id},
                )
                assert reuse_old.status_code == 400
                after_family_revoke = client.post(
                    "/oauth/token",
                    data={"grant_type": "refresh_token", "refresh_token": new_refresh, "client_id": client_id},
                )
                assert after_family_revoke.status_code == 400
                # P1-S2: replay revocation MUST also revoke issued access tokens in the family
                assert (
                    client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {pkce_access}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    ).status_code
                    == 401
                )

                # 6. Google OIDC end-to-end (admin email promoted to admin, disallowed & unverified blocked)
                with httpx.Client(base_url=base, timeout=10.0, follow_redirects=False) as g_client:
                    g_start = g_client.get("/oauth/google/start?next=//evil.example")
                    assert g_start.status_code == 302
                    g_qs = urllib.parse.parse_qs(urllib.parse.urlparse(g_start.headers["location"]).query)
                    state_val = g_qs["state"][0]
                    mock_google.last_nonce = g_qs["nonce"][0]

                    # Disallowed email -> 403
                    mock_google.user_profile = {
                        "sub": "sub-intruder",
                        "email": "intruder@evil.example",
                        "name": "Intruder",
                        "email_verified": True,
                    }
                    r_denied = g_client.get(f"/oauth/google/callback?code=g1&state={state_val}")
                    assert r_denied.status_code == 403

                    # Unverified email -> 403
                    mock_google.user_profile = {
                        "sub": "sub-owner",
                        "email": "owner@example.com",
                        "name": "Vault Owner",
                        "email_verified": False,
                    }
                    r_unver = g_client.get(f"/oauth/google/callback?code=g2&state={state_val}")
                    assert r_unver.status_code == 403

                    # Allowed admin email -> session cookie + /devices redirect + admin role
                    mock_google.user_profile = {
                        "sub": "sub-owner",
                        "email": "owner@example.com",
                        "name": "Vault Owner",
                        "email_verified": True,
                    }
                    r_ok = g_client.get(f"/oauth/google/callback?code=g3&state={state_val}")
                    assert r_ok.status_code == 302
                    assert r_ok.headers["location"] == "/devices"

                    # Confirm admin principal created with role='admin'
                    owner_p = auth_seed.get_principal_by_slug("owner")
                    assert owner_p is not None and owner_p["role"] == "admin"

                    # 7. RFC 8628 Device Flow approved by Google-authenticated session
                    dev = client.post(
                        "/oauth/device/code",
                        data={"client_id": "cli-tool", "client_name": "Remote CLI", "scope": "read write admin"},
                    )
                    assert dev.status_code == 200
                    dev_data = dev.json()
                    pend = client.post(
                        "/oauth/token",
                        data={"grant_type": DEVICE_GRANT_TYPE, "device_code": dev_data["device_code"], "client_id": "cli-tool"},
                    )
                    assert pend.status_code == 400 and pend.json()["error"] == "authorization_pending"

                    r_dev_page = g_client.get(f"/device?user_code={dev_data['user_code']}")
                    assert r_dev_page.status_code == 200
                    dev_csrf = _extract_csrf(r_dev_page.text)
                    r_dev_approve = g_client.post(
                        "/device",
                        data={"csrf": dev_csrf, "user_code": dev_data["user_code"], "decision": "approve"},
                    )
                    assert r_dev_approve.status_code == 200

                    dev_tok_resp = client.post(
                        "/oauth/token",
                        data={"grant_type": DEVICE_GRANT_TYPE, "device_code": dev_data["device_code"], "client_id": "cli-tool"},
                    )
                    assert dev_tok_resp.status_code == 200
                    device_access = dev_tok_resp.json()["access_token"]

                    # Denied device flow returns access_denied
                    dev2 = client.post("/oauth/device/code", data={"client_id": "cli-deny", "scope": "read"})
                    d2 = dev2.json()
                    g_client.post(
                        "/device",
                        data={"csrf": dev_csrf, "user_code": d2["user_code"], "decision": "deny"},
                    )
                    denied_poll = client.post(
                        "/oauth/token",
                        data={"grant_type": DEVICE_GRANT_TYPE, "device_code": d2["device_code"], "client_id": "cli-deny"},
                    )
                    assert denied_poll.status_code == 400 and denied_poll.json()["error"] == "access_denied"

                    # 8. ZERO-DATA-LOSS VERIFICATION across ALL active token types
                    for tok_name, tok in (
                        ("legacy", legacy_tok),
                        ("cli", cli_token),
                        ("device_flow_google", device_access),
                    ):
                        idx = _mcp_call(client, tok, "memory_index", {"include_superseded": True})
                        assert idx["total"] == 2, f"{tok_name} saw wrong memory count: {idx}"
                        m_got = _mcp_call(client, tok, "memory_get", {"uid": m1_v2["uid"]})
                        assert m_got["supersedes_uid"] == m1["uid"]
                        assert m_got["body"] == "Updated memory preserving history."
                        assert m_got["assets"] and m_got["assets"][0]["uid"] == a1["uid"]
                        a_got = _mcp_call(client, tok, "asset_get", {"uid": a1["uid"]})
                        assert a_got["memories"] and a_got["memories"][0]["uid"] == m1_v2["uid"]

                    # 9. /devices console + self-service token creation + CSRF + escalation guard + /oauth/revoke
                    r_devices = g_client.get("/devices")
                    assert r_devices.status_code == 200
                    assert "Remote CLI" in r_devices.text
                    assert "Create API Token" in r_devices.text
                    dev_list_csrf = _extract_csrf(r_devices.text)
                    bad_csrf = g_client.post("/devices/revoke", data={"csrf": "bad", "kind": "access", "id": "x"})
                    assert bad_csrf.status_code == 403
                    bad_tok_csrf = g_client.post(
                        "/devices/token",
                        data={"csrf": "bad", "label": "Blocked", "scopes": "read write"},
                    )
                    assert bad_tok_csrf.status_code == 403

                    r_created = g_client.post(
                        "/devices/token",
                        data={
                            "csrf": dev_list_csrf,
                            "label": "IDE Addon",
                            "scopes": "read write admin",
                            "expires_days": "30",
                        },
                    )
                    assert r_created.status_code == 200
                    assert "no-store" in r_created.headers.get("cache-control", "")
                    m_tok = re.search(r"id='new-api-token'[^>]*>(avm_[^<]+)</code>", r_created.text)
                    assert m_tok, f"Issued token not found in HTML: {r_created.text[:600]}"
                    issued_tok = m_tok.group(1)
                    idx_issued = _mcp_call(client, issued_tok, "memory_index", {"include_superseded": True})
                    assert idx_issued["total"] == 2

                    # Non-admin session cannot mint admin-scoped tokens, but can mint read/write tokens.
                    member_p = auth_seed.create_principal("member-ui", display_name="Member UI", role="agent")
                    auth_seed.set_principal_password(member_p["slug"], hash_password("member-pass-1234"))
                    with httpx.Client(base_url=base, timeout=15.0, follow_redirects=False) as m_client:
                        m_login_get = m_client.get("/login?next=/devices")
                        assert m_login_get.status_code == 200
                        m_login_csrf = _extract_csrf(m_login_get.text)
                        m_login = m_client.post(
                            "/login",
                            data={
                                "csrf": m_login_csrf,
                                "username": "member-ui",
                                "password": "member-pass-1234",
                                "next": "/devices",
                            },
                        )
                        assert m_login.status_code == 302
                        m_page = m_client.get("/devices")
                        assert m_page.status_code == 200
                        m_csrf = _extract_csrf(m_page.text)
                        m_esc = m_client.post(
                            "/devices/token",
                            data={"csrf": m_csrf, "label": "Try Admin", "scopes": "read write admin"},
                        )
                        assert m_esc.status_code == 403
                        m_ok = m_client.post(
                            "/devices/token",
                            data={"csrf": m_csrf, "label": "Member CLI", "scopes": "read write"},
                        )
                        assert m_ok.status_code == 200
                        m_tok_match = re.search(r"id='new-api-token'[^>]*>(avm_[^<]+)</code>", m_ok.text)
                        assert m_tok_match
                        m_tok = m_tok_match.group(1)
                        # Verify non-admin token authenticates cleanly against /mcp (works in both v0.5 & v0.6 isolation).
                        m_idx = _mcp_call(client, m_tok, "memory_index", {})
                        assert "total" in m_idx

                    rev = client.post("/oauth/revoke", data={"token": device_access})
                    assert rev.status_code == 200
                    assert client.post("/mcp", headers={"Authorization": f"Bearer {device_access}"}, json={}).status_code == 401
        finally:
            server.should_exit = True
            thread.join(timeout=3)
    finally:
        mock_google.close()
        if backend == "postgres" and schema_name:
            with psycopg.connect(base_pg_url, autocommit=True) as con:
                con.execute(f"DROP SCHEMA IF EXISTS {schema_name} CASCADE")
