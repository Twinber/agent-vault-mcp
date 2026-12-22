"""Security regression tests covering audit v0.6.1 remediation (P0-1, P0-2, P1-S1..S6)."""

from __future__ import annotations

import hashlib
import os
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from agent_vault_mcp.asset_store import AssetStore, _sign_media_token
from agent_vault_mcp.auth import AuthContext, format_iso_utc
from agent_vault_mcp.auth_store import AuthStore, PostgresAuthStore
from agent_vault_mcp.multiuser import is_admin_context
from agent_vault_mcp.oauth import (
    clear_jwks_cache,
    derive_subkey,
    hash_password,
    is_google_email_allowed,
    sign_session_payload,
    verify_google_id_token,
    verify_session_payload,
)
from agent_vault_mcp.pg_asset_store import PostgresAssetStore
from agent_vault_mcp.rate_limit import RateLimiter
from agent_vault_mcp.taxonomy import (
    classify_asset_kind,
    is_active_download,
    is_safe_inline_mime,
)

TEST_DB_URL = os.environ.get("AGENT_VAULT_TEST_DATABASE_URL", "").strip()

VALID_PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
VALID_JPEG_BYTES = b"\xff\xd8\xff\xe0" + b"\x00" * 16
VALID_GIF_BYTES = b"GIF89a" + b"\x00" * 16


def _schema_url(base_url: str, schema: str) -> str:
    parsed = urlparse(base_url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    params["options"] = f"-csearch_path={schema},public"
    return urlunparse(parsed._replace(query=urlencode(params)))


@pytest.fixture(params=["sqlite", "postgres"])
def auth_store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Any]:
    if request.param == "sqlite":
        yield AuthStore(tmp_path / "auth.db")
        return
    if not TEST_DB_URL:
        pytest.skip("AGENT_VAULT_TEST_DATABASE_URL is not set")
    schema = f"avm_sec_auth_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute(f'CREATE SCHEMA "{schema}"')
    try:
        yield PostgresAuthStore(_schema_url(TEST_DB_URL, schema))
    finally:
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


@pytest.fixture(params=["sqlite", "postgres"])
def asset_store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Any]:
    root = tmp_path / "assets"
    if request.param == "sqlite":
        yield AssetStore(
            db_path=tmp_path / "assets.db",
            assets_root=root,
            private_collections={"private"},
            signing_secret="audit-sec-signing-secret",
            signed_url_ttl=120,
            max_signed_url_ttl=3600,
        )
        return
    if not TEST_DB_URL:
        pytest.skip("AGENT_VAULT_TEST_DATABASE_URL is not set")
    schema = f"avm_sec_ast_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute(f'CREATE SCHEMA "{schema}"')
    try:
        yield PostgresAssetStore(
            database_url=_schema_url(TEST_DB_URL, schema),
            assets_root=root,
            private_collections={"private"},
            signing_secret="audit-sec-signing-secret",
            signed_url_ttl=120,
            max_signed_url_ttl=3600,
            embedding_dim=8,
        )
    finally:
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def _make_rsa_jwks(kid: str = "test-kid-1") -> tuple[Any, dict[str, Any]]:
    priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = jwt.algorithms.RSAAlgorithm.to_jwk(priv_key.public_key(), as_dict=True)
    jwk_dict["kid"] = kid
    jwk_dict["alg"] = "RS256"
    jwk_dict["use"] = "sig"
    return priv_key, {"keys": [jwk_dict]}


# ---------------------------------------------------------------------------
# P0-1: Fail-closed is_admin_context + role/scope dual requirement
# ---------------------------------------------------------------------------


def test_p0_1_is_admin_context_fail_closed() -> None:
    assert is_admin_context(None) is False
    agent_with_admin_scope = AuthContext(
        "p1", "alice", "agent", "t1", "tok", frozenset({"read", "write", "admin"})
    )
    assert is_admin_context(agent_with_admin_scope) is False
    admin_without_scope = AuthContext(
        "p2", "bob", "admin", "t2", "tok", frozenset({"read", "write"})
    )
    assert is_admin_context(admin_without_scope) is False
    real_admin = AuthContext(
        "p3", "root", "admin", "t3", "tok", frozenset({"read", "admin"})
    )
    assert is_admin_context(real_admin) is True


# ---------------------------------------------------------------------------
# P0-2: Tenant isolation in save_upload & asset_register + disk hash recompute
# ---------------------------------------------------------------------------


def test_p0_2_asset_upload_isolation_and_register_validation(asset_store: Any) -> None:
    alice_up = asset_store.save_upload("private", "secret.png", VALID_PNG_BYTES, "image/png", owner_id="alice")
    assert alice_up["rel_path"].startswith("alice/private/")
    assert alice_up["owner_id"] == "alice"

    # Bob tries to register Alice's private file as his own public asset -> MUST fail
    with pytest.raises(PermissionError):
        asset_store.register(
            title="Stolen",
            collection="public",
            media_items=[{"rel_path": alice_up["rel_path"]}],
            owner_id="bob",
            visibility="public",
            is_admin=False,
        )

    # Bob uploads to his own private dir, tries to register it under collection='public' -> MUST fail
    bob_priv = asset_store.save_upload("private", "bob.png", VALID_PNG_BYTES, "image/png", owner_id="bob")
    assert bob_priv["rel_path"].startswith("bob/private/")
    with pytest.raises(PermissionError):
        asset_store.register(
            title="Mismatch",
            collection="public",
            media_items=[{"rel_path": bob_priv["rel_path"]}],
            owner_id="bob",
            visibility="public",
            is_admin=False,
        )

    # Admin also cannot silently mismatch collection without explicit override
    with pytest.raises(ValueError):
        asset_store.register(
            title="Admin Mismatch",
            collection="public",
            media_items=[{"rel_path": bob_priv["rel_path"]}],
            owner_id="bob",
            is_admin=True,
        )

    # Spoofed sha256/size_bytes from client are ignored and recomputed from disk
    real_sha = hashlib.sha256(VALID_PNG_BYTES).hexdigest()
    alice_entry = asset_store.register(
        title="Alice Genuine",
        collection="private",
        media_items=[
            {
                "rel_path": alice_up["rel_path"],
                "sha256": "0" * 64,
                "size_bytes": 999999,
            }
        ],
        owner_id="alice",
        visibility="private",
    )
    media = asset_store.get(alice_entry["uid"], principal_id="alice")["media"][0]
    assert media["sha256"] == real_sha
    assert media["size_bytes"] == len(VALID_PNG_BYTES)

    # Non-existent foreign path returns the same generic error (no existence oracle)
    with pytest.raises(PermissionError, match="invalid or inaccessible"):
        asset_store.register(
            title="Probe",
            collection="private",
            media_items=[{"rel_path": "alice/private/does-not-exist.png"}],
            owner_id="bob",
        )


# ---------------------------------------------------------------------------
# P1-S1: Strict inline MIME allowlist + magic bytes verification
# ---------------------------------------------------------------------------


def test_p1_s1_inline_mime_allowlist_and_magic_bytes() -> None:
    # Verified raster images remain inline
    assert is_safe_inline_mime("image/png", "pic.png", VALID_PNG_BYTES) is True
    assert is_safe_inline_mime("image/jpeg", "pic.jpg", VALID_JPEG_BYTES) is True
    assert is_safe_inline_mime("image/gif", "pic.gif", VALID_GIF_BYTES) is True
    assert is_safe_inline_mime("text/plain", "notes.txt", b"hello") is True
    assert is_safe_inline_mime("video/mp4", "clip.mp4") is True
    assert is_safe_inline_mime("audio/mpeg", "song.mp3") is True

    # Spoofed raster (HTML bytes labeled image/png) blocked inline
    assert is_safe_inline_mime("image/png", "fake.png", b"<html><script>alert(1)</script></html>") is False

    # Active/dangerous types MUST be forced to attachment
    for mime, fname in [
        ("image/svg+xml", "icon.svg"),
        ("image/svg+xml", "icon.svgz"),
        ("application/pdf", "doc.pdf"),
        ("application/mathml+xml", "m.mathml"),
        ("application/rdf+xml", "r.rdf"),
        ("application/atom+xml", "a.atom"),
        ("application/rss+xml", "r.rss"),
        ("text/xsl", "s.xsl"),
        ("text/html", "p.html"),
        ("text/plain", "p.html"),
        ("text/plain", "p.shtml"),
        ("text/plain", "i.svg"),
        ("text/plain", "i.svgz"),
        ("application/javascript", "x.js"),
        ("application/octet-stream", "x.bin"),
    ]:
        assert is_safe_inline_mime(mime, fname) is False, f"{mime} / {fname} should be blocked inline"
        assert is_active_download(mime, fname) is True

    # .svg stays classified as kind='image' matching addon taxonomy
    assert classify_asset_kind("image/svg+xml", "icon.svg") == "image"


# ---------------------------------------------------------------------------
# P1-S2: client_secret_post, mandatory client_id, grant_types, family revocation
# ---------------------------------------------------------------------------


def test_p1_s2_oauth_client_auth_and_family_revocation(auth_store: Any) -> None:
    p = auth_store.create_principal("dev", display_name="Dev", role="agent")
    conf = auth_store.register_oauth_client(
        "Conf Client",
        ["https://app.example/cb"],
        grant_types=["authorization_code", "refresh_token"],
        token_endpoint_auth_method="client_secret_post",
    )
    assert conf["client_secret"].startswith("avms_")
    assert auth_store.verify_oauth_client_secret(conf["client_id"], conf["client_secret"]) is True
    assert auth_store.verify_oauth_client_secret(conf["client_id"], "wrong-secret") is False
    assert auth_store.verify_oauth_client_secret(conf["client_id"], None) is False

    # Mandatory client_id on refresh rotation and device polling
    rt = auth_store.create_refresh_token(conf["client_id"], p["id"], "sess", ["read"])
    with pytest.raises(ValueError, match="client_id"):
        auth_store.rotate_refresh_token(rt["refresh_token"], "")
    with pytest.raises(ValueError, match="client_id"):
        auth_store.rotate_refresh_token(rt["refresh_token"], None)

    dc = auth_store.create_device_code("dev-cli", "CLI", scopes=["read"], interval_seconds=1)
    assert auth_store.poll_device_code(dc["device_code"], "") == {"error": "invalid_grant"}
    assert auth_store.poll_device_code(dc["device_code"], None) == {"error": "invalid_grant"}

    # Wrong grant_type rejected on refresh rotation
    no_rt_client = auth_store.register_oauth_client(
        "NoRefresh",
        ["https://noref.example/cb"],
        grant_types=["authorization_code"],
    )
    rt_bad = auth_store.create_refresh_token(no_rt_client["client_id"], p["id"], "s", ["read"])
    with pytest.raises(PermissionError, match="refresh_token"):
        auth_store.rotate_refresh_token(rt_bad["refresh_token"], no_rt_client["client_id"])

    # Atomic exchange + refresh family revocation revokes issued access tokens too
    import base64

    verifier = "v" * 48
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    code = auth_store.create_authorization_code(
        conf["client_id"], p["id"], "https://app.example/cb", ["read", "write"], challenge
    )
    exchanged = auth_store.exchange_authorization_code(
        code, conf["client_id"], "https://app.example/cb", verifier
    )
    access_tok = exchanged["access_token"]
    refresh_tok = exchanged["refresh_token"]
    assert auth_store.authenticate_token(access_tok) is not None

    # Rotate once -> new access + refresh in same family
    rotated = auth_store.rotate_refresh_and_issue_access(refresh_tok, conf["client_id"])
    new_access = rotated["access_token"]
    assert auth_store.authenticate_token(new_access) is not None

    # Replay old refresh token -> revokes entire family INCLUDING both access tokens!
    with pytest.raises(PermissionError, match="reuse"):
        auth_store.rotate_refresh_and_issue_access(refresh_tok, conf["client_id"])
    assert auth_store.authenticate_token(access_tok) is None
    assert auth_store.authenticate_token(new_access) is None


# ---------------------------------------------------------------------------
# P1-S3: Google OIDC id_token/JWKS/nonce, Workspace hd, no email hijack, demotion
# ---------------------------------------------------------------------------


def test_p1_s3_google_id_token_jwks_nonce_and_hd() -> None:
    clear_jwks_cache()
    priv_key, jwks = _make_rsa_jwks("k1")
    now = int(time.time())
    good_claims = {
        "iss": "https://accounts.google.com",
        "aud": "my-client-id",
        "sub": "g-sub-1",
        "email": "alice@corp.example",
        "email_verified": True,
        "hd": "corp.example",
        "nonce": "nonce-xyz",
        "iat": now,
        "exp": now + 600,
    }
    good_jwt = jwt.encode(good_claims, priv_key, algorithm="RS256", headers={"kid": "k1"})
    verified = verify_google_id_token(
        good_jwt, client_id="my-client-id", expected_nonce="nonce-xyz", jwks=jwks
    )
    assert verified["sub"] == "g-sub-1"
    assert verified["hd"] == "corp.example"

    # Wrong nonce rejected
    with pytest.raises(ValueError, match="nonce"):
        verify_google_id_token(good_jwt, client_id="my-client-id", expected_nonce="wrong", jwks=jwks)

    # Wrong audience rejected
    with pytest.raises(ValueError):
        verify_google_id_token(good_jwt, client_id="other-client", expected_nonce="nonce-xyz", jwks=jwks)

    # Expired token rejected (beyond 60s leeway)
    exp_jwt = jwt.encode({**good_claims, "exp": now - 120}, priv_key, algorithm="RS256", headers={"kid": "k1"})
    with pytest.raises(ValueError):
        verify_google_id_token(exp_jwt, client_id="my-client-id", expected_nonce="nonce-xyz", jwks=jwks)

    # Unverified email rejected
    unver_jwt = jwt.encode({**good_claims, "email_verified": False}, priv_key, algorithm="RS256", headers={"kid": "k1"})
    with pytest.raises(PermissionError):
        verify_google_id_token(unver_jwt, client_id="my-client-id", expected_nonce="nonce-xyz", jwks=jwks)

    # Wrong issuer rejected
    iss_jwt = jwt.encode({**good_claims, "iss": "https://evil.example"}, priv_key, algorithm="RS256", headers={"kid": "k1"})
    with pytest.raises(ValueError):
        verify_google_id_token(iss_jwt, client_id="my-client-id", expected_nonce="nonce-xyz", jwks=jwks)

    # Workspace hd claim strictly required for google_allowed_domains
    assert is_google_email_allowed("alice@corp.example", set(), {"corp.example"}, hosted_domain=None) is False
    assert is_google_email_allowed("alice@corp.example", set(), {"corp.example"}, hosted_domain="other.example") is False
    assert is_google_email_allowed("alice@corp.example", set(), {"corp.example"}, hosted_domain="corp.example") is True


def test_p1_s3_oidc_email_conflict_and_admin_demotion(auth_store: Any) -> None:
    # Local password account with email must NOT be silently overwritten by OIDC
    local = auth_store.create_principal("local-admin", display_name="Local", role="admin")
    auth_store.set_principal_password(local["slug"], hash_password("strong-pass-1234"))
    with auth_store._connect() as con:
        if isinstance(auth_store, AuthStore):
            con.execute("UPDATE principals SET email = ? WHERE id = ?", ("shared@corp.example", local["id"]))
        else:
            con.execute("UPDATE principals SET email = %s WHERE id = %s", ("shared@corp.example", local["id"]))
            con.commit()
    with pytest.raises(PermissionError, match="local password"):
        auth_store.upsert_oidc_principal("google", "sub-attacker", "shared@corp.example", "Attacker")

    # OIDC account bound to sub-1 must NOT be overwritten by sub-2 sharing same email
    p1 = auth_store.upsert_oidc_principal(
        "google", "sub-1", "member@corp.example", "Member", default_role="admin"
    )
    assert p1["role"] == "admin"
    with pytest.raises(PermissionError, match="different external identity"):
        auth_store.upsert_oidc_principal("google", "sub-2", "member@corp.example", "Impostor")

    # Removing OIDC user from google_admin_emails demotes role back to 'agent'
    demoted = auth_store.upsert_oidc_principal(
        "google", "sub-1", "member@corp.example", "Member", default_role="agent", sync_admin_role=True
    )
    assert demoted["role"] == "agent"


# ---------------------------------------------------------------------------
# P1-S5: RateLimiter, RFC 8628 slow_down, prune_expired retention, session_version
# ---------------------------------------------------------------------------


def test_p1_s5_rate_limiter_slow_down_prune_and_session_version(auth_store: Any) -> None:
    rl = RateLimiter(max_requests=2, window_seconds=10.0)
    assert rl.allow("ip1")[0] is True
    assert rl.allow("ip1")[0] is True
    allowed, retry_after = rl.allow("ip1")
    assert allowed is False
    assert retry_after >= 1
    assert rl.allow("ip2")[0] is True

    # HKDF subkeys are domain-separated
    assert derive_subkey("same-secret", "session") != derive_subkey("same-secret", "signed-url")
    assert derive_subkey("same-secret", "oidc-state") != derive_subkey("same-secret", "session")

    # Session version revocation
    p = auth_store.create_principal("sess-user", display_name="Sess")
    tok = sign_session_payload({"pid": p["id"], "slug": p["slug"], "role": "agent"}, "secret", 300, session_version=1)
    assert verify_session_payload(tok, "secret", expected_session_version=1)["pid"] == p["id"]
    new_sv = auth_store.bump_session_version(p["id"])
    assert new_sv == 2
    with pytest.raises(ValueError, match="revoked"):
        verify_session_payload(tok, "secret", expected_session_version=new_sv)

    # RFC 8628 slow_down on fast polling
    dc = auth_store.create_device_code("cli-fast", "CLI", scopes=["read"], interval_seconds=5)
    assert auth_store.poll_device_code(dc["device_code"], "cli-fast")["error"] == "authorization_pending"
    assert auth_store.poll_device_code(dc["device_code"], "cli-fast")["error"] == "slow_down"

    # prune_expired deletes expired tokens & codes while keeping recent revoked refresh tokens for replay detection
    past = format_iso_utc(datetime.now(UTC) - timedelta(hours=2))
    auth_store.create_token("sess-user", "expired-tok", scopes=["read"], expires_at=past)
    assert all(t["label"] != "expired-tok" for t in auth_store.list_tokens("sess-user"))
    assert any(t["label"] == "expired-tok" for t in auth_store.list_tokens("sess-user", include_expired=True))

    recent_rt = auth_store.create_refresh_token("c1", p["id"], "recent-revoked", ["read"])
    auth_store.revoke_refresh_token(recent_rt["id"])
    counts = auth_store.prune_expired(refresh_retention_seconds=86400 * 7)
    assert counts["api_tokens"] >= 1
    # Recent revoked refresh token kept for replay detection
    assert counts["oauth_refresh_tokens"] == 0
    with pytest.raises(PermissionError, match="reuse"):
        auth_store.rotate_refresh_token(recent_rt["refresh_token"], "c1")


# ---------------------------------------------------------------------------
# P1-S6: Signed URL TTL cap, real expiry, grant revocation, visibility flip, LIKE escape
# ---------------------------------------------------------------------------


def test_p1_s6_signed_url_cap_expiry_revocation_and_like_escape(asset_store: Any) -> None:
    up_sh = asset_store.save_upload("shared", "team.png", VALID_PNG_BYTES, "image/png", owner_id="alice")
    entry = asset_store.register(
        title="Team Image",
        collection="shared",
        media_items=[{"rel_path": up_sh["rel_path"]}],
        owner_id="alice",
        visibility="shared",
    )
    media_id = asset_store.get(entry["uid"], principal_id="alice")["media"][0]["media_id"]

    # TTL upper cap enforced (<= 3600)
    capped = asset_store.create_signed_token(media_id, ttl=999999, principal_id="alice")
    assert capped["expires_at"] <= int(time.time()) + 3605

    # Real expired signed token rejected (SQLite + PG)
    expired_tok = _sign_media_token(asset_store._signing_key, media_id, int(time.time()) - 5, scope="p:alice")
    with pytest.raises(ValueError, match="expired"):
        asset_store.verify_signed_token(expired_tok)

    # Grant Bob read access, issue signed URL for Bob, then revoke -> URL MUST stop working
    asset_store.grant_access("asset", entry["uid"], "bob", permission="read")
    bob_signed = asset_store.create_signed_token(media_id, principal_id="bob")
    assert asset_store.verify_signed_token(bob_signed["token"])[1] == "image/png"

    asset_store.revoke_access("asset", entry["uid"], "bob")
    with pytest.raises(ValueError, match="revoked"):
        asset_store.verify_signed_token(bob_signed["token"])

    # LIKE wildcard %/_ MUST NOT match Alice's private asset for Bob or Alice
    with pytest.raises(ValueError, match="not found"):
        asset_store.get("%", principal_id="bob")
    with pytest.raises(ValueError, match="not found"):
        asset_store.get("_" * 4, principal_id="bob")
    with pytest.raises(ValueError, match="not found"):
        asset_store.get("%", principal_id="alice")
    with pytest.raises(ValueError, match="not found"):
        asset_store.get("_" * 4, principal_id="alice")


# ---------------------------------------------------------------------------
# E2E HTTP / MCP / CLI security & parity tests (v0.6.2)
# ---------------------------------------------------------------------------


def _extract_csrf_input(html_text: str) -> str:
    import re

    m = re.search(r"name='csrf'\s+value='([^']+)'", html_text)
    assert m, f"CSRF input missing in HTML: {html_text[:300]}"
    return m.group(1)


def _login_session(client: Any, username: str, password: str, next_path: str = "/devices") -> None:
    page = client.get(f"/login?next={next_path}")
    assert page.status_code == 200
    csrf = _extract_csrf_input(page.text)
    resp = client.post(
        "/login",
        data={"csrf": csrf, "username": username, "password": password, "next": next_path},
        follow_redirects=False,
    )
    assert resp.status_code == 302, resp.text


def _init_mcp(client: Any, token: str) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    r = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "audit-e2e", "version": "1.0"},
            },
        },
    )
    assert r.status_code == 200, r.text
    mh = {**headers, "mcp-session-id": r.headers["mcp-session-id"]}
    assert client.post("/mcp", headers=mh, json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202
    return mh


def _mcp_tool_json(client: Any, headers: dict[str, str], name: str, args: dict[str, Any], req_id: int = 2) -> tuple[bool, Any]:
    import json

    r = client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}},
    )
    assert r.status_code == 200, r.text
    ctype = r.headers.get("content-type", "")
    payload: dict[str, Any]
    if "application/json" in ctype:
        payload = r.json()
    else:
        payload = next(json.loads(line[6:]) for line in r.text.splitlines() if line.startswith("data: "))
    res = payload["result"]
    if res.get("isError"):
        return True, res.get("content", [{}])[0].get("text", "")
    txt = res.get("content", [{}])[0].get("text", "")
    return False, json.loads(txt) if txt else {}


def test_e2e_http_p0_1_oauth_device_admin_blocked_and_p1_s1_s5_s6(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import base64
    import socket
    import threading
    import urllib.parse

    import httpx
    import uvicorn

    from agent_vault_mcp import cli as cli_mod
    from agent_vault_mcp.config import Settings
    from agent_vault_mcp.oauth import DEVICE_GRANT_TYPE
    from agent_vault_mcp.server import build_app

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])

    base_url = f"http://127.0.0.1:{port}"
    data_dir = tmp_path / "vault"
    settings = Settings(
        token="static-e2e-admin",
        data_dir=data_dir,
        public_url=base_url,
        allowed_hosts=["127.0.0.1:*", "localhost:*"],
        host="127.0.0.1",
        port=port,
        oauth_enabled=True,
        max_upload_bytes=1024,
        embedding_provider="none",
    )
    app = build_app(settings)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(60):
            try:
                if httpx.get(f"{base_url}/healthz", timeout=1.0).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.05)
        else:
            raise RuntimeError("Server failed to start")

        auth = app.state.auth_store
        alice = auth.create_principal("alice", display_name="Alice", role="agent")
        auth.set_principal_password("alice", hash_password("alice-pass-1234"))
        bob = auth.create_principal("bob", display_name="Bob", role="agent")
        auth.set_principal_password("bob", hash_password("bob-pass-1234"))
        bob_tok = auth.create_token("bob", "bob-tok", scopes=["read", "write"])
        alice_tok = auth.create_token("alice", "alice-tok", scopes=["read", "write"])

        # DNS rebinding protection: GET /healthz exempt for kubelet probes; all other routes strictly enforced
        with httpx.Client(base_url=base_url, timeout=10.0) as bad_host_client:
            hz_probe = bad_host_client.get("/healthz", headers={"Host": "10.42.0.74:8765"})
            assert hz_probe.status_code == 200
            assert hz_probe.json() == {"status": "ok"}
            assert bad_host_client.post("/healthz", headers={"Host": "evil.example"}).status_code == 400
            assert bad_host_client.get("/login", headers={"Host": "evil.example"}).status_code == 400
            assert bad_host_client.get("/devices", headers={"Host": "evil.example"}).status_code == 400
            assert bad_host_client.post("/oauth/register", json={}, headers={"Host": "evil.example"}).status_code == 400
            assert bad_host_client.post("/auth/pair", json={"code": "AAAA-BBBB"}, headers={"Host": "evil.example"}).status_code == 400

        # P0-1: non-admin (role='agent') requesting scope='admin' via OAuth Auth Code & Device Flow -> REJECTED
        reg = httpx.post(
            f"{base_url}/oauth/register",
            json={"client_name": "AgentApp", "redirect_uris": ["https://app.example/cb"]},
            timeout=10.0,
        )
        assert reg.status_code == 201
        cid = reg.json()["client_id"]
        verifier = "z" * 48
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
        qs = urllib.parse.urlencode(
            {
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": "https://app.example/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": "read write admin",
                "state": "s1",
            }
        )
        with httpx.Client(base_url=base_url, timeout=10.0, follow_redirects=False) as alice_client:
            _login_session(alice_client, "alice", "alice-pass-1234")
            r_authz = alice_client.get(f"/oauth/authorize?{qs}")
            assert r_authz.status_code == 403

            # Device Flow with scope=admin -> blocked for role='agent'
            dev = httpx.post(
                f"{base_url}/oauth/device/code",
                data={"client_id": "cli-esc", "scope": "read admin"},
                timeout=10.0,
            ).json()
            r_dev_get = alice_client.get(f"/device?user_code={dev['user_code']}")
            assert r_dev_get.status_code == 403
            poll = httpx.post(
                f"{base_url}/oauth/token",
                data={"grant_type": DEVICE_GRANT_TYPE, "device_code": dev["device_code"], "client_id": "cli-esc"},
                timeout=10.0,
            )
            assert poll.status_code == 400

            # Cross-user /devices/revoke blocked (Alice cannot revoke Bob's token)
            dev_page = alice_client.get("/devices")
            assert dev_page.status_code == 200
            d_csrf = _extract_csrf_input(dev_page.text)
            r_cross = alice_client.post(
                "/devices/revoke",
                data={"csrf": d_csrf, "kind": "access", "id": bob_tok["id"]},
            )
            assert r_cross.status_code == 403
            assert auth.authenticate_token(bob_tok["token"]) is not None

            # /devices?msg= content spoofing ignored
            r_spoof = alice_client.get("/devices?msg=HACKED+BY+EVIL")
            assert "HACKED BY EVIL" not in r_spoof.text

            # /logout bumps session_version -> prior cookie immediately rejected
            r_out = alice_client.post("/logout", data={"csrf": d_csrf})
            assert r_out.status_code == 302
            assert alice_client.get("/devices").status_code == 302

        # P1-S1 E2E: signed download headers for PNG (inline) vs SVG/PDF/spoofed PNG (attachment + octet-stream)
        ast = app.state.asset_store
        cases = [
            ("ok.png", VALID_PNG_BYTES, "image/png", True),
            ("vec.svg", b"<svg xmlns='http://www.w3.org/2000/svg'/>", "image/svg+xml", False),
            ("doc.pdf", b"%PDF-1.4\n", "application/pdf", False),
            ("fake.png", b"<html><script>alert(1)</script></html>", "image/png", False),
            ("m.mathml", b"<math/>", "application/mathml+xml", False),
            ("s.xsl", b"<xsl:stylesheet/>", "text/xsl", False),
        ]
        with httpx.Client(base_url=base_url, timeout=10.0) as c:
            for fname, data, mime, expect_inline in cases:
                up = ast.save_upload("public", fname, data, mime, owner_id="alice")
                ent = ast.register(title=fname, collection="public", media_items=[{"rel_path": up["rel_path"]}], owner_id="alice", visibility="public")
                mid = ast.get(ent["uid"], principal_id="alice")["media"][0]["media_id"]
                tok = ast.create_signed_token(mid, principal_id="alice")["token"]
                resp = c.get(f"/assets/signed/{tok}", headers={"Accept-Encoding": "gzip"})
                assert resp.status_code == 200
                assert "gzip" not in resp.headers.get("content-encoding", "").lower()
                assert resp.headers["x-content-type-options"] == "nosniff"
                assert resp.headers["content-security-policy"] == "default-src 'none'; sandbox"
                if expect_inline:
                    assert resp.headers["content-disposition"].startswith("inline")
                else:
                    assert resp.headers["content-disposition"].startswith("attachment")
                    assert resp.headers["content-type"].startswith("application/octet-stream")

            # P1-S6 E2E + memory_graph E2E via /mcp
            alice_h = _init_mcp(c, alice_tok["token"])
            bob_h = _init_mcp(c, bob_tok["token"])
            err, m = _mcp_tool_json(
                c, alice_h, "memory_append",
                {"title": "Shared Mem", "body": "Team body", "scope": "note", "visibility": "shared"},
            )
            assert not err
            assert not _mcp_tool_json(
                c, alice_h, "resource_grant",
                {"resource_type": "memory", "resource_uid": m["uid"], "principal_slug": "bob", "permission": "write"},
            )[0]
            # Bob tries to flip visibility -> error
            assert _mcp_tool_json(
                c, bob_h, "memory_supersede",
                {"target_uid": m["uid"], "body": "x", "visibility": "public"},
            )[0] is True
            # Bob tries to attach nonexistent/foreign asset -> error
            alice_priv_up = ast.save_upload("private", "a_secret.png", VALID_PNG_BYTES, "image/png", owner_id=alice["id"])
            alice_priv_ast = ast.register(
                title="Alice Priv Asset", collection="private",
                media_items=[{"rel_path": alice_priv_up["rel_path"]}],
                owner_id=alice["id"], visibility="private",
            )
            assert _mcp_tool_json(
                c, bob_h, "memory_supersede",
                {"target_uid": m["uid"], "body": "x", "attach_asset_uids": [alice_priv_ast["uid"]]},
            )[0] is True
            # memory_graph E2E via /mcp
            err_g, graph = _mcp_tool_json(c, alice_h, "memory_graph", {})
            assert not err_g
            assert graph["node_count"] >= 1
            assert all(n["uid"] != "" for n in graph["nodes"])

            # Chunked upload (no Content-Length) > max_upload_bytes (1024) -> HTTP 413
            def _gen() -> Iterator[bytes]:
                yield b"--b\r\nContent-Disposition: form-data; name=\"collection\"\r\n\r\npublic\r\n"
                yield b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.bin\"\r\n\r\n"
                yield b"X" * 1500
                yield b"\r\n--b--\r\n"

            r_chunked = c.post(
                "/assets/upload",
                headers={
                    "Authorization": f"Bearer {alice_tok['token']}",
                    "Content-Type": "multipart/form-data; boundary=b",
                },
                content=_gen(),
            )
            assert r_chunked.status_code == 413

            # P1-S5: rate limiting on /auth/pair returns HTTP 429 with Retry-After
            statuses = [c.post("/auth/pair", json={"code": "BAD0-0000"}).status_code for _ in range(25)]
            assert 429 in statuses

            # Small /healthz is never gzipped
            hz_ok = c.get("/healthz", headers={"Accept-Encoding": "gzip"})
            assert hz_ok.status_code == 200
            assert "gzip" not in hz_ok.headers.get("content-encoding", "").lower()

            # SelectiveGZipMiddleware compresses large POST /mcp responses & remote_cli decodes via keep-alive
            mem = app.state.memory_store
            for idx in range(25):
                mem.append(
                    f"GZip bench note {idx} — {'semantic-graph-' * 6}",
                    f"Body content for gzip test #{idx} " * 4,
                    scope="note",
                    owner_id=alice["id"],
                    visibility="private",
                )
            init_r = c.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {alice_tok['token']}",
                    "Accept": "application/json, text/event-stream",
                    "Accept-Encoding": "gzip",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "gz", "version": "1"}},
                },
            )
            assert init_r.status_code == 200
            sid = init_r.headers["mcp-session-id"]
            c.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {alice_tok['token']}",
                    "Accept": "application/json, text/event-stream",
                    "mcp-session-id": sid,
                },
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            gz_r = c.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {alice_tok['token']}",
                    "Accept": "application/json, text/event-stream",
                    "Accept-Encoding": "gzip",
                    "mcp-session-id": sid,
                },
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "memory_index", "arguments": {"limit": 25}}},
            )
            assert gz_r.status_code == 200
            assert gz_r.headers.get("content-encoding", "").lower() == "gzip"
            assert "GZip bench note 24" in gz_r.text
            c.delete("/mcp", headers={"Authorization": f"Bearer {alice_tok['token']}", "mcp-session-id": sid})

            from agent_vault_mcp.remote_cli import mcp_call_tool

            is_err, idx_out = mcp_call_tool(base_url, alice_tok["token"], "memory_index", {"limit": 25})
            assert is_err is False
            assert idx_out["total"] >= 25

            # /healthz degrades to 503 when auth_store health_ping fails
            monkeypatch.setattr(auth, "health_ping", lambda: False)
            hz_bad = c.get("/healthz")
            assert hz_bad.status_code == 503
            assert hz_bad.json() == {"status": "degraded"}

        # SQLite backup + restore round-trip via CLI
        monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(data_dir))
        monkeypatch.delenv("AGENT_VAULT_DATABASE_URL", raising=False)
        bak_dir = tmp_path / "bak"
        assert cli_mod.main(["backup", "--out", str(bak_dir), "--include-assets"]) == 0
        restore_dir = tmp_path / "restored"
        monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(restore_dir))
        manifests = sorted(bak_dir.glob("*/manifest.json"))
        assert manifests, "Expected backup manifest JSON"
        assert cli_mod.main(["restore", "--from", str(manifests[-1].parent), "--restore-assets"]) == 0
        assert cli_mod.main(["verify"]) == 0
        assert bob["id"] != ""
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
