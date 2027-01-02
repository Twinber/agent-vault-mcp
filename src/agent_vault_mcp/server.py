"""Streamable HTTP MCP server and signed asset / OAuth 2.1 HTTP endpoints."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import secrets
import urllib.parse
from collections.abc import AsyncIterator
from typing import Any

import anyio
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import BaseRoute, Mount, Route

from .asset_store import AssetStore
from .audit_log import audit_event
from .auth import AuthContext, normalize_scopes
from .auth_store import AuthStore, PostgresAuthStore
from .config import Settings
from .crypto import verify_password
from .db_pool import create_pg_pool
from .embeddings import build_embedding_provider
from .http_security import (
    DEVICES_STATUS_MESSAGES,
    LOGIN_CSRF_COOKIE_NAME,
    BearerAuthMiddleware,
    PathAwareTrustedHostMiddleware,
    PayloadTooLargeError,
    SecurityHeadersMiddleware,
    SelectiveGZipMiddleware,
    build_rate_limiters,
    check_rate_limit,
    client_ip,
    is_admin_scope_allowed,
    issue_login_csrf,
    normalize_trusted_hosts,
    parse_request_params,
    read_json_bounded,
    read_multipart_upload_streaming,
    verify_login_csrf,
)
from .mcp_tools import (
    create_mcp_server,
)
from .memory_store import MemoryStore
from .multiuser import DEFAULT_OWNER_ID
from .oauth import (
    DEVICE_GRANT_TYPE,
    OIDC_STATE_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    GoogleOIDCClient,
    authorization_server_metadata,
    is_google_email_allowed,
    protected_resource_metadata,
    sanitize_next_path,
    sign_oidc_state,
    sign_session_payload,
    verify_oidc_state,
    verify_session_payload,
)
from .pg_asset_store import PostgresAssetStore
from .pg_memory_store import PostgresMemoryStore
from .protocols import AssetStoreProtocol, AuthStoreProtocol, MemoryStoreProtocol
from .taxonomy import is_safe_inline_mime
from .ui_templates import (
    render_consent_page,
    render_device_page,
    render_devices_page,
    render_login_page,
    render_status_page,
)

logger = logging.getLogger(__name__)

_PRUNE_INTERVAL_SECONDS = 3600.0
_MAX_REGISTER_BODY_BYTES = 16 * 1024
_MAX_REGISTER_REDIRECT_URIS = 10
_MAX_CLIENT_NAME_LEN = 120
_MAX_CLIENT_ID_LEN = 128
_SIGNED_HEAD_BYTES = 64

__all__ = [
    "BearerAuthMiddleware",
    "build_app",
    "build_auth_store",
    "build_stores",
    "create_mcp_server",
]


def build_stores(
    settings: Settings,
    *,
    pool: Any | None = None,
) -> tuple[MemoryStoreProtocol, AssetStoreProtocol, str]:
    """Instantiate configured storage backend ('postgres' or 'sqlite') and embedder."""
    embedder = build_embedding_provider(settings)
    if settings.database_url:
        pg_pool = (
            pool
            if pool is not None
            else create_pg_pool(
                settings.database_url,
                min_size=settings.pg_pool_min_size,
                max_size=settings.pg_pool_max_size,
            )
        )
        memory: MemoryStoreProtocol = PostgresMemoryStore(
            database_url=settings.database_url,
            embedder=embedder,
            embedding_dim=settings.embedding_dim,
            dedup_threshold=settings.dedup_threshold,
            max_tags=settings.max_tags,
            pool=pg_pool,
        )
        assets: AssetStoreProtocol = PostgresAssetStore(
            database_url=settings.database_url,
            assets_root=settings.assets_root,
            signing_secret=settings.signing_secret,
            signed_url_ttl=settings.signed_url_ttl,
            max_signed_url_ttl=settings.max_signed_url_ttl,
            embedder=embedder,
            embedding_dim=settings.embedding_dim,
            pool=pg_pool,
        )
        return memory, assets, "postgres"

    memory = MemoryStore(
        settings.memory_db_path,
        embedder=embedder,
        dedup_threshold=settings.dedup_threshold,
        max_tags=settings.max_tags,
    )
    assets = AssetStore(
        db_path=settings.assets_db_path,
        assets_root=settings.assets_root,
        signing_secret=settings.signing_secret,
        signed_url_ttl=settings.signed_url_ttl,
        max_signed_url_ttl=settings.max_signed_url_ttl,
    )
    return memory, assets, "sqlite"


def build_auth_store(
    settings: Settings,
    *,
    pool: Any | None = None,
) -> AuthStoreProtocol:
    """Instantiate the configured auth store backend ('postgres' or 'sqlite')."""
    if settings.database_url:
        return PostgresAuthStore(settings.database_url, pool=pool)
    return AuthStore(settings.auth_db_path)


def _read_file_head(abs_path: Any, n: int = _SIGNED_HEAD_BYTES) -> bytes:
    with open(abs_path, "rb") as fh:
        return fh.read(n)


def _parse_pagination(request: Request, *, default_limit: int = 50, max_limit: int = 100) -> tuple[int, int]:
    try:
        limit = int(request.query_params.get("limit") or default_limit)
    except ValueError:
        limit = default_limit
    try:
        offset = int(request.query_params.get("offset") or 0)
    except ValueError:
        offset = 0
    return max(1, min(limit, max_limit)), max(0, offset)


def _parse_oauth_scopes(raw_scope: str | None) -> list[str]:
    tokens = [s.strip() for s in (raw_scope or "").replace(",", " ").split() if s.strip()]
    if not tokens:
        return ["read", "write"]
    return sorted(normalize_scopes(tokens))


def _current_relative_url(request: Request) -> str:
    qs = request.url.query
    return f"{request.url.path}?{qs}" if qs else request.url.path


def _check_login_credentials(
    settings: Settings,
    auth_store: AuthStoreProtocol,
    username: str,
    password: str,
) -> dict[str, Any] | None:
    """Verify local admin scrypt hash or principal password synchronously (call via to_thread)."""
    if (
        settings.admin_password_hash
        and username == settings.admin_username
        and verify_password(password, settings.admin_password_hash)
    ):
        existing = auth_store.get_principal_by_slug(settings.admin_username)
        if existing is None:
            return auth_store.create_principal(
                settings.admin_username, display_name="Administrator", role="admin"
            )
        if existing.get("disabled_at") is None:
            return existing
        return None
    return auth_store.authenticate_password(username, password)


def _authenticate_oauth_client(
    auth_store: AuthStoreProtocol,
    client_id: str,
    client_secret: str | None,
    grant_type: str,
    *,
    require_registered: bool = True,
) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    """Validate client existence, grant_types allowlist, and client_secret_post secret."""
    no_store = {"Cache-Control": "no-store", "Pragma": "no-cache"}
    client = auth_store.get_oauth_client(client_id)
    if client is None:
        if require_registered:
            return None, JSONResponse(
                {"error": "invalid_client", "error_description": "Unknown client_id."},
                status_code=401,
                headers=no_store,
            )
        return None, None

    allowed_grants = client.get("grant_types") or []
    if grant_type not in allowed_grants:
        return None, JSONResponse(
            {"error": "unauthorized_client", "error_description": "Client is not authorized for this grant_type."},
            status_code=400,
            headers=no_store,
        )

    if client.get("token_endpoint_auth_method") == "client_secret_post":
        if not auth_store.verify_oauth_client_secret(client_id, client_secret):
            return None, JSONResponse(
                {"error": "invalid_client", "error_description": "Client authentication failed."},
                status_code=401,
                headers=no_store,
            )
    return client, None


def _build_session_helpers(settings: Settings, auth_store: AuthStoreProtocol) -> tuple[Any, Any]:
    secure_cookies = settings.public_url.startswith("https://")

    def read_session(request: Request) -> dict[str, Any] | None:
        raw = request.cookies.get(SESSION_COOKIE_NAME, "")
        if not raw:
            return None
        try:
            unverified = verify_session_payload(raw, settings.signing_secret)
        except ValueError:
            return None
        pid = str(unverified.get("principal_id") or "")
        if not pid:
            return None
        principal = auth_store.get_principal_by_id(pid)
        if principal is None or principal.get("disabled_at") is not None:
            return None
        expected_sv = int(principal.get("session_version") or 1)
        try:
            sess = verify_session_payload(
                raw,
                settings.signing_secret,
                expected_session_version=expected_sv,
            )
        except ValueError:
            return None
        sess["role"] = principal["role"]
        sess["principal_slug"] = principal["slug"]
        sess["display_name"] = principal["display_name"]
        sess["session_version"] = expected_sv
        return sess

    def set_session_cookie(resp: Any, principal: dict[str, Any], *, auth_method: str) -> Any:
        csrf = secrets.token_urlsafe(24)
        sv = int(principal.get("session_version") or 1)
        token = sign_session_payload(
            {
                "principal_id": principal["id"],
                "principal_slug": principal["slug"],
                "display_name": principal["display_name"],
                "role": principal["role"],
                "email": principal.get("email") or "",
                "auth_method": auth_method,
                "csrf": csrf,
            },
            settings.signing_secret,
            ttl_seconds=12 * 3600,
            session_version=sv,
        )
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            token,
            max_age=12 * 3600,
            httponly=True,
            secure=secure_cookies,
            samesite="lax",
            path="/",
        )
        return resp

    return read_session, set_session_cookie


def build_app(settings: Settings) -> Starlette:
    """Build the complete Starlette ASGI application."""
    pg_pool = (
        create_pg_pool(settings.database_url, min_size=2, max_size=12, configure_vector=True)
        if settings.database_url
        else None
    )
    memory, assets, _backend = build_stores(settings, pool=pg_pool)
    auth_store = build_auth_store(settings, pool=pg_pool)
    mcp = create_mcp_server(memory=memory, assets=assets, settings=settings, auth_store=auth_store)

    max_mcp_body = max(4 * 1024 * 1024, settings.max_mcp_upload_bytes * 2)
    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=settings.allowed_hosts,
    )
    mcp_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=False,
        max_request_body_size=max_mcp_body,
        transport_security=transport_security,
    )

    rate_limiters = build_rate_limiters()
    secure_cookies = settings.public_url.startswith("https://")
    no_store = {"Cache-Control": "no-store", "Pragma": "no-cache"}
    read_session, set_session_cookie = _build_session_helpers(settings, auth_store)

    def _check_csrf(sess: dict[str, Any], form: dict[str, Any]) -> bool:
        csrf = str(form.get("csrf") or "")
        return bool(csrf) and hmac.compare_digest(csrf, str(sess.get("csrf") or ""))

    def _google_callback_uri() -> str:
        return f"{settings.public_url}/oauth/google/callback"

    def _render_login_with_csrf(
        *,
        next_path: str,
        error: str = "",
        status_code: int = 200,
    ) -> HTMLResponse:
        csrf_nonce, csrf_cookie = issue_login_csrf(settings.signing_secret)
        resp = HTMLResponse(
            render_login_page(
                next_path=next_path,
                google_enabled=settings.google_oidc_configured,
                local_enabled=True,
                error=error,
                csrf=csrf_nonce,
            ),
            status_code=status_code,
            headers=no_store,
        )
        resp.set_cookie(
            LOGIN_CSRF_COOKIE_NAME,
            csrf_cookie,
            max_age=1800,
            httponly=True,
            secure=secure_cookies,
            samesite="lax",
            path="/login",
        )
        return resp

    def _validate_authorize_params(params: dict[str, str]) -> tuple[dict[str, Any] | None, str]:
        if params.get("response_type") != "code":
            return None, "Only response_type=code is supported."
        client_id = (params.get("client_id") or "").strip()
        client = auth_store.get_oauth_client(client_id)
        if client is None:
            return None, "Unknown client_id."
        redirect_uri = (params.get("redirect_uri") or "").strip()
        if redirect_uri not in client["redirect_uris"]:
            return None, "redirect_uri is not registered for this client."
        challenge = (params.get("code_challenge") or "").strip()
        method = (params.get("code_challenge_method") or "").strip()
        if not challenge or method != "S256":
            return None, "PKCE with code_challenge_method=S256 is required."
        try:
            scopes = _parse_oauth_scopes(params.get("scope"))
        except ValueError as exc:
            return None, str(exc)
        resource = (params.get("resource") or "").strip()
        if resource:
            norm_res = resource.rstrip("/")
            pub_base = settings.public_url.rstrip("/")
            if norm_res not in (pub_base, f"{pub_base}/mcp"):
                return None, "invalid_target: resource does not match this MCP server."
        return {
            "client": client,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scopes": scopes,
            "state": params.get("state") or "",
            "resource": resource,
        }, ""

    async def healthz(_request: Request) -> JSONResponse:
        async def _ping(fn: Any, name: str) -> bool:
            try:
                return bool(await anyio.to_thread.run_sync(fn))
            except Exception as exc:
                logger.warning("healthz ping failed for %s: %s", name, exc)
                return False

        mem_ok = await _ping(memory.health_ping, "memory")
        ast_ok = await _ping(assets.health_ping, "assets")
        auth_ok = await _ping(auth_store.health_ping, "auth")
        ok = mem_ok and ast_ok and auth_ok
        return JSONResponse(
            {"status": "ok" if ok else "degraded"},
            status_code=200 if ok else 503,
            headers=no_store,
        )

    async def pair_device(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if (limited := check_rate_limit(rate_limiters["pair_ip"], ip, event="auth.pair_rate_limited", ip=ip)) is not None:
            return limited
        try:
            body = await read_json_bounded(request, 8192)
        except PayloadTooLargeError:
            return JSONResponse({"error": "payload_too_large"}, status_code=413)
        except (ValueError, UnicodeDecodeError):
            return JSONResponse({"error": "invalid_request", "detail": "Invalid JSON body"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "invalid_request", "detail": "JSON object required"}, status_code=400)
        code = body.get("code")
        if not isinstance(code, str) or not code.strip():
            return JSONResponse({"error": "invalid_request", "detail": "Field 'code' is required"}, status_code=400)
        if (limited := check_rate_limit(rate_limiters["pair_code"], code.strip().upper(), event="auth.pair_rate_limited", ip=ip)) is not None:
            return limited
        raw_label = body.get("label")
        label = raw_label.strip() if isinstance(raw_label, str) and raw_label.strip() else None
        try:
            issued = await anyio.to_thread.run_sync(lambda: auth_store.redeem_pairing_code(code, label=label))
        except ValueError as exc:
            audit_event("auth.pair_failed", outcome="denied", ip=ip)
            return JSONResponse({"error": "forbidden", "detail": str(exc)}, status_code=403)
        audit_event("auth.pair_succeeded", actor=str(issued.get("principal_slug") or ""), ip=ip)
        return JSONResponse(issued, status_code=201, headers=no_store)

    async def upload_asset(request: Request) -> JSONResponse:
        ip = client_ip(request, settings.trusted_proxies)
        if (limited := check_rate_limit(rate_limiters["asset_upload_ip"], ip, event="asset.upload_rate_limited", ip=ip)) is not None:
            return limited
        auth_ctx: AuthContext | None = getattr(request.state, "auth", None)
        if auth_ctx is None or not auth_ctx.has_scope("write"):
            audit_event(
                "asset.upload_denied",
                outcome="denied",
                actor=auth_ctx.principal_slug if auth_ctx else None,
                ip=client_ip(request),
            )
            return JSONResponse(
                {
                    "error": "forbidden",
                    "required_scope": "write",
                    "detail": "Token lacks required 'write' scope",
                },
                status_code=403,
            )
        owner_id = auth_ctx.principal_id or DEFAULT_OWNER_ID
        try:
            filename, content_type, data = await read_multipart_upload_streaming(
                request,
                settings.max_upload_bytes,
            )
        except PayloadTooLargeError:
            audit_event(
                "asset.upload_too_large",
                outcome="denied",
                actor=auth_ctx.principal_slug,
                ip=client_ip(request),
                detail={"max_bytes": settings.max_upload_bytes},
            )
            return JSONResponse(
                {"error": "payload_too_large", "max_bytes": settings.max_upload_bytes},
                status_code=413,
            )
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        saved = await anyio.to_thread.run_sync(
            lambda: assets.save_upload(
                filename=filename,
                data=data,
                mime_type=content_type,
                owner_id=owner_id,
            )
        )
        return JSONResponse(saved, status_code=201)

    async def download_signed(request: Request) -> Any:
        token = request.path_params["token"]
        try:
            abs_path, mime_type = await anyio.to_thread.run_sync(assets.verify_signed_token, token)
        except ValueError as exc:
            audit_event("asset.signed_denied", outcome="denied", ip=client_ip(request))
            return JSONResponse({"error": "forbidden", "detail": str(exc)}, status_code=403)
        try:
            head_bytes = await anyio.to_thread.run_sync(_read_file_head, abs_path, _SIGNED_HEAD_BYTES)
        except OSError as exc:
            logger.warning("Signed asset file missing or unreadable: %s", exc)
            return JSONResponse({"error": "not_found"}, status_code=404)

        safe_inline = is_safe_inline_mime(mime_type, abs_path.name, head_bytes)
        disposition = "inline" if safe_inline else "attachment"
        response_mime = mime_type if safe_inline else "application/octet-stream"
        return FileResponse(
            path=str(abs_path),
            media_type=response_mime,
            filename=abs_path.name,
            content_disposition_type=disposition,
            headers={
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "Referrer-Policy": "no-referrer",
            },
        )

    async def well_known_protected(_request: Request) -> JSONResponse:
        return JSONResponse(protected_resource_metadata(settings.public_url))

    async def well_known_auth_server(_request: Request) -> JSONResponse:
        return JSONResponse(authorization_server_metadata(settings.public_url))

    async def oauth_register(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if (limited := check_rate_limit(rate_limiters["oauth_register_ip"], ip, event="oauth.register_rate_limited", ip=ip)) is not None:
            return limited
        try:
            body = await read_json_bounded(request, _MAX_REGISTER_BODY_BYTES)
        except PayloadTooLargeError:
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "Registration payload too large."},
                status_code=413,
                headers=no_store,
            )
        except (ValueError, UnicodeDecodeError):
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "Invalid JSON"},
                status_code=400,
                headers=no_store,
            )
        if not isinstance(body, dict):
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "JSON object required"},
                status_code=400,
                headers=no_store,
            )
        raw_name = str(body.get("client_name") or "MCP Client").strip()
        if len(raw_name) > _MAX_CLIENT_NAME_LEN:
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "client_name is too long."},
                status_code=400,
                headers=no_store,
            )
        redirect_uris = body.get("redirect_uris")
        if not isinstance(redirect_uris, list) or len(redirect_uris) > _MAX_REGISTER_REDIRECT_URIS:
            return JSONResponse(
                {
                    "error": "invalid_client_metadata",
                    "error_description": f"redirect_uris must be a list of at most {_MAX_REGISTER_REDIRECT_URIS} URIs.",
                },
                status_code=400,
                headers=no_store,
            )
        try:
            client = await anyio.to_thread.run_sync(
                lambda: auth_store.register_oauth_client(
                    client_name=raw_name,
                    redirect_uris=redirect_uris,
                    grant_types=body.get("grant_types"),
                    token_endpoint_auth_method=str(body.get("token_endpoint_auth_method") or "none"),
                )
            )
        except ValueError as exc:
            return JSONResponse({"error": "invalid_client_metadata", "error_description": str(exc)}, status_code=400, headers=no_store)
        audit_event("oauth.client_registered", ip=ip, detail={"client_id": client.get("client_id")})
        return JSONResponse(client, status_code=201, headers=no_store)

    async def login_get(request: Request) -> Any:
        next_path = sanitize_next_path(request.query_params.get("next"), "/devices")
        sess = await anyio.to_thread.run_sync(read_session, request)
        if sess is not None:
            return RedirectResponse(next_path, status_code=302)
        return _render_login_with_csrf(next_path=next_path)

    async def login_post(request: Request) -> Any:
        ip = client_ip(request)
        if (limited := check_rate_limit(rate_limiters["login_ip"], ip, event="auth.login_rate_limited", ip=ip)) is not None:
            return limited
        form = await parse_request_params(request)
        next_path = sanitize_next_path(str(form.get("next") or ""), "/devices")
        csrf = str(form.get("csrf") or "")
        if not verify_login_csrf(request, csrf, settings.signing_secret):
            audit_event("auth.login_csrf_failed", outcome="denied", ip=ip)
            return HTMLResponse(
                render_status_page("Forbidden", "Invalid or missing CSRF token.", is_error=True),
                status_code=403,
                headers=no_store,
            )
        username = str(form.get("username") or "").strip().lower()
        password = str(form.get("password") or "")
        if username:
            if (limited := check_rate_limit(rate_limiters["login_user"], f"{ip}:{username}", event="auth.login_rate_limited", ip=ip)) is not None:
                return limited
        principal = await anyio.to_thread.run_sync(
            _check_login_credentials,
            settings,
            auth_store,
            username,
            password,
        )
        if principal is None:
            audit_event("auth.login_failed", outcome="denied", actor=username or None, ip=ip)
            return _render_login_with_csrf(
                next_path=next_path,
                error="Invalid username or password.",
                status_code=401,
            )
        audit_event("auth.login_succeeded", actor=str(principal["slug"]), ip=ip, detail={"method": "password"})
        resp = RedirectResponse(next_path, status_code=302, headers=no_store)
        resp.delete_cookie(LOGIN_CSRF_COOKIE_NAME, path="/login")
        return set_session_cookie(resp, principal, auth_method="password")

    async def logout_post(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(read_session, request)
        form = await parse_request_params(request)
        if sess is not None:
            if not _check_csrf(sess, form):
                return HTMLResponse(render_status_page("Forbidden", "Invalid CSRF token.", is_error=True), status_code=403, headers=no_store)
            await anyio.to_thread.run_sync(auth_store.bump_session_version, str(sess["principal_id"]))
            audit_event("auth.logout", actor=str(sess.get("principal_slug") or ""), ip=client_ip(request))
        resp = RedirectResponse("/login", status_code=302, headers=no_store)
        resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
        return resp

    async def google_start(request: Request) -> Any:
        ip = client_ip(request, settings.trusted_proxies)
        if (limited := check_rate_limit(rate_limiters["google_oauth_ip"], ip, event="auth.google_rate_limited", ip=ip)) is not None:
            return limited
        if not settings.google_oidc_configured:
            return HTMLResponse(
                render_status_page("Google Sign-In Unavailable", "Google OIDC is not configured on this server.", is_error=True),
                status_code=503,
            )
        next_path = sanitize_next_path(request.query_params.get("next"), "/devices")
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        state_cookie = sign_oidc_state(
            {"state": state, "nonce": nonce, "next": next_path},
            settings.signing_secret,
            ttl_seconds=600,
        )
        auth_url = GoogleOIDCClient.build_authorize_url(
            settings,
            redirect_uri=_google_callback_uri(),
            state=state,
            nonce=nonce,
        )
        resp = RedirectResponse(auth_url, status_code=302, headers=no_store)
        resp.set_cookie(
            OIDC_STATE_COOKIE_NAME,
            state_cookie,
            max_age=600,
            httponly=True,
            secure=secure_cookies,
            samesite="lax",
            path="/oauth/google",
        )
        return resp

    async def google_callback(request: Request) -> Any:
        ip = client_ip(request, settings.trusted_proxies)
        if (limited := check_rate_limit(rate_limiters["google_oauth_ip"], ip, event="auth.google_rate_limited", ip=ip)) is not None:
            return limited
        if not settings.google_oidc_configured:
            return HTMLResponse(
                render_status_page("Google Sign-In Unavailable", "Google OIDC is not configured.", is_error=True),
                status_code=503,
            )
        raw_state_cookie = request.cookies.get(OIDC_STATE_COOKIE_NAME, "")
        try:
            saved = verify_oidc_state(raw_state_cookie, settings.signing_secret)
        except ValueError:
            return HTMLResponse(
                render_status_page("Sign-in Failed", "Missing or expired OIDC state cookie.", is_error=True),
                status_code=400,
            )
        err = request.query_params.get("error")
        if err:
            return HTMLResponse(
                render_status_page("Sign-in Denied", f"Google sign-in returned: {err}", is_error=True),
                status_code=403,
            )
        got_state = request.query_params.get("state", "")
        code = request.query_params.get("code", "")
        if not code or not hmac.compare_digest(got_state, str(saved.get("state") or "")):
            return HTMLResponse(
                render_status_page("Sign-in Failed", "Invalid OAuth state or missing code.", is_error=True),
                status_code=400,
            )
        expected_nonce = str(saved.get("nonce") or "")
        try:
            userinfo = await anyio.to_thread.run_sync(
                lambda: GoogleOIDCClient.exchange_code_and_fetch_userinfo(
                    settings,
                    code=code,
                    redirect_uri=_google_callback_uri(),
                    expected_nonce=expected_nonce,
                )
            )
        except PermissionError as exc:
            audit_event("auth.google_denied", outcome="denied", ip=client_ip(request))
            return HTMLResponse(render_status_page("Access Denied", str(exc), is_error=True), status_code=403)
        except Exception as exc:
            logger.warning("Google OIDC callback failed: %s", exc)
            return HTMLResponse(
                render_status_page("Sign-in Failed", "Could not verify your Google account.", is_error=True),
                status_code=502,
            )
        email = str(userinfo["email"]).lower()
        hosted_domain = str(userinfo.get("hd") or "")
        effective_allowed = set(settings.google_allowed_emails) | set(settings.google_admin_emails)
        if not is_google_email_allowed(
            email,
            effective_allowed,
            settings.google_allowed_domains,
            hosted_domain=hosted_domain or None,
        ):
            audit_event("auth.google_denied", outcome="denied", ip=client_ip(request), detail={"reason": "allowlist"})
            return HTMLResponse(
                render_status_page(
                    "Access Denied",
                    "This Google account is not authorized to access this Agent Vault instance.",
                    is_error=True,
                ),
                status_code=403,
            )
        role = "admin" if email in settings.google_admin_emails else "agent"
        try:
            principal = await anyio.to_thread.run_sync(
                lambda: auth_store.upsert_oidc_principal(
                    "google",
                    subject=str(userinfo["sub"]),
                    email=email,
                    display_name=str(userinfo["name"]),
                    auto_provision=settings.google_auto_provision,
                    default_role=role,
                    sync_admin_role=True,
                )
            )
        except PermissionError as exc:
            audit_event("auth.google_denied", outcome="denied", ip=client_ip(request), detail={"reason": "link_conflict"})
            return HTMLResponse(render_status_page("Access Denied", str(exc), is_error=True), status_code=403)
        audit_event("auth.login_succeeded", actor=str(principal["slug"]), ip=client_ip(request), detail={"method": "google"})
        next_path = sanitize_next_path(str(saved.get("next") or ""), "/devices")
        resp = RedirectResponse(next_path, status_code=302, headers=no_store)
        resp.delete_cookie(OIDC_STATE_COOKIE_NAME, path="/oauth/google")
        return set_session_cookie(resp, principal, auth_method="google")

    async def oauth_authorize_get(request: Request) -> Any:
        params = {k: str(v) for k, v in request.query_params.items()}
        parsed, err = await anyio.to_thread.run_sync(_validate_authorize_params, params)
        if parsed is None:
            return HTMLResponse(render_status_page("Invalid Authorization Request", err, is_error=True), status_code=400)
        sess = await anyio.to_thread.run_sync(read_session, request)
        if sess is None:
            login_url = f"/login?{urllib.parse.urlencode({'next': _current_relative_url(request)})}"
            return RedirectResponse(login_url, status_code=302, headers=no_store)
        if not is_admin_scope_allowed(parsed["scopes"], str(sess.get("role") or "")):
            audit_event(
                "oauth.authorize_denied",
                outcome="denied",
                actor=str(sess.get("principal_slug") or ""),
                ip=client_ip(request),
                detail={"reason": "invalid_scope", "client_id": parsed["client_id"]},
            )
            return HTMLResponse(
                render_status_page("Forbidden", "invalid_scope: Only admins can request the 'admin' scope.", is_error=True),
                status_code=403,
                headers=no_store,
            )
        hidden = {
            "csrf": str(sess["csrf"]),
            "response_type": "code",
            "client_id": parsed["client_id"],
            "redirect_uri": parsed["redirect_uri"],
            "code_challenge": parsed["code_challenge"],
            "code_challenge_method": "S256",
            "scope": " ".join(parsed["scopes"]),
            "state": parsed["state"],
            "resource": parsed["resource"],
        }
        return HTMLResponse(
            render_consent_page(
                principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                client_name=parsed["client"]["client_name"],
                scopes=parsed["scopes"],
                hidden_fields=hidden,
            ),
            headers=no_store,
        )

    async def oauth_authorize_post(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(read_session, request)
        if sess is None:
            return HTMLResponse(render_status_page("Session Expired", "Please sign in again.", is_error=True), status_code=401)
        form = await parse_request_params(request)
        if not _check_csrf(sess, form):
            return HTMLResponse(render_status_page("Forbidden", "Invalid CSRF token.", is_error=True), status_code=403)
        parsed, err = await anyio.to_thread.run_sync(
            _validate_authorize_params, {k: str(v) for k, v in form.items()}
        )
        if parsed is None:
            return HTMLResponse(render_status_page("Invalid Request", err, is_error=True), status_code=400)
        redirect_uri = parsed["redirect_uri"]
        state = parsed["state"]
        sep = "&" if "?" in redirect_uri else "?"
        if form.get("decision") != "approve":
            qs = {"error": "access_denied"}
            if state:
                qs["state"] = state
            return RedirectResponse(f"{redirect_uri}{sep}{urllib.parse.urlencode(qs)}", status_code=302, headers=no_store)
        if not is_admin_scope_allowed(parsed["scopes"], str(sess.get("role") or "")):
            audit_event(
                "oauth.authorize_denied",
                outcome="denied",
                actor=str(sess.get("principal_slug") or ""),
                ip=client_ip(request),
                detail={"reason": "invalid_scope", "client_id": parsed["client_id"]},
            )
            return HTMLResponse(
                render_status_page("Forbidden", "invalid_scope: Only admins can authorize the 'admin' scope.", is_error=True),
                status_code=403,
                headers=no_store,
            )
        code = await anyio.to_thread.run_sync(
            lambda: auth_store.create_authorization_code(
                client_id=parsed["client_id"],
                principal_id=str(sess["principal_id"]),
                redirect_uri=redirect_uri,
                scopes=parsed["scopes"],
                code_challenge=parsed["code_challenge"],
                resource=parsed["resource"] or None,
            )
        )
        audit_event(
            "oauth.code_issued",
            actor=str(sess.get("principal_slug") or ""),
            ip=client_ip(request),
            detail={"client_id": parsed["client_id"], "scopes": parsed["scopes"]},
        )
        qs = {"code": code}
        if state:
            qs["state"] = state
        return RedirectResponse(f"{redirect_uri}{sep}{urllib.parse.urlencode(qs)}", status_code=302, headers=no_store)

    async def oauth_device_code(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if (limited := check_rate_limit(rate_limiters["oauth_device_code_ip"], ip, event="oauth.device_code_rate_limited", ip=ip)) is not None:
            return limited
        params = await parse_request_params(request)
        client_id = str(params.get("client_id") or "agent-vault-device").strip()
        if not client_id or len(client_id) > _MAX_CLIENT_ID_LEN:
            return JSONResponse({"error": "invalid_request", "error_description": "Invalid client_id."}, status_code=400, headers=no_store)
        client = await anyio.to_thread.run_sync(auth_store.get_oauth_client, client_id)
        if client is not None:
            if DEVICE_GRANT_TYPE not in (client.get("grant_types") or []):
                return JSONResponse(
                    {"error": "unauthorized_client", "error_description": "Client is not authorized for device flow."},
                    status_code=400,
                    headers=no_store,
                )
            if client.get("token_endpoint_auth_method") == "client_secret_post":
                secret = params.get("client_secret")
                ok = await anyio.to_thread.run_sync(
                    auth_store.verify_oauth_client_secret,
                    client_id,
                    str(secret) if secret is not None else None,
                )
                if not ok:
                    return JSONResponse(
                        {"error": "invalid_client", "error_description": "Client authentication failed."},
                        status_code=401,
                        headers=no_store,
                    )
        raw_name = (
            str(client["client_name"])
            if client is not None
            else str(params.get("client_name") or "CLI Device").strip()
        )
        if len(raw_name) > _MAX_CLIENT_NAME_LEN:
            return JSONResponse(
                {"error": "invalid_request", "error_description": "client_name is too long."},
                status_code=400,
                headers=no_store,
            )
        try:
            scopes = _parse_oauth_scopes(params.get("scope"))
        except ValueError as exc:
            return JSONResponse({"error": "invalid_scope", "error_description": str(exc)}, status_code=400, headers=no_store)
        issued = await anyio.to_thread.run_sync(
            lambda: auth_store.create_device_code(
                client_id=client_id,
                client_name=raw_name,
                scopes=scopes,
                ttl_seconds=settings.oauth_device_ttl,
                interval_seconds=5,
            )
        )
        ver_uri = f"{settings.public_url}/device"
        ver_complete = f"{ver_uri}?{urllib.parse.urlencode({'user_code': issued['user_code']})}"
        return JSONResponse(
            {
                "device_code": issued["device_code"],
                "user_code": issued["user_code"],
                "verification_uri": ver_uri,
                "verification_uri_complete": ver_complete,
                "expires_in": issued["expires_in"],
                "interval": issued["interval"],
            },
            status_code=200,
            headers=no_store,
        )

    async def device_get(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(read_session, request)
        if sess is None:
            return RedirectResponse(
                f"/login?{urllib.parse.urlencode({'next': _current_relative_url(request)})}",
                status_code=302,
                headers=no_store,
            )
        user_code = (request.query_params.get("user_code") or "").strip().upper()
        info = None
        err = ""
        status_code = 200
        if user_code:
            info = await anyio.to_thread.run_sync(auth_store.get_device_code_by_user_code, user_code)
            if info is None:
                err = "Device code not found."
            elif info["expired"]:
                err = "Device code has expired."
                info = None
            elif info["status"] != "pending":
                err = f"Device code has already been {info['status']}."
                info = None
            elif not is_admin_scope_allowed(info.get("scopes") or [], str(sess.get("role") or "")):
                err = "invalid_scope: Only admins can approve a device requesting the 'admin' scope."
                info = None
                status_code = 403
        return HTMLResponse(
            render_device_page(
                principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                csrf=str(sess["csrf"]),
                user_code=user_code,
                device_info=info,
                error=err,
            ),
            status_code=status_code,
            headers=no_store,
        )

    async def device_post(request: Request) -> Any:
        ip = client_ip(request)
        if (limited := check_rate_limit(rate_limiters["device_ip"], ip, event="oauth.device_rate_limited", ip=ip)) is not None:
            return limited
        sess = await anyio.to_thread.run_sync(read_session, request)
        if sess is None:
            return HTMLResponse(render_status_page("Session Expired", "Please sign in again.", is_error=True), status_code=401)
        form = await parse_request_params(request)
        if not _check_csrf(sess, form):
            return HTMLResponse(render_status_page("Forbidden", "Invalid CSRF token.", is_error=True), status_code=403)
        user_code = str(form.get("user_code") or "").strip().upper()
        if user_code:
            if (limited := check_rate_limit(rate_limiters["device_code"], user_code, event="oauth.device_rate_limited", ip=ip)) is not None:
                return limited
        approve = form.get("decision") == "approve"
        if approve and user_code:
            info = await anyio.to_thread.run_sync(auth_store.get_device_code_by_user_code, user_code)
            if info is not None and not is_admin_scope_allowed(info.get("scopes") or [], str(sess.get("role") or "")):
                audit_event(
                    "oauth.device_denied",
                    outcome="denied",
                    actor=str(sess.get("principal_slug") or ""),
                    ip=ip,
                    detail={"reason": "invalid_scope"},
                )
                return HTMLResponse(
                    render_device_page(
                        principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                        csrf=str(sess["csrf"]),
                        user_code=user_code,
                        error="invalid_scope: Only admins can approve a device requesting the 'admin' scope.",
                    ),
                    status_code=403,
                    headers=no_store,
                )
        try:
            res = await anyio.to_thread.run_sync(
                lambda: auth_store.decide_device_code(user_code, str(sess["principal_id"]), approve=approve)
            )
        except ValueError as exc:
            return HTMLResponse(
                render_device_page(
                    principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                    csrf=str(sess["csrf"]),
                    user_code=user_code,
                    error=str(exc),
                ),
                status_code=400,
                headers=no_store,
            )
        msg = (
            f"Approved '{res['client_name']}'. You can return to your terminal or app."
            if approve
            else f"Denied '{res['client_name']}'."
        )
        return HTMLResponse(
            render_device_page(
                principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                csrf=str(sess["csrf"]),
                message=msg,
            ),
            headers=no_store,
        )

    async def oauth_token(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if (limited := check_rate_limit(rate_limiters["oauth_token_ip"], ip, event="oauth.token_rate_limited", ip=ip)) is not None:
            return limited
        params = await parse_request_params(request)
        grant_type = str(params.get("grant_type") or "").strip()
        client_id = str(params.get("client_id") or "").strip()
        client_secret = params.get("client_secret")
        secret_str = str(client_secret) if client_secret is not None else None

        if grant_type == "authorization_code":
            if not client_id:
                return JSONResponse({"error": "invalid_request", "error_description": "Missing client_id."}, status_code=400, headers=no_store)
            client, err_resp = await anyio.to_thread.run_sync(
                lambda: _authenticate_oauth_client(auth_store, client_id, secret_str, grant_type, require_registered=True)
            )
            if err_resp is not None:
                return err_resp
            code = str(params.get("code") or "")
            redirect_uri = str(params.get("redirect_uri") or "")
            code_verifier = str(params.get("code_verifier") or "")
            label = str(client["client_name"]) if client else client_id
            try:
                exchanged = await anyio.to_thread.run_sync(
                    lambda: auth_store.exchange_authorization_code(
                        code,
                        client_id,
                        redirect_uri,
                        code_verifier,
                        access_ttl_seconds=settings.oauth_access_ttl,
                        refresh_ttl_seconds=settings.oauth_refresh_ttl,
                        label=label,
                    )
                )
            except PermissionError as exc:
                low_msg = str(exc).lower()
                if "admin" in low_msg or "scope" in low_msg:
                    return JSONResponse({"error": "invalid_scope", "error_description": str(exc)}, status_code=403, headers=no_store)
                return JSONResponse({"error": "invalid_grant", "error_description": str(exc)}, status_code=400, headers=no_store)
            except ValueError as exc:
                return JSONResponse({"error": "invalid_grant", "error_description": str(exc)}, status_code=400, headers=no_store)
            return JSONResponse(
                {
                    "access_token": exchanged["access_token"],
                    "token_type": "Bearer",
                    "expires_in": exchanged["expires_in"],
                    "refresh_token": exchanged["refresh_token"],
                    "scope": " ".join(exchanged["scopes"]),
                },
                status_code=200,
                headers=no_store,
            )

        if grant_type == "refresh_token":
            if not client_id:
                return JSONResponse({"error": "invalid_request", "error_description": "Missing client_id."}, status_code=400, headers=no_store)
            _client, err_resp = await anyio.to_thread.run_sync(
                lambda: _authenticate_oauth_client(auth_store, client_id, secret_str, grant_type, require_registered=True)
            )
            if err_resp is not None:
                return err_resp
            refresh_token = str(params.get("refresh_token") or "")
            try:
                rotated = await anyio.to_thread.run_sync(
                    lambda: auth_store.rotate_refresh_and_issue_access(
                        refresh_token,
                        client_id=client_id,
                        access_ttl_seconds=settings.oauth_access_ttl,
                        refresh_ttl_seconds=settings.oauth_refresh_ttl,
                    )
                )
            except PermissionError as exc:
                low_msg = str(exc).lower()
                if "admin" in low_msg or "scope" in low_msg:
                    return JSONResponse({"error": "invalid_scope", "error_description": str(exc)}, status_code=403, headers=no_store)
                return JSONResponse({"error": "invalid_grant", "error_description": str(exc)}, status_code=400, headers=no_store)
            except ValueError as exc:
                return JSONResponse({"error": "invalid_grant", "error_description": str(exc)}, status_code=400, headers=no_store)
            return JSONResponse(
                {
                    "access_token": rotated["access_token"],
                    "token_type": "Bearer",
                    "expires_in": rotated["expires_in"],
                    "refresh_token": rotated["refresh_token"],
                    "scope": " ".join(rotated["scopes"]),
                },
                status_code=200,
                headers=no_store,
            )

        if grant_type == DEVICE_GRANT_TYPE:
            if not client_id:
                return JSONResponse({"error": "invalid_request", "error_description": "Missing client_id."}, status_code=400, headers=no_store)
            _client, err_resp = await anyio.to_thread.run_sync(
                lambda: _authenticate_oauth_client(auth_store, client_id, secret_str, grant_type, require_registered=False)
            )
            if err_resp is not None:
                return err_resp
            device_code = str(params.get("device_code") or "")
            exchanged = await anyio.to_thread.run_sync(
                lambda: auth_store.exchange_device_code(
                    device_code,
                    client_id,
                    access_ttl_seconds=settings.oauth_access_ttl,
                    refresh_ttl_seconds=settings.oauth_refresh_ttl,
                )
            )
            if "error" in exchanged:
                return JSONResponse({"error": exchanged["error"]}, status_code=400, headers=no_store)
            return JSONResponse(
                {
                    "access_token": exchanged["access_token"],
                    "token_type": "Bearer",
                    "expires_in": exchanged["expires_in"],
                    "refresh_token": exchanged["refresh_token"],
                    "scope": " ".join(exchanged["scopes"]),
                },
                status_code=200,
                headers=no_store,
            )

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400, headers=no_store)

    async def oauth_revoke(request: Request) -> JSONResponse:
        ip = client_ip(request, settings.trusted_proxies)
        if (limited := check_rate_limit(rate_limiters["oauth_revoke_ip"], ip, event="oauth.revoke_rate_limited", ip=ip)) is not None:
            return limited
        params = await parse_request_params(request)
        client_id = str(params.get("client_id") or "").strip()
        if client_id:
            client = await anyio.to_thread.run_sync(auth_store.get_oauth_client, client_id)
            if client is not None and client.get("token_endpoint_auth_method") == "client_secret_post":
                secret = params.get("client_secret")
                ok = await anyio.to_thread.run_sync(
                    auth_store.verify_oauth_client_secret,
                    client_id,
                    str(secret) if secret is not None else None,
                )
                if not ok:
                    return JSONResponse(
                        {"error": "invalid_client", "error_description": "Client authentication failed."},
                        status_code=401,
                        headers=no_store,
                    )
        token_val = str(params.get("token") or "").strip()
        if token_val:
            await anyio.to_thread.run_sync(auth_store.revoke_token_by_plaintext, token_val)
        return JSONResponse({"revoked": True}, status_code=200, headers=no_store)

    async def devices_get(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(read_session, request)
        if sess is None:
            return RedirectResponse(
                f"/login?{urllib.parse.urlencode({'next': '/devices'})}",
                status_code=302,
                headers=no_store,
            )
        is_admin = sess.get("role") == "admin"
        target_principal = None if is_admin else str(sess["principal_id"])
        limit, offset = _parse_pagination(request, default_limit=50, max_limit=100)
        tokens = await anyio.to_thread.run_sync(
            lambda: auth_store.list_tokens(
                principal_slug_or_id=target_principal,
                include_revoked=False,
                include_expired=False,
                limit=limit,
                offset=offset,
            )
        )
        refresh = await anyio.to_thread.run_sync(
            lambda: auth_store.list_refresh_tokens(
                principal_slug_or_id=target_principal,
                include_revoked=False,
                include_expired=False,
                limit=limit,
                offset=offset,
            )
        )
        msg_code = (request.query_params.get("msg") or "").strip().lower()
        safe_msg = DEVICES_STATUS_MESSAGES.get(msg_code, "")
        return HTMLResponse(
            render_devices_page(
                principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                csrf=str(sess["csrf"]),
                tokens=tokens,
                refresh_tokens=refresh,
                is_admin=is_admin,
                message=safe_msg,
            ),
            headers=no_store,
        )

    async def devices_token_post(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(read_session, request)
        if sess is None:
            return HTMLResponse(
                render_status_page("Session Expired", "Please sign in again.", is_error=True),
                status_code=401,
                headers=no_store,
            )
        form = await parse_request_params(request)
        if not _check_csrf(sess, form):
            return HTMLResponse(
                render_status_page("Forbidden", "Invalid CSRF token.", is_error=True),
                status_code=403,
                headers=no_store,
            )
        is_admin = sess.get("role") == "admin"
        target_principal = None if is_admin else str(sess["principal_id"])
        label = str(form.get("label") or "").strip()
        raw_scopes = str(form.get("scopes") or "read write")
        raw_days = str(form.get("expires_days") or "").strip()

        async def _render_err(msg: str) -> HTMLResponse:
            tokens = await anyio.to_thread.run_sync(
                lambda: auth_store.list_tokens(
                    principal_slug_or_id=target_principal,
                    include_revoked=False,
                    include_expired=False,
                )
            )
            refresh = await anyio.to_thread.run_sync(
                lambda: auth_store.list_refresh_tokens(
                    principal_slug_or_id=target_principal,
                    include_revoked=False,
                    include_expired=False,
                )
            )
            return HTMLResponse(
                render_devices_page(
                    principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                    csrf=str(sess["csrf"]),
                    tokens=tokens,
                    refresh_tokens=refresh,
                    is_admin=is_admin,
                    error=msg,
                ),
                status_code=400,
                headers=no_store,
            )

        if not label or len(label) > 100:
            return await _render_err("Please enter a token label (1–100 characters).")

        scope_parts = [p for p in raw_scopes.replace(",", " ").split() if p]
        try:
            scopes_set = normalize_scopes(scope_parts or ["read", "write"])
        except ValueError as exc:
            return await _render_err(str(exc))

        if not is_admin and "admin" in scopes_set:
            return HTMLResponse(
                render_status_page("Forbidden", "Only admins can create admin-scoped tokens.", is_error=True),
                status_code=403,
                headers=no_store,
            )

        ttl_seconds: int | None = None
        if raw_days:
            try:
                days = int(raw_days)
            except ValueError:
                return await _render_err("Invalid expiration value.")
            if days < 1 or days > 3650:
                return await _render_err("Expiration must be between 1 and 3650 days.")
            ttl_seconds = days * 86400

        created = await anyio.to_thread.run_sync(
            lambda: auth_store.create_token(
                str(sess["principal_id"]),
                label,
                scopes=sorted(scopes_set),
                ttl_seconds=ttl_seconds,
            )
        )
        tokens = await anyio.to_thread.run_sync(
            lambda: auth_store.list_tokens(
                principal_slug_or_id=target_principal,
                include_revoked=False,
                include_expired=False,
            )
        )
        refresh = await anyio.to_thread.run_sync(
            lambda: auth_store.list_refresh_tokens(
                principal_slug_or_id=target_principal,
                include_revoked=False,
                include_expired=False,
            )
        )
        return HTMLResponse(
            render_devices_page(
                principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                csrf=str(sess["csrf"]),
                tokens=tokens,
                refresh_tokens=refresh,
                is_admin=is_admin,
                created_token=created,
                message=f"Token '{created['label']}' created.",
            ),
            status_code=200,
            headers=no_store,
        )

    async def devices_revoke_post(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(read_session, request)
        if sess is None:
            return HTMLResponse(render_status_page("Session Expired", "Please sign in again.", is_error=True), status_code=401)
        form = await parse_request_params(request)
        if not _check_csrf(sess, form):
            return HTMLResponse(render_status_page("Forbidden", "Invalid CSRF token.", is_error=True), status_code=403)
        kind = str(form.get("kind") or "")
        tid = str(form.get("id") or "").strip()
        is_admin = sess.get("role") == "admin"
        if kind == "access":
            try:
                await anyio.to_thread.run_sync(
                    lambda: auth_store.revoke_token(
                        tid,
                        principal_id=None if is_admin else str(sess["principal_id"]),
                    )
                )
            except KeyError:
                pass
            except PermissionError:
                return HTMLResponse(render_status_page("Forbidden", "Cannot revoke another user's token.", is_error=True), status_code=403)
            except ValueError as exc:
                return HTMLResponse(render_status_page("Invalid Request", str(exc), is_error=True), status_code=400)
        elif kind == "refresh":
            ok = await anyio.to_thread.run_sync(
                lambda: auth_store.revoke_refresh_token(tid, principal_id=None if is_admin else str(sess["principal_id"]))
            )
            if not ok and not is_admin:
                return HTMLResponse(render_status_page("Forbidden", "Cannot revoke another user's session.", is_error=True), status_code=403)
        return RedirectResponse("/devices?msg=revoked", status_code=302, headers=no_store)

    async def _periodic_prune_loop() -> None:
        while True:
            await asyncio.sleep(_PRUNE_INTERVAL_SECONDS)
            try:
                pruned = await anyio.to_thread.run_sync(auth_store.prune_expired)
                if any(pruned.values()):
                    logger.info("Periodic auth prune completed: %s", json.dumps(pruned))
            except Exception as exc:
                logger.warning("Periodic auth prune failed: %s", exc)

    @contextlib.asynccontextmanager
    async def lifespan(starlette_app: Starlette) -> AsyncIterator[None]:
        prune_task = asyncio.create_task(_periodic_prune_loop())
        try:
            async with mcp_app.router.lifespan_context(starlette_app):
                yield
        finally:
            prune_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await prune_task
            embedder = getattr(memory, "embedder", None)
            close_emb = getattr(embedder, "close", None)
            if callable(close_emb):
                try:
                    await anyio.to_thread.run_sync(close_emb)
                except Exception as exc:
                    logger.debug("Embedder close error: %s", exc)
            if pg_pool is not None:
                try:
                    await anyio.to_thread.run_sync(pg_pool.close)
                except Exception as exc:
                    logger.debug("PostgreSQL pool close error: %s", exc)

    async def livez(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"}, status_code=200)

    routes: list[BaseRoute] = [
        Route("/livez", livez, methods=["GET"]),
        Route("/healthz", healthz, methods=["GET"]),
        Route("/auth/pair", pair_device, methods=["POST"]),
        Route("/assets/upload", upload_asset, methods=["POST"]),
        Route("/assets/signed/{token}", download_signed, methods=["GET"]),
    ]
    if settings.oauth_enabled:
        routes.extend(
            [
                Route("/.well-known/oauth-protected-resource", well_known_protected, methods=["GET"]),
                Route("/.well-known/oauth-protected-resource/mcp", well_known_protected, methods=["GET"]),
                Route("/.well-known/oauth-authorization-server", well_known_auth_server, methods=["GET"]),
                Route("/oauth/register", oauth_register, methods=["POST"]),
                Route("/oauth/authorize", oauth_authorize_get, methods=["GET"]),
                Route("/oauth/authorize", oauth_authorize_post, methods=["POST"]),
                Route("/oauth/token", oauth_token, methods=["POST"]),
                Route("/oauth/revoke", oauth_revoke, methods=["POST"]),
                Route("/oauth/device/code", oauth_device_code, methods=["POST"]),
                Route("/oauth/google/start", google_start, methods=["GET"]),
                Route("/oauth/google/callback", google_callback, methods=["GET"]),
                Route("/login", login_get, methods=["GET"]),
                Route("/login", login_post, methods=["POST"]),
                Route("/logout", logout_post, methods=["POST"]),
                Route("/device", device_get, methods=["GET"]),
                Route("/device", device_post, methods=["POST"]),
                Route("/devices", devices_get, methods=["GET"]),
                Route("/devices/token", devices_token_post, methods=["POST"]),
                Route("/devices/revoke", devices_revoke_post, methods=["POST"]),
            ]
        )
    routes.append(Mount("/", app=mcp_app))

    async def _payload_too_large_handler(_request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse({"error": "payload_too_large", "detail": str(exc)}, status_code=413)

    app = Starlette(
        routes=routes,
        lifespan=lifespan,
        exception_handlers={PayloadTooLargeError: _payload_too_large_handler},
    )
    app.state.memory_store = memory
    app.state.asset_store = assets
    app.state.auth_store = auth_store
    app.state.settings = settings
    app.state.pg_pool = pg_pool
    app.state.rate_limiters = rate_limiters

    app.add_middleware(
        BearerAuthMiddleware,
        token=settings.token,
        auth_store=auth_store,
        public_url=settings.public_url,
        oauth_enabled=settings.oauth_enabled,
    )
    app.add_middleware(SelectiveGZipMiddleware, minimum_size=1024, compresslevel=6)
    app.add_middleware(
        SecurityHeadersMiddleware,
        enable_hsts=settings.public_url.lower().startswith("https://"),
    )
    app.add_middleware(
        PathAwareTrustedHostMiddleware,
        allowed_hosts=normalize_trusted_hosts(settings.allowed_hosts),
    )
    return app
