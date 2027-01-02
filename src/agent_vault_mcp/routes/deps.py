"""Shared dependency context and helpers for HTTP route handlers."""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

from ..auth import normalize_scopes
from ..config import Settings
from ..crypto import verify_password
from ..http_security import (
    LOGIN_CSRF_COOKIE_NAME,
    build_rate_limiters,
    issue_login_csrf,
)
from ..oauth import (
    SESSION_COOKIE_NAME,
    sign_session_payload,
    verify_session_payload,
)
from ..protocols import AssetStoreProtocol, AuthStoreProtocol, MemoryStoreProtocol
from ..ui_templates import render_login_page

NO_STORE_HEADERS: dict[str, str] = {"Cache-Control": "no-store", "Pragma": "no-cache"}
SIGNED_HEAD_BYTES = 64
MAX_REGISTER_BODY_BYTES = 16 * 1024
MAX_REGISTER_REDIRECT_URIS = 10
MAX_CLIENT_NAME_LEN = 120
MAX_CLIENT_ID_LEN = 128


def read_file_head(abs_path: Any, n: int = SIGNED_HEAD_BYTES) -> bytes:
    with open(abs_path, "rb") as fh:
        return fh.read(n)


def parse_pagination(
    request: Request,
    *,
    default_limit: int = 50,
    max_limit: int = 100,
) -> tuple[int, int]:
    try:
        limit = int(request.query_params.get("limit") or default_limit)
    except ValueError:
        limit = default_limit
    try:
        offset = int(request.query_params.get("offset") or 0)
    except ValueError:
        offset = 0
    return max(1, min(limit, max_limit)), max(0, offset)


def parse_oauth_scopes(raw_scope: str | None) -> list[str]:
    tokens = [s.strip() for s in (raw_scope or "").replace(",", " ").split() if s.strip()]
    if not tokens:
        return ["read", "write"]
    return sorted(normalize_scopes(tokens))


def current_relative_url(request: Request) -> str:
    qs = request.url.query
    return f"{request.url.path}?{qs}" if qs else request.url.path


def check_login_credentials(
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


def authenticate_oauth_client(
    auth_store: AuthStoreProtocol,
    client_id: str,
    client_secret: str | None,
    grant_type: str,
    *,
    require_registered: bool = True,
) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    """Validate client existence, grant_types allowlist, and client_secret_post secret."""
    client = auth_store.get_oauth_client(client_id)
    if client is None:
        if require_registered:
            return None, JSONResponse(
                {"error": "invalid_client", "error_description": "Unknown client_id."},
                status_code=401,
                headers=NO_STORE_HEADERS,
            )
        return None, None

    allowed_grants = client.get("grant_types") or []
    if grant_type not in allowed_grants:
        return None, JSONResponse(
            {"error": "unauthorized_client", "error_description": "Client is not authorized for this grant_type."},
            status_code=400,
            headers=NO_STORE_HEADERS,
        )

    if client.get("token_endpoint_auth_method") == "client_secret_post":
        if not auth_store.verify_oauth_client_secret(client_id, client_secret):
            return None, JSONResponse(
                {"error": "invalid_client", "error_description": "Client authentication failed."},
                status_code=401,
                headers=NO_STORE_HEADERS,
            )
    return client, None


def build_session_helpers(
    settings: Settings,
    auth_store: AuthStoreProtocol,
) -> tuple[Callable[[Request], dict[str, Any] | None], Callable[..., Any]]:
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


@dataclass(frozen=True)
class AppContext:
    """Shared dependencies passed into HTTP route builders."""

    settings: Settings
    memory: MemoryStoreProtocol
    assets: AssetStoreProtocol
    auth_store: AuthStoreProtocol
    backend_name: str
    rate_limiters: dict[str, Any]
    read_session: Callable[[Request], dict[str, Any] | None]
    set_session_cookie: Callable[..., Any]
    secure_cookies: bool
    no_store: dict[str, str]

    def check_csrf(self, sess: dict[str, Any], form: dict[str, Any]) -> bool:
        csrf = str(form.get("csrf") or "")
        return bool(csrf) and hmac.compare_digest(csrf, str(sess.get("csrf") or ""))

    def google_callback_uri(self) -> str:
        return f"{self.settings.public_url}/oauth/google/callback"

    def render_login_with_csrf(
        self,
        *,
        next_path: str,
        error: str = "",
        status_code: int = 200,
    ) -> HTMLResponse:
        csrf_nonce, csrf_cookie = issue_login_csrf(self.settings.signing_secret)
        resp = HTMLResponse(
            render_login_page(
                next_path=next_path,
                google_enabled=self.settings.google_oidc_configured,
                local_enabled=True,
                error=error,
                csrf=csrf_nonce,
            ),
            status_code=status_code,
            headers=self.no_store,
        )
        resp.set_cookie(
            LOGIN_CSRF_COOKIE_NAME,
            csrf_cookie,
            max_age=1800,
            httponly=True,
            secure=self.secure_cookies,
            samesite="lax",
            path="/login",
        )
        return resp

    def validate_authorize_params(self, params: dict[str, str]) -> tuple[dict[str, Any] | None, str]:
        if params.get("response_type") != "code":
            return None, "Only response_type=code is supported."
        client_id = (params.get("client_id") or "").strip()
        client = self.auth_store.get_oauth_client(client_id)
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
            scopes = parse_oauth_scopes(params.get("scope"))
        except ValueError as exc:
            return None, str(exc)
        resource = (params.get("resource") or "").strip()
        if resource:
            norm_res = resource.rstrip("/")
            pub_base = self.settings.public_url.rstrip("/")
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


def build_app_context(
    *,
    settings: Settings,
    memory: MemoryStoreProtocol,
    assets: AssetStoreProtocol,
    auth_store: AuthStoreProtocol,
    backend_name: str,
) -> AppContext:
    read_session, set_session_cookie = build_session_helpers(settings, auth_store)
    return AppContext(
        settings=settings,
        memory=memory,
        assets=assets,
        auth_store=auth_store,
        backend_name=backend_name,
        rate_limiters=build_rate_limiters(),
        read_session=read_session,
        set_session_cookie=set_session_cookie,
        secure_cookies=settings.public_url.startswith("https://"),
        no_store=dict(NO_STORE_HEADERS),
    )
