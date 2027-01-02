"""HTTP security middleware, rate limiting, CSRF, streaming upload bounds, and request helpers."""

from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import re
import secrets
from collections.abc import AsyncGenerator, AsyncIterator, Iterable
from typing import Any
from urllib.parse import parse_qsl

import anyio
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.middleware.gzip import DEFAULT_EXCLUDED_CONTENT_TYPES, GZipMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .audit_log import audit_event, reset_request_id, set_request_id
from .auth import AuthContext, static_token_auth_context
from .crypto import derive_subkey, sign_payload, verify_signed_payload
from .multiuser import reset_active_auth, set_active_auth
from .protocols import AuthStoreProtocol
from .rate_limit import RateLimiter

logger = logging.getLogger(__name__)

LOGIN_CSRF_COOKIE_NAME = "avm_login_csrf"
DEVICES_STATUS_MESSAGES: dict[str, str] = {
    "revoked": "Device revoked.",
    "token_created": "API token created.",
}

_PUBLIC_EXACT_PATHS = frozenset(
    {"/healthz", "/livez", "/auth/pair", "/login", "/logout", "/device", "/devices", "/devices/token", "/devices/revoke"}
)
_PUBLIC_PREFIXES = ("/assets/signed/", "/.well-known/", "/oauth/")
_HTML_SECURITY_PREFIXES = ("/login", "/logout", "/device", "/devices", "/oauth/")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_IPV6_BRACKET_PORT_RE = re.compile(r"^\[([^\]]+)\](?::(?:\*|\d+))?$")
_HOST_PORT_RE = re.compile(r"^([^:]+):(?:\*|\d+)$")

_MULTIPART_FRAMING_OVERHEAD = 256 * 1024
_UPLOAD_CHUNK_SIZE = 65536


class PayloadTooLargeError(Exception):
    """Raised when a streamed HTTP request body or uploaded file exceeds its limit."""


def is_admin_scope_allowed(scopes: Iterable[str], role: str) -> bool:
    """Return True iff the requested scopes are allowed for the given principal role."""
    if "admin" in {str(s).strip().lower() for s in scopes}:
        return (role or "").strip().lower() == "admin"
    return True


def normalize_trusted_hosts(allowed_hosts: list[str]) -> list[str]:
    """Normalize host:port wildcard entries for Starlette TrustedHostMiddleware.

    Converts e.g. ``127.0.0.1:*`` -> ``127.0.0.1``, ``[::1]:*`` -> ``::1``.
    """
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in allowed_hosts:
        item = (raw or "").strip().lower()
        if not item:
            continue
        if item == "*":
            return ["*"]
        m_v6 = _IPV6_BRACKET_PORT_RE.match(item)
        if m_v6:
            host = m_v6.group(1)
        else:
            m_hp = _HOST_PORT_RE.match(item)
            host = m_hp.group(1) if m_hp else item
        # Reject invalid inner wildcards so TrustedHostMiddleware won't raise unexpectedly.
        if "*" in host[1:] or (host.startswith("*") and not host.startswith("*.")):
            logger.warning("Skipping unsupported allowed_host wildcard pattern: %r", raw)
            continue
        if host and host not in seen:
            seen.add(host)
            normalized.append(host)
    return normalized or ["127.0.0.1", "localhost"]


def _parse_trusted_networks(
    trusted_proxies: Iterable[str] | None,
) -> tuple[bool, list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    allow_all = False
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in trusted_proxies or ():
        item = str(raw).strip()
        if not item:
            continue
        if item == "*":
            allow_all = True
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid AGENT_VAULT_TRUSTED_PROXIES entry: %r", item)
    return allow_all, nets


def _is_trusted_ip(
    host: str,
    allow_all: bool,
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if allow_all:
        return True
    if not nets:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def client_ip(request: Request, trusted_proxies: Iterable[str] | None = None) -> str:
    """Extract client IP safely, trusting X-Forwarded-For only from configured trusted proxies."""
    peer = request.client.host if (request.client and request.client.host) else ""
    if not peer:
        return "unknown"
    allow_all, nets = _parse_trusted_networks(trusted_proxies)
    if allow_all or nets:
        if _is_trusted_ip(peer, allow_all, nets):
            xff = request.headers.get("x-forwarded-for", "")
            if xff:
                parts = [p.strip() for p in xff.split(",") if p.strip()]
                for candidate in reversed(parts):
                    if not _is_trusted_ip(candidate, allow_all, nets):
                        return candidate
                if parts:
                    return parts[0]
    return peer


def _scope_client_ip(scope: Scope, trusted_proxies: Iterable[str] | None = None) -> str:
    client = scope.get("client")
    peer = str(client[0]) if (client and len(client) >= 1 and client[0]) else ""
    if not peer:
        return "unknown"
    allow_all, nets = _parse_trusted_networks(trusted_proxies)
    if (allow_all or nets) and _is_trusted_ip(peer, allow_all, nets):
        xff = _header_value(list(scope.get("headers") or []), b"x-forwarded-for")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            for candidate in reversed(parts):
                if not _is_trusted_ip(candidate, allow_all, nets):
                    return candidate
            if parts:
                return parts[0]
    return peer


def _extract_request_id(headers: list[tuple[bytes, bytes]]) -> str:
    for key, val in headers:
        if key.lower() == b"x-request-id":
            candidate = val.decode("latin-1", errors="ignore").strip()
            if _REQUEST_ID_RE.match(candidate):
                return candidate
    return secrets.token_hex(8)


def _header_value(headers: list[tuple[bytes, bytes]], name: bytes) -> str:
    target = name.lower()
    for key, val in headers:
        if key.lower() == target:
            return val.decode("latin-1", errors="ignore")
    return ""


def _set_header(headers: list[tuple[bytes, bytes]], name: bytes, value: bytes) -> None:
    target = name.lower()
    for i, (k, _v) in enumerate(headers):
        if k.lower() == target:
            headers[i] = (name, value)
            return
    headers.append((name, value))


def _has_header(headers: list[tuple[bytes, bytes]], name: bytes) -> bool:
    target = name.lower()
    return any(k.lower() == target for k, _ in headers)


def build_rate_limiters() -> dict[str, RateLimiter]:
    """Create default per-endpoint sliding-window rate limiters."""
    return {
        "login_ip": RateLimiter(max_requests=20, window_seconds=60.0),
        "login_user": RateLimiter(max_requests=10, window_seconds=60.0),
        "pair_ip": RateLimiter(max_requests=20, window_seconds=60.0),
        "pair_code": RateLimiter(max_requests=10, window_seconds=60.0),
        "device_ip": RateLimiter(max_requests=30, window_seconds=60.0),
        "device_code": RateLimiter(max_requests=15, window_seconds=60.0),
        "oauth_token_ip": RateLimiter(max_requests=120, window_seconds=60.0),
        "oauth_register_ip": RateLimiter(max_requests=30, window_seconds=60.0),
        "oauth_device_code_ip": RateLimiter(max_requests=30, window_seconds=60.0),
        "oauth_revoke_ip": RateLimiter(max_requests=60, window_seconds=60.0),
        "google_oauth_ip": RateLimiter(max_requests=30, window_seconds=60.0),
        "asset_upload_ip": RateLimiter(max_requests=60, window_seconds=60.0),
    }


def check_rate_limit(
    limiter: RateLimiter,
    key: str,
    *,
    event: str,
    ip: str,
) -> JSONResponse | None:
    """Return a 429 JSONResponse with Retry-After if rate-limited, else None."""
    allowed, retry_after = limiter.allow(key)
    if allowed:
        return None
    retry = max(1, int(retry_after))
    audit_event(
        event,
        outcome="rate_limited",
        ip=ip,
        detail={"retry_after": retry},
    )
    return JSONResponse(
        {"error": "rate_limited", "error_description": "Too many requests. Please retry later."},
        status_code=429,
        headers={"Retry-After": str(retry), "Cache-Control": "no-store"},
    )


def issue_login_csrf(signing_secret: str) -> tuple[str, str]:
    """Create a signed stateless double-submit CSRF nonce and cookie token for /login."""
    nonce = secrets.token_urlsafe(24)
    key = derive_subkey(signing_secret, "login-csrf")
    cookie_token = sign_payload({"csrf": nonce}, key, ttl_seconds=1800)
    return nonce, cookie_token


def verify_login_csrf(request: Request, form_csrf: str, signing_secret: str) -> bool:
    """Verify the /login CSRF form field matches the signed CSRF cookie."""
    cookie_token = request.cookies.get(LOGIN_CSRF_COOKIE_NAME, "")
    if not cookie_token or not form_csrf:
        return False
    try:
        key = derive_subkey(signing_secret, "login-csrf")
        data = verify_signed_payload(cookie_token, key)
    except ValueError:
        return False
    expected = str(data.get("csrf") or "")
    return bool(expected) and hmac.compare_digest(form_csrf, expected)


async def _read_bytes_bounded(request: Request, max_bytes: int) -> bytes:
    """Read a request body while aborting immediately if bytes exceed max_bytes."""
    raw_len = (request.headers.get("content-length") or "").strip()
    if raw_len:
        try:
            if int(raw_len) > max_bytes:
                raise PayloadTooLargeError(f"Request body exceeds {max_bytes} bytes")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise PayloadTooLargeError(f"Request body exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


async def parse_request_params(request: Request, *, max_bytes: int = 32_768) -> dict[str, Any]:
    """Parse bounded JSON or URL-encoded form parameters (rejects oversized bodies with 413)."""
    ctype = (request.headers.get("content-type") or "").lower()
    raw = await _read_bytes_bounded(request, max_bytes)
    if not raw:
        return {}
    if "application/json" in ctype:
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception as exc:
            logger.debug("Failed to parse JSON body on %s: %s", request.url.path, exc)
            return {}
    if "multipart/form-data" in ctype:
        logger.debug("Rejected multipart body on non-upload route %s", request.url.path)
        return {}
    try:
        pairs = parse_qsl(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
        return dict(pairs)
    except Exception as exc:
        logger.debug("Failed to parse form body on %s: %s", request.url.path, exc)
        return {}


async def read_json_bounded(request: Request, max_bytes: int) -> Any:
    """Read and parse a JSON body while aborting immediately if bytes exceed max_bytes."""
    raw = await _read_bytes_bounded(request, max_bytes)
    return json.loads(raw.decode("utf-8"))


async def _bounded_byte_stream(
    source: AsyncIterator[bytes],
    max_raw_bytes: int,
) -> AsyncGenerator[bytes, None]:
    total = 0
    async for chunk in source:
        total += len(chunk)
        if total > max_raw_bytes:
            raise PayloadTooLargeError(f"Streamed body exceeds {max_raw_bytes} bytes")
        yield chunk


async def read_multipart_upload_streaming(
    request: Request,
    max_upload_bytes: int,
    *,
    framing_overhead: int = _MULTIPART_FRAMING_OVERHEAD,
) -> tuple[str, str | None, bytes]:
    """Stream a multipart file upload and abort with PayloadTooLargeError before buffering unbounded data.

    Returns ``(filename, content_type, data)``.
    Raises ``ValueError`` for missing/empty file or invalid multipart payload.
    Raises ``PayloadTooLargeError`` if raw stream exceeds ``max_upload_bytes + framing_overhead``
    or the uploaded file exceeds ``max_upload_bytes``.
    """
    max_raw = max_upload_bytes + max(1024, framing_overhead)
    parser = MultiPartParser(
        request.headers,
        _bounded_byte_stream(request.stream(), max_raw),
        max_files=5,
        max_fields=20,
    )
    try:
        form = await parser.parse()
    except MultiPartException as exc:
        raise ValueError(f"Invalid multipart upload: {exc}") from exc

    try:
        upload = form.get("file")
        if upload is None or isinstance(upload, str) or not hasattr(upload, "read"):
            raise ValueError("missing multipart field 'file'")
        filename = getattr(upload, "filename", None) or "upload.bin"
        content_type = getattr(upload, "content_type", None)

        buf = bytearray()
        while True:
            chunk = await upload.read(_UPLOAD_CHUNK_SIZE)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_upload_bytes:
                raise PayloadTooLargeError(f"Uploaded file exceeds {max_upload_bytes} bytes")
        if not buf:
            raise ValueError("uploaded file is empty")
        return filename, content_type, bytes(buf)
    finally:
        await form.close()


class BearerAuthMiddleware:
    """Pure ASGI middleware enforcing Bearer/X-API-Key auth and setting request_id."""

    def __init__(
        self,
        app: ASGIApp,
        token: str,
        auth_store: AuthStoreProtocol | None = None,
        public_url: str = "",
        oauth_enabled: bool = True,
    ) -> None:
        self.app = app
        self._token = token
        self._auth_store = auth_store
        self._public_url = public_url.rstrip("/")
        self._oauth_enabled = oauth_enabled

    def _www_auth_header(self) -> str:
        if self._oauth_enabled and self._public_url:
            return f'Bearer resource_metadata="{self._public_url}/.well-known/oauth-protected-resource"'
        return "Bearer"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        req_headers = list(scope.get("headers") or [])
        request_id = _extract_request_id(req_headers)
        rid_tok = set_request_id(request_id)

        state = scope.setdefault("state", {})
        state["request_id"] = request_id

        async def _send_with_rid(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                _set_header(headers, b"x-request-id", request_id.encode("latin-1"))
                message["headers"] = headers
            await send(message)

        try:
            path = scope.get("path", "")
            if path in _PUBLIC_EXACT_PATHS or any(path.startswith(p) for p in _PUBLIC_PREFIXES):
                await self.app(scope, receive, _send_with_rid)
                return

            auth_header = _header_value(req_headers, b"authorization")
            api_key = _header_value(req_headers, b"x-api-key")
            provided = ""
            if auth_header.lower().startswith("bearer "):
                provided = auth_header[7:].strip()
            elif api_key:
                provided = api_key.strip()

            ip = _scope_client_ip(scope)
            if not provided:
                audit_event("auth.unauthorized", outcome="denied", ip=ip, detail={"path": path, "reason": "missing_token"})
                resp = JSONResponse(
                    {"error": "unauthorized", "detail": "Valid Bearer token or X-API-Key required"},
                    status_code=401,
                    headers={"WWW-Authenticate": self._www_auth_header()},
                )
                await resp(scope, receive, _send_with_rid)
                return

            auth_ctx: AuthContext | None = None
            if self._auth_store is not None:
                auth_ctx = await anyio.to_thread.run_sync(self._auth_store.authenticate_token, provided)

            if auth_ctx is None and self._token and hmac.compare_digest(provided, self._token):
                auth_ctx = static_token_auth_context()

            if auth_ctx is None:
                audit_event("auth.unauthorized", outcome="denied", ip=ip, detail={"path": path, "reason": "invalid_token"})
                resp = JSONResponse(
                    {"error": "unauthorized", "detail": "Valid Bearer token or X-API-Key required"},
                    status_code=401,
                    headers={"WWW-Authenticate": self._www_auth_header()},
                )
                await resp(scope, receive, _send_with_rid)
                return

            state["auth"] = auth_ctx
            ctx_tok = set_active_auth(auth_ctx)
            try:
                await self.app(scope, receive, _send_with_rid)
            finally:
                reset_active_auth(ctx_tok)
        finally:
            reset_request_id(rid_tok)


class SecurityHeadersMiddleware:
    """Pure ASGI middleware adding CSP, HSTS (when HTTPS), clickjacking, and referrer headers."""

    def __init__(self, app: ASGIApp, *, enable_hsts: bool = False) -> None:
        self.app = app
        self._enable_hsts = enable_hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        is_html_route = any(path.startswith(p) for p in _HTML_SECURITY_PREFIXES)

        async def _send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                ctype = _header_value(headers, b"content-type").lower()
                if not _has_header(headers, b"x-content-type-options"):
                    headers.append((b"x-content-type-options", b"nosniff"))
                if self._enable_hsts and not _has_header(headers, b"strict-transport-security"):
                    headers.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
                if is_html_route or "text/html" in ctype:
                    if not _has_header(headers, b"x-frame-options"):
                        headers.append((b"x-frame-options", b"DENY"))
                    if not _has_header(headers, b"content-security-policy"):
                        headers.append(
                            (
                                b"content-security-policy",
                                b"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
                            )
                        )
                    if not _has_header(headers, b"referrer-policy"):
                        headers.append((b"referrer-policy", b"no-referrer"))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, _send_with_headers)


class PathAwareTrustedHostMiddleware:
    """Apply TrustedHostMiddleware to all routes except GET /healthz and GET /livez probes."""

    def __init__(self, app: ASGIApp, allowed_hosts: list[str] | None = None) -> None:
        self.app = app
        self._trusted = TrustedHostMiddleware(app, allowed_hosts=allowed_hosts)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] == "http"
            and scope.get("method") == "GET"
            and scope.get("path") in ("/healthz", "/livez")
        ):
            await self.app(scope, receive, send)
            return
        await self._trusted(scope, receive, send)


_AUTH_NO_GZIP_PATHS: frozenset[str] = frozenset(
    {"/login", "/logout", "/device", "/devices", "/devices/token", "/devices/revoke"}
)
_DEFAULT_EXCLUDED_CONTENT_TYPES: tuple[str, ...] = (*DEFAULT_EXCLUDED_CONTENT_TYPES, "text/html")
_MCP_POST_EXCLUDED_CONTENT_TYPES: tuple[str, ...] = tuple(
    ct for ct in DEFAULT_EXCLUDED_CONTENT_TYPES if ct != "text/event-stream"
)


class SelectiveGZipMiddleware:
    """GZip large HTTP responses while skipping signed downloads, auth HTML (BREACH), and GET /mcp SSE.

    Compresses large ``POST /mcp`` responses (including ``text/event-stream`` tool replies such as
    ``memory_graph``) using Starlette's ``Z_SYNC_FLUSH`` streaming gzip responder.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        minimum_size: int = 1024,
        compresslevel: int = 6,
    ) -> None:
        self.app = app
        self._default_gzip = GZipMiddleware(
            app,
            minimum_size=minimum_size,
            compresslevel=compresslevel,
            exclude_content_types=_DEFAULT_EXCLUDED_CONTENT_TYPES,
        )
        self._mcp_gzip = GZipMiddleware(
            app,
            minimum_size=minimum_size,
            compresslevel=compresslevel,
            exclude_content_types=_MCP_POST_EXCLUDED_CONTENT_TYPES,
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        method = str(scope.get("method", "")).upper()
        norm_path = path.rstrip("/") or "/"
        if (
            path.startswith("/assets/signed/")
            or (method == "GET" and norm_path == "/mcp")
            or norm_path in _AUTH_NO_GZIP_PATHS
            or norm_path.startswith("/oauth/")
        ):
            await self.app(scope, receive, send)
            return
        if method == "POST" and norm_path == "/mcp":
            await self._mcp_gzip(scope, receive, send)
            return
        await self._default_gzip(scope, receive, send)
