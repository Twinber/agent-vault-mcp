"""OAuth 2.1 (PKCE + DCR), Device Flow (RFC 8628), Google OIDC, and HTML UI helpers."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import threading
import time
import urllib.parse
from typing import Any

import httpx
import jwt

from .auth import TOKEN_SCOPES
from .config import Settings
from .crypto import b64u_encode as _b64u_encode
from .crypto import (
    derive_subkey,
    hash_password,
    sign_payload,
    verify_password,
    verify_signed_payload,
)
from .ui_templates import (
    render_consent_page,
    render_device_page,
    render_devices_page,
    render_login_page,
    render_status_page,
)

__all__ = [
    "DEVICE_GRANT_TYPE",
    "GoogleOIDCClient",
    "OIDC_STATE_COOKIE_NAME",
    "SESSION_COOKIE_NAME",
    "authorization_server_metadata",
    "derive_subkey",
    "hash_password",
    "is_google_email_allowed",
    "protected_resource_metadata",
    "render_consent_page",
    "render_device_page",
    "render_devices_page",
    "render_login_page",
    "render_status_page",
    "sanitize_next_path",
    "sign_oidc_state",
    "sign_payload",
    "sign_session_payload",
    "validate_redirect_uri",
    "verify_oidc_state",
    "verify_password",
    "verify_pkce_s256",
    "verify_session_payload",
    "verify_signed_payload",
]

logger = logging.getLogger("agent_vault_mcp.oauth")

SESSION_COOKIE_NAME = "avm_session"
OIDC_STATE_COOKIE_NAME = "avm_oidc_state"
DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9._-]+")
_GOOGLE_ISSUERS = frozenset({"https://accounts.google.com", "accounts.google.com"})
_ALLOWED_ID_TOKEN_ALGS = ("RS256", "ES256")
_JWKS_CACHE_TTL_SECONDS = 3600.0
_JWKS_LOCK = threading.Lock()
_JWKS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    """Verify an RFC 7636 PKCE S256 verifier against its stored challenge."""
    verifier = (code_verifier or "").strip()
    challenge = (code_challenge or "").strip()
    if not verifier or not challenge or not _PKCE_VERIFIER_RE.match(verifier):
        return False
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    expected = _b64u_encode(digest)
    return hmac.compare_digest(expected, challenge)


def validate_redirect_uri(uri: str) -> str:
    """Allow HTTPS redirect URIs for any host, or HTTP strictly for loopback hosts."""
    clean = (uri or "").strip()
    if not clean:
        raise ValueError("redirect_uri must not be empty")
    parsed = urllib.parse.urlparse(clean)
    if parsed.fragment:
        raise ValueError("redirect_uri must not contain a URL fragment")
    if parsed.username or parsed.password:
        raise ValueError("redirect_uri must not embed credentials")
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Invalid redirect_uri host: {clean!r}")
    if scheme == "https":
        return clean
    if scheme == "http" and host in _LOOPBACK_HOSTS:
        return clean
    raise ValueError(
        f"Unsupported redirect_uri scheme/host ({scheme}://{host}). "
        "Only https:// or loopback http:// (localhost, 127.0.0.1, ::1) are allowed."
    )


def sanitize_next_path(raw: str | None, default: str = "/devices") -> str:
    """Ensure a post-login redirect target is strictly a relative local path."""
    if not raw:
        return default
    candidate = raw.strip()
    if not candidate.startswith("/") or candidate.startswith("//"):
        return default
    if "\\" in candidate or "\r" in candidate or "\n" in candidate:
        return default
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme or parsed.netloc:
        return default
    return candidate


def sign_session_payload(
    payload: dict[str, Any],
    secret: str,
    ttl_seconds: int,
    *,
    session_version: int = 1,
) -> str:
    """Sign an interactive session cookie payload using HKDF 'session' subkey and version claim."""
    session_key = derive_subkey(secret, "session")
    body = {**payload, "sv": int(session_version)}
    return sign_payload(body, session_key, ttl_seconds)


def verify_session_payload(
    token: str,
    secret: str,
    *,
    expected_session_version: int | None = None,
) -> dict[str, Any]:
    """Verify an interactive session cookie payload and optionally enforce session_version (sv)."""
    session_key = derive_subkey(secret, "session")
    data = verify_signed_payload(token, session_key)
    raw_sv = data.get("sv")
    if raw_sv is None:
        raise ValueError("Session payload missing session version (sv)")
    try:
        sv = int(raw_sv)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid session version (sv)") from exc
    if expected_session_version is not None and sv != int(expected_session_version):
        raise ValueError("Session has been revoked (version mismatch)")
    return data


def sign_oidc_state(payload: dict[str, Any], secret: str, ttl_seconds: int = 600) -> str:
    """Sign an OIDC state cookie payload using HKDF 'oidc-state' subkey."""
    return sign_payload(payload, derive_subkey(secret, "oidc-state"), ttl_seconds)


def verify_oidc_state(token: str, secret: str) -> dict[str, Any]:
    """Verify an OIDC state cookie payload using HKDF 'oidc-state' subkey."""
    return verify_signed_payload(token, derive_subkey(secret, "oidc-state"))


def is_google_email_allowed(
    email: str,
    allowed_emails: set[str],
    allowed_domains: set[str],
    *,
    hosted_domain: str | None = None,
) -> bool:
    """Check whether a verified Google account is permitted (fail-closed if allowlists are empty).

    For ``allowed_domains``, requires a matching Google Workspace ``hd`` claim
    equal to both an allowlisted domain and the email's domain (prevents email-suffix bypass).
    """
    norm_email = (email or "").strip().lower()
    if not norm_email or "@" not in norm_email:
        return False
    emails = {e.strip().lower() for e in allowed_emails if e and e.strip()}
    domains = {d.strip().lower().lstrip("@") for d in allowed_domains if d and d.strip()}
    if not emails and not domains:
        return False
    if "*" in emails or norm_email in emails:
        return True
    if not domains:
        return False
    norm_hd = (hosted_domain or "").strip().lower().lstrip("@")
    email_domain = norm_email.rsplit("@", 1)[1]
    return bool(norm_hd and norm_hd in domains and norm_hd == email_domain)


def derive_slug_from_email(email: str) -> str:
    """Derive a clean lowercase principal slug from an email local part."""
    local = (email or "").strip().lower().split("@", 1)[0]
    cleaned = _SAFE_SLUG_RE.sub("-", local).strip("._-")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = f"user-{cleaned}".strip("._-")
    return cleaned[:48] or "user"


def clear_jwks_cache() -> None:
    """Clear the cached Google OIDC JWKS documents."""
    with _JWKS_LOCK:
        _JWKS_CACHE.clear()


_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS = 60.0


def fetch_google_jwks(
    jwks_url: str = "https://www.googleapis.com/oauth2/v3/certs",
    *,
    timeout: float = 10.0,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Fetch and cache Google's OIDC JWKS JSON document with TTL and force-refresh cooldown."""
    now = time.monotonic()
    with _JWKS_LOCK:
        cached = _JWKS_CACHE.get(jwks_url)
        if cached is not None:
            age = now - cached[0]
            if (not force_refresh and age < _JWKS_CACHE_TTL_SECONDS) or (
                force_refresh and age < _JWKS_FORCE_REFRESH_COOLDOWN_SECONDS
            ):
                return cached[1]
    with httpx.Client(timeout=timeout) as client:
        resp = client.get(jwks_url, headers={"Accept": "application/json"})
        resp.raise_for_status()
        doc = resp.json()
    if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
        raise RuntimeError("Invalid JWKS document received from Google")
    with _JWKS_LOCK:
        _JWKS_CACHE[jwks_url] = (time.monotonic(), doc)
    return doc


def _find_jwk_by_kid(jwks: dict[str, Any], kid: str | None) -> dict[str, Any] | None:
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        return None
    for entry in keys:
        if not isinstance(entry, dict):
            continue
        if kid is None or entry.get("kid") == kid:
            return entry
    return None


def verify_google_id_token(
    id_token: str,
    *,
    client_id: str,
    expected_nonce: str | None = None,
    jwks: dict[str, Any] | None = None,
    jwks_url: str = "https://www.googleapis.com/oauth2/v3/certs",
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Cryptographically verify a Google OIDC id_token against JWKS (iss, aud, exp, nonce)."""
    token = (id_token or "").strip()
    if not token:
        raise ValueError("Missing Google id_token")
    if not client_id:
        raise ValueError("Missing google_client_id for id_token verification")

    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise ValueError(f"Malformed Google id_token header: {exc}") from exc

    alg = str(header.get("alg") or "")
    if alg not in _ALLOWED_ID_TOKEN_ALGS:
        raise ValueError(f"Unsupported Google id_token signing algorithm: {alg!r}")
    kid = header.get("kid")
    kid_str = str(kid) if kid is not None else None

    active_jwks = jwks if jwks is not None else fetch_google_jwks(jwks_url, timeout=timeout)
    jwk_entry = _find_jwk_by_kid(active_jwks, kid_str)
    if jwk_entry is None and jwks is None:
        # Handle key rotation by refreshing the cache once on unknown kid.
        active_jwks = fetch_google_jwks(jwks_url, timeout=timeout, force_refresh=True)
        jwk_entry = _find_jwk_by_kid(active_jwks, kid_str)
    if jwk_entry is None:
        raise ValueError(f"No matching JWKS key found for kid={kid_str!r}")

    signing_key = jwt.PyJWK.from_dict(jwk_entry, algorithm=alg).key
    try:
        claims = jwt.decode(
            token,
            key=signing_key,
            algorithms=list(_ALLOWED_ID_TOKEN_ALGS),
            audience=client_id,
            options={"require": ["exp", "iss", "aud", "sub"]},
            leeway=60,
        )
    except jwt.PyJWTError as exc:
        raise ValueError(f"Invalid Google id_token: {exc}") from exc

    iss = str(claims.get("iss") or "")
    if iss not in _GOOGLE_ISSUERS:
        raise ValueError(f"Unexpected Google id_token issuer: {iss!r}")

    if expected_nonce is not None:
        actual_nonce = str(claims.get("nonce") or "")
        if not actual_nonce or not hmac.compare_digest(actual_nonce, str(expected_nonce)):
            raise ValueError("Google id_token nonce mismatch")

    if claims.get("email_verified") is not True:
        raise PermissionError("Google account email is not verified")

    return dict(claims)


class GoogleOIDCClient:
    """OAuth2/OIDC client for Google sign-in with cryptographic ID token verification."""

    @staticmethod
    def build_authorize_url(
        settings: Settings,
        redirect_uri: str,
        state: str,
        nonce: str,
    ) -> str:
        params = {
            "client_id": settings.google_client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "access_type": "online",
            "prompt": "select_account",
        }
        return f"{settings.google_auth_endpoint}?{urllib.parse.urlencode(params)}"

    @staticmethod
    def exchange_code_and_fetch_userinfo(
        settings: Settings,
        code: str,
        redirect_uri: str,
        *,
        expected_nonce: str | None = None,
        jwks: dict[str, Any] | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        with httpx.Client(timeout=timeout) as client:
            try:
                tok_resp = client.post(
                    settings.google_token_endpoint,
                    data={
                        "code": code,
                        "client_id": settings.google_client_id,
                        "client_secret": settings.google_client_secret,
                        "redirect_uri": redirect_uri,
                        "grant_type": "authorization_code",
                    },
                    headers={"Accept": "application/json"},
                )
                tok_resp.raise_for_status()
                token_data = tok_resp.json()
            except httpx.HTTPStatusError as exc:
                detail = exc.response.text[:300]
                raise RuntimeError(
                    f"Google token exchange failed (HTTP {exc.response.status_code}): {detail}"
                ) from exc
            except httpx.HTTPError as exc:
                raise RuntimeError(f"Google token exchange network error: {exc}") from exc

            if not isinstance(token_data, dict):
                raise RuntimeError("Invalid Google token response payload")

            id_token = str(token_data.get("id_token") or "").strip()
            access_token = str(token_data.get("access_token") or "").strip()

            verified_claims: dict[str, Any] | None = None
            if id_token:
                verified_claims = verify_google_id_token(
                    id_token,
                    client_id=settings.google_client_id,
                    expected_nonce=expected_nonce,
                    jwks=jwks,
                    jwks_url=settings.google_jwks_url,
                    timeout=timeout,
                )
            else:
                raise RuntimeError("Google token response did not include id_token")

            userinfo: dict[str, Any] = {}
            if access_token and settings.google_userinfo_endpoint:
                try:
                    ui_resp = client.get(
                        settings.google_userinfo_endpoint,
                        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
                    )
                    ui_resp.raise_for_status()
                    parsed_ui = ui_resp.json()
                    if isinstance(parsed_ui, dict):
                        userinfo = parsed_ui
                except httpx.HTTPError as exc:
                    logger.warning("Google userinfo fetch failed; falling back to verified id_token claims: %s", exc)

        sub = str(verified_claims.get("sub") or "").strip()
        email = str(verified_claims.get("email") or userinfo.get("email") or "").strip().lower()
        if not sub or not email:
            raise RuntimeError("Google id_token missing required 'sub' or 'email'")
        if userinfo.get("sub") and str(userinfo["sub"]).strip() != sub:
            raise PermissionError("Google userinfo subject does not match verified id_token")
        if userinfo.get("email") and str(userinfo["email"]).strip().lower() != email:
            raise PermissionError("Google userinfo email does not match verified id_token")

        hd = str(verified_claims.get("hd") or userinfo.get("hd") or "").strip().lower().lstrip("@")
        name = str(verified_claims.get("name") or userinfo.get("name") or email.split("@", 1)[0]).strip()
        return {
            "sub": sub,
            "email": email,
            "name": name,
            "hd": hd,
            "email_verified": True,
        }


def protected_resource_metadata(public_url: str) -> dict[str, Any]:
    """Build RFC 9728 OAuth Protected Resource Metadata for MCP clients."""
    base = public_url.rstrip("/")
    return {
        "resource": f"{base}/mcp",
        "authorization_servers": [base],
        "scopes_supported": list(TOKEN_SCOPES),
        "bearer_methods_supported": ["header"],
    }


def authorization_server_metadata(public_url: str) -> dict[str, Any]:
    """Build RFC 8414 OAuth Authorization Server Metadata for MCP OAuth 2.1."""
    base = public_url.rstrip("/")
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "registration_endpoint": f"{base}/oauth/register",
        "revocation_endpoint": f"{base}/oauth/revoke",
        "device_authorization_endpoint": f"{base}/oauth/device/code",
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            DEVICE_GRANT_TYPE,
        ],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "scopes_supported": list(TOKEN_SCOPES),
    }
