"""OAuth 2.1 (PKCE + DCR), Device Flow (RFC 8628), Google OIDC, and HTML UI helpers (stdlib only)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .auth import TOKEN_SCOPES
from .config import Settings

SESSION_COOKIE_NAME = "avm_session"
OIDC_STATE_COOKIE_NAME = "avm_oidc_state"
DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9._-]+")


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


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


def hash_password(password: str) -> str:
    """Hash a plaintext password using stdlib scrypt."""
    if not password:
        raise ValueError("Password must not be empty")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${_b64u_encode(salt)}${_b64u_encode(dk)}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    try:
        salt = _b64u_decode(parts[1])
        expected = _b64u_decode(parts[2])
    except Exception:
        return False
    try:
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(expected)
        )
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)


def sign_payload(payload: dict[str, Any], secret: str, ttl_seconds: int) -> str:
    """Serialize, add expiration, and HMAC-SHA256 sign a JSON payload."""
    body = {**payload, "exp": int(time.time()) + max(1, int(ttl_seconds))}
    encoded = _b64u_encode(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64u_encode(sig)}"


def verify_signed_payload(token: str, secret: str) -> dict[str, Any]:
    """Verify signature and expiration of a token created by sign_payload."""
    parts = (token or "").strip().split(".")
    if len(parts) != 2:
        raise ValueError("Malformed signed payload")
    encoded, sig_b64 = parts
    expected = hmac.new(secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(sig_b64, _b64u_encode(expected)):
        raise ValueError("Invalid signed payload signature")
    try:
        data = json.loads(_b64u_decode(encoded).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Corrupted signed payload") from exc
    if not isinstance(data, dict):
        raise ValueError("Signed payload must be a JSON object")
    exp = int(data.get("exp") or 0)
    if exp <= int(time.time()):
        raise ValueError("Signed payload expired")
    return data


def is_google_email_allowed(
    email: str,
    allowed_emails: set[str],
    allowed_domains: set[str],
) -> bool:
    """Check whether a verified Google email is permitted (fail-closed if allowlists are empty)."""
    norm_email = (email or "").strip().lower()
    if not norm_email or "@" not in norm_email:
        return False
    emails = {e.strip().lower() for e in allowed_emails if e and e.strip()}
    domains = {d.strip().lower().lstrip("@") for d in allowed_domains if d and d.strip()}
    if not emails and not domains:
        return False
    if "*" in emails or norm_email in emails:
        return True
    domain = norm_email.rsplit("@", 1)[1]
    return domain in domains


def derive_slug_from_email(email: str) -> str:
    """Derive a clean lowercase principal slug from an email local part."""
    local = (email or "").strip().lower().split("@", 1)[0]
    cleaned = _SAFE_SLUG_RE.sub("-", local).strip("._-")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = f"user-{cleaned}".strip("._-")
    return cleaned[:48] or "user"


class GoogleOIDCClient:
    """Minimal stdlib OAuth2/OIDC client for Google sign-in."""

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
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        form = urllib.parse.urlencode(
            {
                "code": code,
                "client_id": settings.google_client_id,
                "client_secret": settings.google_client_secret,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            }
        ).encode("utf-8")
        token_req = urllib.request.Request(
            settings.google_token_endpoint,
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(token_req, timeout=timeout) as resp:
                token_data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"Google token exchange failed (HTTP {exc.code}): {detail}") from exc

        access_token = str(token_data.get("access_token") or "").strip()
        if not access_token:
            raise RuntimeError("Google token response did not include access_token")

        ui_req = urllib.request.Request(
            settings.google_userinfo_endpoint,
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(ui_req, timeout=timeout) as resp:
                userinfo = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"Google userinfo fetch failed (HTTP {exc.code}): {detail}") from exc

        if not isinstance(userinfo, dict):
            raise RuntimeError("Invalid Google userinfo payload")
        sub = str(userinfo.get("sub") or "").strip()
        email = str(userinfo.get("email") or "").strip().lower()
        if not sub or not email:
            raise RuntimeError("Google userinfo missing required 'sub' or 'email'")
        if userinfo.get("email_verified") is not True:
            raise PermissionError("Google account email is not verified")
        return {
            "sub": sub,
            "email": email,
            "name": str(userinfo.get("name") or email.split("@", 1)[0]).strip(),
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


# ---------------------------------------------------------------------------
# Minimal, dependency-free server-side HTML templates
# ---------------------------------------------------------------------------

_BASE_CSS = """
:root {
  color-scheme: light dark;
  --bg: #f6f7f9; --card: #ffffff; --fg: #111827; --muted: #6b7280;
  --border: #e5e7eb; --accent: #2563eb; --accent-fg: #ffffff;
  --danger: #dc2626; --ok: #059669;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1115; --card: #171a21; --fg: #f3f4f6; --muted: #9ca3af;
    --border: #2a2f3a; --accent: #3b82f6; --accent-fg: #ffffff;
    --danger: #ef4444; --ok: #10b981;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px; background: var(--bg); color: var(--fg);
  font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  display: flex; align-items: center; justify-content: center; min-height: 100vh;
}
.card {
  width: 100%; max-width: 460px; background: var(--card);
  border: 1px solid var(--border); border-radius: 14px; padding: 28px;
  box-shadow: 0 8px 30px rgba(0,0,0,.08);
}
.card.wide { max-width: 780px; }
h1 { margin: 0 0 8px; font-size: 1.25rem; }
p { margin: 0 0 16px; color: var(--muted); font-size: 0.94rem; line-height: 1.45; }
.brand { font-weight: 700; font-size: 0.85rem; letter-spacing: .04em; text-transform: uppercase; color: var(--accent); margin-bottom: 10px; }
label { display: block; font-size: 0.85rem; font-weight: 600; margin: 12px 0 6px; }
input[type=text], input[type=password], select {
  width: 100%; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border);
  background: transparent; color: var(--fg); font-size: 0.95rem;
}
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  width: 100%; padding: 10px 16px; border-radius: 8px; border: 1px solid transparent;
  font-weight: 600; font-size: 0.95rem; cursor: pointer; text-decoration: none;
  background: var(--accent); color: var(--accent-fg); margin-top: 12px;
}
.btn.secondary { background: transparent; color: var(--fg); border-color: var(--border); }
.btn.danger { background: var(--danger); color: #fff; }
.btn.inline { width: auto; padding: 6px 12px; font-size: 0.82rem; margin: 0; }
.row { display: flex; gap: 10px; }
.alert { padding: 10px 12px; border-radius: 8px; font-size: 0.88rem; margin-bottom: 14px; border: 1px solid var(--danger); color: var(--danger); }
.ok { border-color: var(--ok); color: var(--ok); }
.pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.78rem; border: 1px solid var(--border); margin-right: 4px; }
.divider { text-align: center; color: var(--muted); font-size: 0.8rem; margin: 16px 0 8px; }
table { width: 100%; border-collapse: collapse; margin-top: 14px; font-size: 0.88rem; }
th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--border); vertical-align: middle; }
th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
.meta { font-size: 0.82rem; color: var(--muted); }
.header-bar { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 12px; }
"""


def _esc(val: Any) -> str:
    return html.escape(str(val or ""), quote=True)


def _page_shell(title: str, body_html: str, *, wide: bool = False) -> str:
    cls = "card wide" if wide else "card"
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{_esc(title)} — Agent Vault</title><style>{_BASE_CSS}</style></head>"
        f"<body><main class='{cls}'><div class='brand'>Agent Vault</div>{body_html}</main></body></html>"
    )


def render_login_page(
    *,
    next_path: str,
    google_enabled: bool,
    local_enabled: bool,
    error: str = "",
) -> str:
    parts = ["<h1>Sign in</h1>", "<p>Authenticate to authorize MCP clients or manage your connected devices.</p>"]
    if error:
        parts.append(f"<div class='alert'>{_esc(error)}</div>")
    if google_enabled:
        href = f"/oauth/google/start?{urllib.parse.urlencode({'next': next_path})}"
        parts.append(f"<a class='btn' href='{_esc(href)}'>Continue with Google</a>")
    if google_enabled and local_enabled:
        parts.append("<div class='divider'>or sign in with local credentials</div>")
    if local_enabled:
        parts.append(
            "<form method='post' action='/login'>"
            f"<input type='hidden' name='next' value='{_esc(next_path)}'>"
            "<label for='username'>Username</label>"
            "<input id='username' name='username' type='text' autocomplete='username' required>"
            "<label for='password'>Password</label>"
            "<input id='password' name='password' type='password' autocomplete='current-password' required>"
            "<button class='btn secondary' type='submit'>Sign in</button></form>"
        )
    if not google_enabled and not local_enabled:
        parts.append(
            "<div class='alert'>No interactive sign-in provider is configured. Set "
            "AGENT_VAULT_GOOGLE_CLIENT_ID / AGENT_VAULT_GOOGLE_CLIENT_SECRET (plus allowlist) "
            "or AGENT_VAULT_ADMIN_PASSWORD on the server.</div>"
        )
    return _page_shell("Sign in", "".join(parts))


def render_consent_page(
    *,
    principal_label: str,
    client_name: str,
    scopes: list[str],
    hidden_fields: dict[str, str],
) -> str:
    pills = "".join(f"<span class='pill'>{_esc(s)}</span>" for s in scopes)
    inputs = "".join(
        f"<input type='hidden' name='{_esc(k)}' value='{_esc(v)}'>"
        for k, v in hidden_fields.items()
    )
    body = (
        f"<h1>Authorize {_esc(client_name)}</h1>"
        f"<p>Signed in as <strong>{_esc(principal_label)}</strong>.</p>"
        f"<p>Requested access scopes: {pills}</p>"
        "<form method='post' action='/oauth/authorize'>"
        f"{inputs}"
        "<div class='row'>"
        "<button class='btn secondary' type='submit' name='decision' value='deny'>Deny</button>"
        "<button class='btn' type='submit' name='decision' value='approve'>Approve</button>"
        "</div></form>"
    )
    return _page_shell("Authorize client", body)


def render_device_page(
    *,
    principal_label: str,
    csrf: str,
    user_code: str = "",
    device_info: dict[str, Any] | None = None,
    error: str = "",
    message: str = "",
) -> str:
    parts = ["<h1>Connect a device</h1>", f"<p>Signed in as <strong>{_esc(principal_label)}</strong>.</p>"]
    if error:
        parts.append(f"<div class='alert'>{_esc(error)}</div>")
    if message:
        parts.append(f"<div class='alert ok'>{_esc(message)}</div>")
    if device_info:
        pills = "".join(f"<span class='pill'>{_esc(s)}</span>" for s in device_info.get("scopes", []))
        parts.append(
            f"<p>Client <strong>{_esc(device_info['client_name'])}</strong> with code "
            f"<strong>{_esc(user_code)}</strong> requests scopes: {pills}</p>"
            "<form method='post' action='/device'>"
            f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
            f"<input type='hidden' name='user_code' value='{_esc(user_code)}'>"
            "<div class='row'>"
            "<button class='btn secondary' type='submit' name='decision' value='deny'>Deny</button>"
            "<button class='btn' type='submit' name='decision' value='approve'>Approve</button>"
            "</div></form>"
        )
    else:
        parts.append(
            "<form method='get' action='/device'>"
            "<label for='user_code'>Device code</label>"
            f"<input id='user_code' name='user_code' type='text' placeholder='ABCD-EFGH' value='{_esc(user_code)}' required>"
            "<button class='btn' type='submit'>Continue</button></form>"
        )
    return _page_shell("Connect device", "".join(parts))


def render_devices_page(
    *,
    principal_label: str,
    csrf: str,
    tokens: list[dict[str, Any]],
    refresh_tokens: list[dict[str, Any]],
    is_admin: bool = False,
    created_token: dict[str, Any] | None = None,
    error: str = "",
    message: str = "",
) -> str:
    parts = [
        "<div class='header-bar'><div><h1>Connected devices</h1>"
        f"<p style='margin:0'>Signed in as <strong>{_esc(principal_label)}</strong></p></div>"
        "<form method='post' action='/logout'>"
        f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
        "<button class='btn secondary inline' type='submit'>Sign out</button></form></div>"
    ]
    if error:
        parts.append(f"<div class='alert'>{_esc(error)}</div>")
    if message:
        parts.append(f"<div class='alert ok'>{_esc(message)}</div>")
    if created_token:
        tok_plain = str(created_token.get("token") or "")
        tok_label = str(created_token.get("label") or "")
        tok_scopes = "".join(f"<span class='pill'>{_esc(s)}</span>" for s in created_token.get("scopes", []))
        parts.append(
            "<div class='alert ok'>"
            f"<div><strong>API Token created:</strong> {_esc(tok_label)} {tok_scopes}</div>"
            "<div style='margin:8px 0'><code id='new-api-token' style='word-break:break-all'>"
            f"{_esc(tok_plain)}</code></div>"
            f"<input type='text' readonly value='{_esc(tok_plain)}' onclick='this.select()' aria-label='New API token'>"
            "<div class='meta' style='margin-top:6px'>Copy this token now — it will not be shown again.</div>"
            "</div>"
        )

    admin_opt = (
        "<option value='read write admin'>Admin (Read, Write &amp; Admin)</option>"
        if is_admin
        else ""
    )
    parts.append(
        "<h2 style='margin-top:18px'>Create API Token</h2>"
        "<p class='meta'>For CLI tools, IDE addons, or automation clients that accept a Bearer token instead of OAuth.</p>"
        "<form method='post' action='/devices/token'>"
        f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
        "<label for='tok-label'>Device / client label</label>"
        "<input id='tok-label' name='label' type='text' maxlength='100' placeholder='e.g. Laptop CLI, IDE Addon, Automation' required>"
        "<div class='row'>"
        "<div style='flex:1'><label for='tok-scopes'>Scopes</label>"
        "<select id='tok-scopes' name='scopes'>"
        "<option value='read write' selected>Read &amp; Write</option>"
        "<option value='read'>Read only</option>"
        f"{admin_opt}"
        "</select></div>"
        "<div style='flex:1'><label for='tok-expires'>Expiration</label>"
        "<select id='tok-expires' name='expires_days'>"
        "<option value=''>Never expires</option>"
        "<option value='30'>30 days</option>"
        "<option value='90'>90 days</option>"
        "<option value='365'>1 year</option>"
        "</select></div>"
        "</div>"
        "<button class='btn' type='submit'>Create token</button>"
        "</form>"
    )

    parts.append("<h2 style='margin-top:24px'>Access Tokens</h2>")
    if not tokens:
        parts.append("<p class='meta'>No active access tokens.</p>")
    else:
        rows = []
        for t in tokens:
            scopes = "".join(f"<span class='pill'>{_esc(s)}</span>" for s in t.get("scopes", []))
            status = "Revoked" if t.get("revoked_at") else "Active"
            btn = (
                ""
                if t.get("revoked_at")
                else (
                    "<form method='post' action='/devices/revoke'>"
                    f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
                    "<input type='hidden' name='kind' value='access'>"
                    f"<input type='hidden' name='id' value='{_esc(t['id'])}'>"
                    "<button class='btn danger inline' type='submit'>Revoke</button></form>"
                )
            )
            rows.append(
                f"<tr><td>{_esc(t['label'])}<div class='meta'>{_esc(t.get('principal_slug'))}</div></td>"
                f"<td>{scopes}</td><td class='meta'>{_esc(t.get('last_used_at') or 'never')}</td>"
                f"<td class='meta'>{_esc(status)}</td><td>{btn}</td></tr>"
            )
        parts.append(
            "<table><thead><tr><th>Device</th><th>Scopes</th><th>Last used</th><th>Status</th><th></th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )

    parts.append("<h2 style='margin-top:24px'>OAuth Refresh Sessions</h2>")
    if not refresh_tokens:
        parts.append("<p class='meta'>No active OAuth refresh sessions.</p>")
    else:
        rows = []
        for rt in refresh_tokens:
            scopes = "".join(f"<span class='pill'>{_esc(s)}</span>" for s in rt.get("scopes", []))
            status = "Revoked" if rt.get("revoked_at") else "Active"
            btn = (
                ""
                if rt.get("revoked_at")
                else (
                    "<form method='post' action='/devices/revoke'>"
                    f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
                    "<input type='hidden' name='kind' value='refresh'>"
                    f"<input type='hidden' name='id' value='{_esc(rt['id'])}'>"
                    "<button class='btn danger inline' type='submit'>Revoke</button></form>"
                )
            )
            rows.append(
                f"<tr><td>{_esc(rt['label'])}<div class='meta'>{_esc(rt.get('principal_slug'))}</div></td>"
                f"<td>{scopes}</td><td class='meta'>{_esc(rt.get('expires_at') or '')}</td>"
                f"<td class='meta'>{_esc(status)}</td><td>{btn}</td></tr>"
            )
        parts.append(
            "<table><thead><tr><th>Client</th><th>Scopes</th><th>Expires</th><th>Status</th><th></th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
    parts.append("<p class='meta' style='margin-top:18px'><a href='/device'>Connect a headless device code</a></p>")
    return _page_shell("Connected devices", "".join(parts), wide=True)


def render_status_page(title: str, message: str, *, is_error: bool = False) -> str:
    cls = "alert" if is_error else "alert ok"
    body = (
        f"<h1>{_esc(title)}</h1>"
        f"<div class='{cls}'>{_esc(message)}</div>"
        "<a class='btn secondary' href='/devices'>Back to Connected Devices</a>"
    )
    return _page_shell(title, body)
