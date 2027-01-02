"""Minimal, dependency-free server-side HTML templates for interactive auth and devices UI."""

from __future__ import annotations

import html
import urllib.parse
from typing import Any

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
    csrf: str = "",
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
        csrf_input = f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>" if csrf else ""
        parts.append(
            "<form method='post' action='/login'>"
            f"{csrf_input}"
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
    redirect_uri = str(hidden_fields.get("redirect_uri") or "").strip()
    client_id = str(hidden_fields.get("client_id") or "").strip()
    origin_html = ""
    if redirect_uri:
        parsed_cb = urllib.parse.urlsplit(redirect_uri)
        cb_origin = f"{parsed_cb.scheme}://{parsed_cb.netloc}" if parsed_cb.scheme and parsed_cb.netloc else redirect_uri
        origin_html += f"<p class='meta'>Redirecting to: <strong>{_esc(cb_origin)}</strong></p>"
    if client_id:
        origin_html += f"<p class='meta'>Client ID: <code>{_esc(client_id)}</code></p>"
    body = (
        f"<h1>Authorize {_esc(client_name)}</h1>"
        f"<p>Signed in as <strong>{_esc(principal_label)}</strong>.</p>"
        f"{origin_html}"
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
            f"<input type='text' readonly value='{_esc(tok_plain)}' style='user-select:all' aria-label='New API token'>"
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
