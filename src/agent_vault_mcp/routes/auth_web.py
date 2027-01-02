"""Web login, Google OIDC, pairing, and device console routes."""

from __future__ import annotations

import hmac
import logging
import secrets
import urllib.parse
from typing import Any

import anyio
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

from ..audit_log import audit_event
from ..auth import normalize_scopes
from ..http_security import (
    DEVICES_STATUS_MESSAGES,
    LOGIN_CSRF_COOKIE_NAME,
    PayloadTooLargeError,
    check_rate_limit,
    client_ip,
    parse_request_params,
    read_json_bounded,
    verify_login_csrf,
)
from ..oauth import (
    OIDC_STATE_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    GoogleOIDCClient,
    is_google_email_allowed,
    sanitize_next_path,
    sign_oidc_state,
    verify_oidc_state,
)
from ..ui_templates import render_devices_page, render_status_page
from .deps import AppContext, check_login_credentials, parse_pagination

logger = logging.getLogger("agent_vault_mcp.server")


def build_pair_route(ctx: AppContext) -> Route:
    async def pair_device(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["pair_ip"],
                ip,
                event="auth.pair_rate_limited",
                ip=ip,
            )
        ) is not None:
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
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["pair_code"],
                code.strip().upper(),
                event="auth.pair_rate_limited",
                ip=ip,
            )
        ) is not None:
            return limited
        raw_label = body.get("label")
        label = raw_label.strip() if isinstance(raw_label, str) and raw_label.strip() else None
        try:
            issued = await anyio.to_thread.run_sync(
                lambda: ctx.auth_store.redeem_pairing_code(code, label=label)
            )
        except ValueError as exc:
            audit_event("auth.pair_failed", outcome="denied", ip=ip)
            return JSONResponse({"error": "forbidden", "detail": str(exc)}, status_code=403)
        audit_event("auth.pair_succeeded", actor=str(issued.get("principal_slug") or ""), ip=ip)
        return JSONResponse(issued, status_code=201, headers=ctx.no_store)

    return Route("/auth/pair", pair_device, methods=["POST"])


def build_auth_web_routes(ctx: AppContext) -> list[Route]:
    async def google_start(request: Request) -> Any:
        ip = client_ip(request, ctx.settings.trusted_proxies)
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["google_oauth_ip"],
                ip,
                event="auth.google_rate_limited",
                ip=ip,
            )
        ) is not None:
            return limited
        if not ctx.settings.google_oidc_configured:
            return HTMLResponse(
                render_status_page(
                    "Google Sign-In Unavailable",
                    "Google OIDC is not configured on this server.",
                    is_error=True,
                ),
                status_code=503,
            )
        next_path = sanitize_next_path(request.query_params.get("next"), "/devices")
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        state_cookie = sign_oidc_state(
            {"state": state, "nonce": nonce, "next": next_path},
            ctx.settings.signing_secret,
            ttl_seconds=600,
        )
        auth_url = GoogleOIDCClient.build_authorize_url(
            ctx.settings,
            redirect_uri=ctx.google_callback_uri(),
            state=state,
            nonce=nonce,
        )
        resp = RedirectResponse(auth_url, status_code=302, headers=ctx.no_store)
        resp.set_cookie(
            OIDC_STATE_COOKIE_NAME,
            state_cookie,
            max_age=600,
            httponly=True,
            secure=ctx.secure_cookies,
            samesite="lax",
            path="/oauth/google",
        )
        return resp

    async def google_callback(request: Request) -> Any:
        ip = client_ip(request, ctx.settings.trusted_proxies)
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["google_oauth_ip"],
                ip,
                event="auth.google_rate_limited",
                ip=ip,
            )
        ) is not None:
            return limited
        if not ctx.settings.google_oidc_configured:
            return HTMLResponse(
                render_status_page(
                    "Google Sign-In Unavailable",
                    "Google OIDC is not configured.",
                    is_error=True,
                ),
                status_code=503,
            )
        raw_state_cookie = request.cookies.get(OIDC_STATE_COOKIE_NAME, "")
        try:
            saved = verify_oidc_state(raw_state_cookie, ctx.settings.signing_secret)
        except ValueError:
            return HTMLResponse(
                render_status_page(
                    "Sign-in Failed",
                    "Missing or expired OIDC state cookie.",
                    is_error=True,
                ),
                status_code=400,
            )
        err = request.query_params.get("error")
        if err:
            return HTMLResponse(
                render_status_page(
                    "Sign-in Denied",
                    f"Google sign-in returned: {err}",
                    is_error=True,
                ),
                status_code=403,
            )
        got_state = request.query_params.get("state", "")
        code = request.query_params.get("code", "")
        if not code or not hmac.compare_digest(got_state, str(saved.get("state") or "")):
            return HTMLResponse(
                render_status_page(
                    "Sign-in Failed",
                    "Invalid OAuth state or missing code.",
                    is_error=True,
                ),
                status_code=400,
            )
        expected_nonce = str(saved.get("nonce") or "")
        try:
            userinfo = await anyio.to_thread.run_sync(
                lambda: GoogleOIDCClient.exchange_code_and_fetch_userinfo(
                    ctx.settings,
                    code=code,
                    redirect_uri=ctx.google_callback_uri(),
                    expected_nonce=expected_nonce,
                )
            )
        except PermissionError as exc:
            audit_event("auth.google_denied", outcome="denied", ip=client_ip(request))
            return HTMLResponse(render_status_page("Access Denied", str(exc), is_error=True), status_code=403)
        except Exception as exc:
            logger.warning("Google OIDC callback failed: %s", exc)
            return HTMLResponse(
                render_status_page(
                    "Sign-in Failed",
                    "Could not verify your Google account.",
                    is_error=True,
                ),
                status_code=502,
            )
        email = str(userinfo["email"]).lower()
        hosted_domain = str(userinfo.get("hd") or "")
        effective_allowed = set(ctx.settings.google_allowed_emails) | set(ctx.settings.google_admin_emails)
        if not is_google_email_allowed(
            email,
            effective_allowed,
            ctx.settings.google_allowed_domains,
            hosted_domain=hosted_domain or None,
        ):
            audit_event(
                "auth.google_denied",
                outcome="denied",
                ip=client_ip(request),
                detail={"reason": "allowlist"},
            )
            return HTMLResponse(
                render_status_page(
                    "Access Denied",
                    "This Google account is not authorized to access this Agent Vault instance.",
                    is_error=True,
                ),
                status_code=403,
            )
        role = "admin" if email in ctx.settings.google_admin_emails else "agent"
        try:
            principal = await anyio.to_thread.run_sync(
                lambda: ctx.auth_store.upsert_oidc_principal(
                    "google",
                    subject=str(userinfo["sub"]),
                    email=email,
                    display_name=str(userinfo["name"]),
                    auto_provision=ctx.settings.google_auto_provision,
                    default_role=role,
                    sync_admin_role=True,
                )
            )
        except PermissionError as exc:
            audit_event(
                "auth.google_denied",
                outcome="denied",
                ip=client_ip(request),
                detail={"reason": "link_conflict"},
            )
            return HTMLResponse(render_status_page("Access Denied", str(exc), is_error=True), status_code=403)
        audit_event(
            "auth.login_succeeded",
            actor=str(principal["slug"]),
            ip=client_ip(request),
            detail={"method": "google"},
        )
        next_path = sanitize_next_path(str(saved.get("next") or ""), "/devices")
        resp = RedirectResponse(next_path, status_code=302, headers=ctx.no_store)
        resp.delete_cookie(OIDC_STATE_COOKIE_NAME, path="/oauth/google")
        return ctx.set_session_cookie(resp, principal, auth_method="google")

    async def login_get(request: Request) -> Any:
        next_path = sanitize_next_path(request.query_params.get("next"), "/devices")
        sess = await anyio.to_thread.run_sync(ctx.read_session, request)
        if sess is not None:
            return RedirectResponse(next_path, status_code=302)
        return ctx.render_login_with_csrf(next_path=next_path)

    async def login_post(request: Request) -> Any:
        ip = client_ip(request)
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["login_ip"],
                ip,
                event="auth.login_rate_limited",
                ip=ip,
            )
        ) is not None:
            return limited
        form = await parse_request_params(request)
        next_path = sanitize_next_path(str(form.get("next") or ""), "/devices")
        csrf = str(form.get("csrf") or "")
        if not verify_login_csrf(request, csrf, ctx.settings.signing_secret):
            audit_event("auth.login_csrf_failed", outcome="denied", ip=ip)
            return HTMLResponse(
                render_status_page("Forbidden", "Invalid or missing CSRF token.", is_error=True),
                status_code=403,
                headers=ctx.no_store,
            )
        username = str(form.get("username") or "").strip().lower()
        password = str(form.get("password") or "")
        if username:
            if (
                limited := check_rate_limit(
                    ctx.rate_limiters["login_user"],
                    f"{ip}:{username}",
                    event="auth.login_rate_limited",
                    ip=ip,
                )
            ) is not None:
                return limited
        principal = await anyio.to_thread.run_sync(
            check_login_credentials,
            ctx.settings,
            ctx.auth_store,
            username,
            password,
        )
        if principal is None:
            audit_event("auth.login_failed", outcome="denied", actor=username or None, ip=ip)
            return ctx.render_login_with_csrf(
                next_path=next_path,
                error="Invalid username or password.",
                status_code=401,
            )
        audit_event("auth.login_succeeded", actor=str(principal["slug"]), ip=ip, detail={"method": "password"})
        resp = RedirectResponse(next_path, status_code=302, headers=ctx.no_store)
        resp.delete_cookie(LOGIN_CSRF_COOKIE_NAME, path="/login")
        return ctx.set_session_cookie(resp, principal, auth_method="password")

    async def logout_post(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(ctx.read_session, request)
        form = await parse_request_params(request)
        if sess is not None:
            if not ctx.check_csrf(sess, form):
                return HTMLResponse(
                    render_status_page("Forbidden", "Invalid CSRF token.", is_error=True),
                    status_code=403,
                    headers=ctx.no_store,
                )
            await anyio.to_thread.run_sync(ctx.auth_store.bump_session_version, str(sess["principal_id"]))
            audit_event("auth.logout", actor=str(sess.get("principal_slug") or ""), ip=client_ip(request))
        resp = RedirectResponse("/login", status_code=302, headers=ctx.no_store)
        resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
        return resp

    async def devices_get(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(ctx.read_session, request)
        if sess is None:
            return RedirectResponse(
                f"/login?{urllib.parse.urlencode({'next': '/devices'})}",
                status_code=302,
                headers=ctx.no_store,
            )
        is_admin = sess.get("role") == "admin"
        target_principal = None if is_admin else str(sess["principal_id"])
        limit, offset = parse_pagination(request, default_limit=50, max_limit=100)
        tokens = await anyio.to_thread.run_sync(
            lambda: ctx.auth_store.list_tokens(
                principal_slug_or_id=target_principal,
                include_revoked=False,
                include_expired=False,
                limit=limit,
                offset=offset,
            )
        )
        refresh = await anyio.to_thread.run_sync(
            lambda: ctx.auth_store.list_refresh_tokens(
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
            headers=ctx.no_store,
        )

    async def devices_token_post(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(ctx.read_session, request)
        if sess is None:
            return HTMLResponse(
                render_status_page("Session Expired", "Please sign in again.", is_error=True),
                status_code=401,
                headers=ctx.no_store,
            )
        form = await parse_request_params(request)
        if not ctx.check_csrf(sess, form):
            return HTMLResponse(
                render_status_page("Forbidden", "Invalid CSRF token.", is_error=True),
                status_code=403,
                headers=ctx.no_store,
            )
        is_admin = sess.get("role") == "admin"
        target_principal = None if is_admin else str(sess["principal_id"])
        label = str(form.get("label") or "").strip()
        raw_scopes = str(form.get("scopes") or "read write")
        raw_days = str(form.get("expires_days") or "").strip()

        async def _render_err(msg: str) -> HTMLResponse:
            tokens = await anyio.to_thread.run_sync(
                lambda: ctx.auth_store.list_tokens(
                    principal_slug_or_id=target_principal,
                    include_revoked=False,
                    include_expired=False,
                )
            )
            refresh = await anyio.to_thread.run_sync(
                lambda: ctx.auth_store.list_refresh_tokens(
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
                headers=ctx.no_store,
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
                render_status_page(
                    "Forbidden",
                    "Only admins can create admin-scoped tokens.",
                    is_error=True,
                ),
                status_code=403,
                headers=ctx.no_store,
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
            lambda: ctx.auth_store.create_token(
                str(sess["principal_id"]),
                label,
                scopes=sorted(scopes_set),
                ttl_seconds=ttl_seconds,
            )
        )
        tokens = await anyio.to_thread.run_sync(
            lambda: ctx.auth_store.list_tokens(
                principal_slug_or_id=target_principal,
                include_revoked=False,
                include_expired=False,
            )
        )
        refresh = await anyio.to_thread.run_sync(
            lambda: ctx.auth_store.list_refresh_tokens(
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
            headers=ctx.no_store,
        )

    async def devices_revoke_post(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(ctx.read_session, request)
        if sess is None:
            return HTMLResponse(
                render_status_page("Session Expired", "Please sign in again.", is_error=True),
                status_code=401,
            )
        form = await parse_request_params(request)
        if not ctx.check_csrf(sess, form):
            return HTMLResponse(
                render_status_page("Forbidden", "Invalid CSRF token.", is_error=True),
                status_code=403,
            )
        kind = str(form.get("kind") or "")
        tid = str(form.get("id") or "").strip()
        is_admin = sess.get("role") == "admin"
        if kind == "access":
            try:
                await anyio.to_thread.run_sync(
                    lambda: ctx.auth_store.revoke_token(
                        tid,
                        principal_id=None if is_admin else str(sess["principal_id"]),
                    )
                )
            except KeyError:
                pass
            except PermissionError:
                return HTMLResponse(
                    render_status_page("Forbidden", "Cannot revoke another user's token.", is_error=True),
                    status_code=403,
                )
            except ValueError as exc:
                return HTMLResponse(
                    render_status_page("Invalid Request", str(exc), is_error=True),
                    status_code=400,
                )
        elif kind == "refresh":
            ok = await anyio.to_thread.run_sync(
                lambda: ctx.auth_store.revoke_refresh_token(
                    tid,
                    principal_id=None if is_admin else str(sess["principal_id"]),
                )
            )
            if not ok and not is_admin:
                return HTMLResponse(
                    render_status_page("Forbidden", "Cannot revoke another user's session.", is_error=True),
                    status_code=403,
                )
        return RedirectResponse("/devices?msg=revoked", status_code=302, headers=ctx.no_store)

    return [
        Route("/oauth/google/start", google_start, methods=["GET"]),
        Route("/oauth/google/callback", google_callback, methods=["GET"]),
        Route("/login", login_get, methods=["GET"]),
        Route("/login", login_post, methods=["POST"]),
        Route("/logout", logout_post, methods=["POST"]),
        Route("/devices", devices_get, methods=["GET"]),
        Route("/devices/token", devices_token_post, methods=["POST"]),
        Route("/devices/revoke", devices_revoke_post, methods=["POST"]),
    ]
