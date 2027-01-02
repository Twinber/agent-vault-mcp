"""OAuth 2.1, DCR, PKCE, RFC 8628 Device Flow, and well-known metadata routes."""

from __future__ import annotations

import urllib.parse
from typing import Any

import anyio
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

from ..audit_log import audit_event
from ..http_security import (
    PayloadTooLargeError,
    check_rate_limit,
    client_ip,
    is_admin_scope_allowed,
    parse_request_params,
    read_json_bounded,
)
from ..oauth import (
    DEVICE_GRANT_TYPE,
    authorization_server_metadata,
    protected_resource_metadata,
)
from ..ui_templates import render_consent_page, render_device_page, render_status_page
from .deps import (
    MAX_CLIENT_ID_LEN,
    MAX_CLIENT_NAME_LEN,
    MAX_REGISTER_BODY_BYTES,
    MAX_REGISTER_REDIRECT_URIS,
    AppContext,
    authenticate_oauth_client,
    current_relative_url,
    parse_oauth_scopes,
)


def build_oauth_routes(ctx: AppContext) -> list[Route]:
    async def well_known_protected(_request: Request) -> JSONResponse:
        return JSONResponse(protected_resource_metadata(ctx.settings.public_url))

    async def well_known_auth_server(_request: Request) -> JSONResponse:
        return JSONResponse(authorization_server_metadata(ctx.settings.public_url))

    async def oauth_register(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["oauth_register_ip"],
                ip,
                event="oauth.register_rate_limited",
                ip=ip,
            )
        ) is not None:
            return limited
        try:
            body = await read_json_bounded(request, MAX_REGISTER_BODY_BYTES)
        except PayloadTooLargeError:
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "Registration payload too large."},
                status_code=413,
                headers=ctx.no_store,
            )
        except (ValueError, UnicodeDecodeError):
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "Invalid JSON"},
                status_code=400,
                headers=ctx.no_store,
            )
        if not isinstance(body, dict):
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "JSON object required"},
                status_code=400,
                headers=ctx.no_store,
            )
        raw_name = str(body.get("client_name") or "MCP Client").strip()
        if len(raw_name) > MAX_CLIENT_NAME_LEN:
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "client_name is too long."},
                status_code=400,
                headers=ctx.no_store,
            )
        redirect_uris = body.get("redirect_uris")
        if not isinstance(redirect_uris, list) or len(redirect_uris) > MAX_REGISTER_REDIRECT_URIS:
            return JSONResponse(
                {
                    "error": "invalid_client_metadata",
                    "error_description": f"redirect_uris must be a list of at most {MAX_REGISTER_REDIRECT_URIS} URIs.",
                },
                status_code=400,
                headers=ctx.no_store,
            )
        try:
            client = await anyio.to_thread.run_sync(
                lambda: ctx.auth_store.register_oauth_client(
                    client_name=raw_name,
                    redirect_uris=redirect_uris,
                    grant_types=body.get("grant_types"),
                    token_endpoint_auth_method=str(body.get("token_endpoint_auth_method") or "none"),
                )
            )
        except ValueError as exc:
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": str(exc)},
                status_code=400,
                headers=ctx.no_store,
            )
        audit_event("oauth.client_registered", ip=ip, detail={"client_id": client.get("client_id")})
        return JSONResponse(client, status_code=201, headers=ctx.no_store)

    async def oauth_authorize_get(request: Request) -> Any:
        params = {k: str(v) for k, v in request.query_params.items()}
        parsed, err = await anyio.to_thread.run_sync(ctx.validate_authorize_params, params)
        if parsed is None:
            return HTMLResponse(
                render_status_page("Invalid Authorization Request", err, is_error=True),
                status_code=400,
            )
        sess = await anyio.to_thread.run_sync(ctx.read_session, request)
        if sess is None:
            login_url = f"/login?{urllib.parse.urlencode({'next': current_relative_url(request)})}"
            return RedirectResponse(login_url, status_code=302, headers=ctx.no_store)
        if not is_admin_scope_allowed(parsed["scopes"], str(sess.get("role") or "")):
            audit_event(
                "oauth.authorize_denied",
                outcome="denied",
                actor=str(sess.get("principal_slug") or ""),
                ip=client_ip(request),
                detail={"reason": "invalid_scope", "client_id": parsed["client_id"]},
            )
            return HTMLResponse(
                render_status_page(
                    "Forbidden",
                    "invalid_scope: Only admins can request the 'admin' scope.",
                    is_error=True,
                ),
                status_code=403,
                headers=ctx.no_store,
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
            headers=ctx.no_store,
        )

    async def oauth_authorize_post(request: Request) -> Any:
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
        parsed, err = await anyio.to_thread.run_sync(
            ctx.validate_authorize_params, {k: str(v) for k, v in form.items()}
        )
        if parsed is None:
            return HTMLResponse(
                render_status_page("Invalid Request", err, is_error=True),
                status_code=400,
            )
        redirect_uri = parsed["redirect_uri"]
        state = parsed["state"]
        sep = "&" if "?" in redirect_uri else "?"
        if form.get("decision") != "approve":
            qs = {"error": "access_denied"}
            if state:
                qs["state"] = state
            return RedirectResponse(
                f"{redirect_uri}{sep}{urllib.parse.urlencode(qs)}",
                status_code=302,
                headers=ctx.no_store,
            )
        if not is_admin_scope_allowed(parsed["scopes"], str(sess.get("role") or "")):
            audit_event(
                "oauth.authorize_denied",
                outcome="denied",
                actor=str(sess.get("principal_slug") or ""),
                ip=client_ip(request),
                detail={"reason": "invalid_scope", "client_id": parsed["client_id"]},
            )
            return HTMLResponse(
                render_status_page(
                    "Forbidden",
                    "invalid_scope: Only admins can authorize the 'admin' scope.",
                    is_error=True,
                ),
                status_code=403,
                headers=ctx.no_store,
            )
        code = await anyio.to_thread.run_sync(
            lambda: ctx.auth_store.create_authorization_code(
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
        return RedirectResponse(
            f"{redirect_uri}{sep}{urllib.parse.urlencode(qs)}",
            status_code=302,
            headers=ctx.no_store,
        )

    async def oauth_device_code(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["oauth_device_code_ip"],
                ip,
                event="oauth.device_code_rate_limited",
                ip=ip,
            )
        ) is not None:
            return limited
        params = await parse_request_params(request)
        client_id = str(params.get("client_id") or "agent-vault-device").strip()
        if not client_id or len(client_id) > MAX_CLIENT_ID_LEN:
            return JSONResponse(
                {"error": "invalid_request", "error_description": "Invalid client_id."},
                status_code=400,
                headers=ctx.no_store,
            )
        client = await anyio.to_thread.run_sync(ctx.auth_store.get_oauth_client, client_id)
        if client is not None:
            if DEVICE_GRANT_TYPE not in (client.get("grant_types") or []):
                return JSONResponse(
                    {"error": "unauthorized_client", "error_description": "Client is not authorized for device flow."},
                    status_code=400,
                    headers=ctx.no_store,
                )
            if client.get("token_endpoint_auth_method") == "client_secret_post":
                secret = params.get("client_secret")
                ok = await anyio.to_thread.run_sync(
                    ctx.auth_store.verify_oauth_client_secret,
                    client_id,
                    str(secret) if secret is not None else None,
                )
                if not ok:
                    return JSONResponse(
                        {"error": "invalid_client", "error_description": "Client authentication failed."},
                        status_code=401,
                        headers=ctx.no_store,
                    )
        raw_name = (
            str(client["client_name"])
            if client is not None
            else str(params.get("client_name") or "CLI Device").strip()
        )
        if len(raw_name) > MAX_CLIENT_NAME_LEN:
            return JSONResponse(
                {"error": "invalid_request", "error_description": "client_name is too long."},
                status_code=400,
                headers=ctx.no_store,
            )
        try:
            scopes = parse_oauth_scopes(params.get("scope"))
        except ValueError as exc:
            return JSONResponse(
                {"error": "invalid_scope", "error_description": str(exc)},
                status_code=400,
                headers=ctx.no_store,
            )
        issued = await anyio.to_thread.run_sync(
            lambda: ctx.auth_store.create_device_code(
                client_id=client_id,
                client_name=raw_name,
                scopes=scopes,
                ttl_seconds=ctx.settings.oauth_device_ttl,
                interval_seconds=5,
            )
        )
        ver_uri = f"{ctx.settings.public_url}/device"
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
            headers=ctx.no_store,
        )

    async def device_get(request: Request) -> Any:
        sess = await anyio.to_thread.run_sync(ctx.read_session, request)
        if sess is None:
            return RedirectResponse(
                f"/login?{urllib.parse.urlencode({'next': current_relative_url(request)})}",
                status_code=302,
                headers=ctx.no_store,
            )
        user_code = (request.query_params.get("user_code") or "").strip().upper()
        info = None
        err = ""
        status_code = 200
        if user_code:
            info = await anyio.to_thread.run_sync(ctx.auth_store.get_device_code_by_user_code, user_code)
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
            headers=ctx.no_store,
        )

    async def device_post(request: Request) -> Any:
        ip = client_ip(request)
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["device_ip"],
                ip,
                event="oauth.device_rate_limited",
                ip=ip,
            )
        ) is not None:
            return limited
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
        user_code = str(form.get("user_code") or "").strip().upper()
        if user_code:
            if (
                limited := check_rate_limit(
                    ctx.rate_limiters["device_code"],
                    user_code,
                    event="oauth.device_rate_limited",
                    ip=ip,
                )
            ) is not None:
                return limited
        approve = form.get("decision") == "approve"
        if approve and user_code:
            info = await anyio.to_thread.run_sync(ctx.auth_store.get_device_code_by_user_code, user_code)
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
                    headers=ctx.no_store,
                )
        try:
            res = await anyio.to_thread.run_sync(
                lambda: ctx.auth_store.decide_device_code(user_code, str(sess["principal_id"]), approve=approve)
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
                headers=ctx.no_store,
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
            headers=ctx.no_store,
        )

    async def oauth_token(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["oauth_token_ip"],
                ip,
                event="oauth.token_rate_limited",
                ip=ip,
            )
        ) is not None:
            return limited
        params = await parse_request_params(request)
        grant_type = str(params.get("grant_type") or "").strip()
        client_id = str(params.get("client_id") or "").strip()
        client_secret = params.get("client_secret")
        secret_str = str(client_secret) if client_secret is not None else None

        if grant_type == "authorization_code":
            if not client_id:
                return JSONResponse(
                    {"error": "invalid_request", "error_description": "Missing client_id."},
                    status_code=400,
                    headers=ctx.no_store,
                )
            client, err_resp = await anyio.to_thread.run_sync(
                lambda: authenticate_oauth_client(
                    ctx.auth_store,
                    client_id,
                    secret_str,
                    grant_type,
                    require_registered=True,
                )
            )
            if err_resp is not None:
                return err_resp
            code = str(params.get("code") or "")
            redirect_uri = str(params.get("redirect_uri") or "")
            code_verifier = str(params.get("code_verifier") or "")
            label = str(client["client_name"]) if client else client_id
            try:
                exchanged = await anyio.to_thread.run_sync(
                    lambda: ctx.auth_store.exchange_authorization_code(
                        code,
                        client_id,
                        redirect_uri,
                        code_verifier,
                        access_ttl_seconds=ctx.settings.oauth_access_ttl,
                        refresh_ttl_seconds=ctx.settings.oauth_refresh_ttl,
                        label=label,
                    )
                )
            except PermissionError as exc:
                low_msg = str(exc).lower()
                if "admin" in low_msg or "scope" in low_msg:
                    return JSONResponse(
                        {"error": "invalid_scope", "error_description": str(exc)},
                        status_code=403,
                        headers=ctx.no_store,
                    )
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": str(exc)},
                    status_code=400,
                    headers=ctx.no_store,
                )
            except ValueError as exc:
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": str(exc)},
                    status_code=400,
                    headers=ctx.no_store,
                )
            return JSONResponse(
                {
                    "access_token": exchanged["access_token"],
                    "token_type": "Bearer",
                    "expires_in": exchanged["expires_in"],
                    "refresh_token": exchanged["refresh_token"],
                    "scope": " ".join(exchanged["scopes"]),
                },
                status_code=200,
                headers=ctx.no_store,
            )

        if grant_type == "refresh_token":
            if not client_id:
                return JSONResponse(
                    {"error": "invalid_request", "error_description": "Missing client_id."},
                    status_code=400,
                    headers=ctx.no_store,
                )
            _client, err_resp = await anyio.to_thread.run_sync(
                lambda: authenticate_oauth_client(
                    ctx.auth_store,
                    client_id,
                    secret_str,
                    grant_type,
                    require_registered=True,
                )
            )
            if err_resp is not None:
                return err_resp
            refresh_token = str(params.get("refresh_token") or "")
            try:
                rotated = await anyio.to_thread.run_sync(
                    lambda: ctx.auth_store.rotate_refresh_and_issue_access(
                        refresh_token,
                        client_id=client_id,
                        access_ttl_seconds=ctx.settings.oauth_access_ttl,
                        refresh_ttl_seconds=ctx.settings.oauth_refresh_ttl,
                    )
                )
            except PermissionError as exc:
                low_msg = str(exc).lower()
                if "admin" in low_msg or "scope" in low_msg:
                    return JSONResponse(
                        {"error": "invalid_scope", "error_description": str(exc)},
                        status_code=403,
                        headers=ctx.no_store,
                    )
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": str(exc)},
                    status_code=400,
                    headers=ctx.no_store,
                )
            except ValueError as exc:
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": str(exc)},
                    status_code=400,
                    headers=ctx.no_store,
                )
            return JSONResponse(
                {
                    "access_token": rotated["access_token"],
                    "token_type": "Bearer",
                    "expires_in": rotated["expires_in"],
                    "refresh_token": rotated["refresh_token"],
                    "scope": " ".join(rotated["scopes"]),
                },
                status_code=200,
                headers=ctx.no_store,
            )

        if grant_type == DEVICE_GRANT_TYPE:
            if not client_id:
                return JSONResponse(
                    {"error": "invalid_request", "error_description": "Missing client_id."},
                    status_code=400,
                    headers=ctx.no_store,
                )
            _client, err_resp = await anyio.to_thread.run_sync(
                lambda: authenticate_oauth_client(
                    ctx.auth_store,
                    client_id,
                    secret_str,
                    grant_type,
                    require_registered=False,
                )
            )
            if err_resp is not None:
                return err_resp
            device_code = str(params.get("device_code") or "")
            exchanged = await anyio.to_thread.run_sync(
                lambda: ctx.auth_store.exchange_device_code(
                    device_code,
                    client_id,
                    access_ttl_seconds=ctx.settings.oauth_access_ttl,
                    refresh_ttl_seconds=ctx.settings.oauth_refresh_ttl,
                )
            )
            if "error" in exchanged:
                return JSONResponse({"error": exchanged["error"]}, status_code=400, headers=ctx.no_store)
            return JSONResponse(
                {
                    "access_token": exchanged["access_token"],
                    "token_type": "Bearer",
                    "expires_in": exchanged["expires_in"],
                    "refresh_token": exchanged["refresh_token"],
                    "scope": " ".join(exchanged["scopes"]),
                },
                status_code=200,
                headers=ctx.no_store,
            )

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400, headers=ctx.no_store)

    async def oauth_revoke(request: Request) -> JSONResponse:
        ip = client_ip(request, ctx.settings.trusted_proxies)
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["oauth_revoke_ip"],
                ip,
                event="oauth.revoke_rate_limited",
                ip=ip,
            )
        ) is not None:
            return limited
        params = await parse_request_params(request)
        client_id = str(params.get("client_id") or "").strip()
        if client_id:
            client = await anyio.to_thread.run_sync(ctx.auth_store.get_oauth_client, client_id)
            if client is not None and client.get("token_endpoint_auth_method") == "client_secret_post":
                secret = params.get("client_secret")
                ok = await anyio.to_thread.run_sync(
                    ctx.auth_store.verify_oauth_client_secret,
                    client_id,
                    str(secret) if secret is not None else None,
                )
                if not ok:
                    return JSONResponse(
                        {"error": "invalid_client", "error_description": "Client authentication failed."},
                        status_code=401,
                        headers=ctx.no_store,
                    )
        token_val = str(params.get("token") or "").strip()
        if token_val:
            await anyio.to_thread.run_sync(ctx.auth_store.revoke_token_by_plaintext, token_val)
        return JSONResponse({"revoked": True}, status_code=200, headers=ctx.no_store)

    return [
        Route("/.well-known/oauth-protected-resource", well_known_protected, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource/mcp", well_known_protected, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", well_known_auth_server, methods=["GET"]),
        Route("/oauth/register", oauth_register, methods=["POST"]),
        Route("/oauth/authorize", oauth_authorize_get, methods=["GET"]),
        Route("/oauth/authorize", oauth_authorize_post, methods=["POST"]),
        Route("/oauth/token", oauth_token, methods=["POST"]),
        Route("/oauth/revoke", oauth_revoke, methods=["POST"]),
        Route("/oauth/device/code", oauth_device_code, methods=["POST"]),
        Route("/device", device_get, methods=["GET"]),
        Route("/device", device_post, methods=["POST"]),
    ]
