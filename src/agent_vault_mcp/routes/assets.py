"""Asset upload and signed download routes."""

from __future__ import annotations

import logging
from typing import Any

import anyio
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Route

from ..audit_log import audit_event
from ..auth import AuthContext
from ..http_security import (
    PayloadTooLargeError,
    check_rate_limit,
    client_ip,
    read_multipart_upload_streaming,
)
from ..multiuser import DEFAULT_OWNER_ID
from ..taxonomy import is_safe_inline_mime
from .deps import SIGNED_HEAD_BYTES, AppContext, read_file_head

logger = logging.getLogger("agent_vault_mcp.server")


def build_asset_routes(ctx: AppContext) -> list[Route]:
    async def upload_asset(request: Request) -> JSONResponse:
        ip = client_ip(request, ctx.settings.trusted_proxies)
        if (
            limited := check_rate_limit(
                ctx.rate_limiters["asset_upload_ip"],
                ip,
                event="asset.upload_rate_limited",
                ip=ip,
            )
        ) is not None:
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
                ctx.settings.max_upload_bytes,
            )
        except PayloadTooLargeError:
            audit_event(
                "asset.upload_too_large",
                outcome="denied",
                actor=auth_ctx.principal_slug,
                ip=client_ip(request),
                detail={"max_bytes": ctx.settings.max_upload_bytes},
            )
            return JSONResponse(
                {"error": "payload_too_large", "max_bytes": ctx.settings.max_upload_bytes},
                status_code=413,
            )
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        saved = await anyio.to_thread.run_sync(
            lambda: ctx.assets.save_upload(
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
            abs_path, mime_type = await anyio.to_thread.run_sync(ctx.assets.verify_signed_token, token)
        except ValueError as exc:
            audit_event("asset.signed_denied", outcome="denied", ip=client_ip(request))
            return JSONResponse({"error": "forbidden", "detail": str(exc)}, status_code=403)
        try:
            head_bytes = await anyio.to_thread.run_sync(read_file_head, abs_path, SIGNED_HEAD_BYTES)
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

    return [
        Route("/assets/upload", upload_asset, methods=["POST"]),
        Route("/assets/signed/{token}", download_signed, methods=["GET"]),
    ]
