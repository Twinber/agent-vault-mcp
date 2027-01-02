"""Health and liveness probe routes."""

from __future__ import annotations

import logging
from typing import Any

import anyio
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .deps import AppContext

logger = logging.getLogger("agent_vault_mcp.server")


def build_health_routes(ctx: AppContext) -> list[Route]:
    async def livez(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"}, status_code=200)

    async def healthz(_request: Request) -> JSONResponse:
        async def _ping(fn: Any, name: str) -> bool:
            try:
                return bool(await anyio.to_thread.run_sync(fn))
            except Exception as exc:
                logger.warning("healthz ping failed for %s: %s", name, exc)
                return False

        mem_ok = await _ping(ctx.memory.health_ping, "memory")
        ast_ok = await _ping(ctx.assets.health_ping, "assets")
        auth_ok = await _ping(ctx.auth_store.health_ping, "auth")
        ok = mem_ok and ast_ok and auth_ok
        return JSONResponse(
            {"status": "ok" if ok else "degraded"},
            status_code=200 if ok else 503,
            headers=ctx.no_store,
        )

    return [
        Route("/livez", livez, methods=["GET"]),
        Route("/healthz", healthz, methods=["GET"]),
    ]
