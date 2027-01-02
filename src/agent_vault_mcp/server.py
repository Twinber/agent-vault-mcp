"""Streamable HTTP MCP server and application assembly."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import AsyncIterator
from typing import Any

import anyio
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import BaseRoute, Mount

from .asset_store import AssetStore
from .auth_store import AuthStore, PostgresAuthStore
from .config import Settings
from .db_pool import create_pg_pool
from .embeddings import build_embedding_provider
from .http_security import (
    BearerAuthMiddleware,
    PathAwareTrustedHostMiddleware,
    PayloadTooLargeError,
    SecurityHeadersMiddleware,
    SelectiveGZipMiddleware,
    normalize_trusted_hosts,
)
from .mcp_tools import create_mcp_server
from .memory_store import MemoryStore
from .pg_asset_store import PostgresAssetStore
from .pg_memory_store import PostgresMemoryStore
from .protocols import AssetStoreProtocol, AuthStoreProtocol, MemoryStoreProtocol
from .routes import (
    build_app_context,
    build_asset_routes,
    build_auth_web_routes,
    build_health_routes,
    build_oauth_routes,
    build_pair_route,
)

logger = logging.getLogger(__name__)

_PRUNE_INTERVAL_SECONDS = 3600.0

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


def build_app(settings: Settings) -> Starlette:
    """Build the complete Starlette ASGI application."""
    pg_pool = (
        create_pg_pool(settings.database_url, min_size=2, max_size=12, configure_vector=True)
        if settings.database_url
        else None
    )
    memory, assets, backend = build_stores(settings, pool=pg_pool)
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

    ctx = build_app_context(
        settings=settings,
        memory=memory,
        assets=assets,
        auth_store=auth_store,
        backend_name=backend,
    )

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

    routes: list[BaseRoute] = [
        *build_health_routes(ctx),
        build_pair_route(ctx),
        *build_asset_routes(ctx),
    ]
    if settings.oauth_enabled:
        routes.extend(build_oauth_routes(ctx))
        routes.extend(build_auth_web_routes(ctx))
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
    app.state.rate_limiters = ctx.rate_limiters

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
