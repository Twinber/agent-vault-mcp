"""Streamable HTTP MCP server and signed asset HTTP endpoints."""

from __future__ import annotations

import hmac
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Mount, Route

from . import __version__
from .asset_store import AssetStore
from .config import Settings
from .embeddings import build_embedding_provider
from .memory_store import MemoryStore
from .pg_asset_store import PostgresAssetStore
from .pg_memory_store import PostgresMemoryStore


class BearerAuthMiddleware(BaseHTTPMiddleware):
    """Enforce Authorization: Bearer <token> or X-API-Key: <token> on protected paths."""

    def __init__(self, app: Any, token: str) -> None:
        super().__init__(app)
        self._token = token

    async def dispatch(self, request: Request, call_next: Any) -> Any:
        path = request.url.path
        if path == "/healthz" or path.startswith("/assets/signed/"):
            return await call_next(request)

        auth_header = request.headers.get("authorization", "")
        api_key = request.headers.get("x-api-key", "")

        provided = ""
        if auth_header.lower().startswith("bearer "):
            provided = auth_header[7:].strip()
        elif api_key:
            provided = api_key.strip()

        if not provided or not hmac.compare_digest(provided, self._token):
            return JSONResponse(
                {"error": "unauthorized", "detail": "Valid Bearer token or X-API-Key required"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        return await call_next(request)


def create_mcp_server(
    memory: Any,
    assets: Any,
    settings: Settings,
) -> MCPServer:
    """Create and configure the MCPServer instance with all memory and asset tools."""
    mcp = MCPServer(
        name="agent-vault",
        title="Agent Vault MCP",
        description=(
            "Self-hosted MCP server providing hybrid episodic memory (FTS + vector RRF, "
            "semantic dedup, kNN graph links, private scopes) and a multimedia asset vault."
        ),
        instructions=(
            "Use memory_index (fast compact map of titles/scopes) or memory_digest "
            "before memory_search, memory_related, and memory_get. "
            "Use memory_append to record durable events idempotently (checks semantic duplicates). "
            "Use asset_list or asset_search before asset_get, and asset_signed_url "
            "when a download link is needed."
        ),
        version=__version__,
    )

    @mcp.tool()
    def memory_index(
        limit: int = 30,
        offset: int = 0,
        scope: str | None = None,
        exclude_private: bool = False,
    ) -> dict[str, Any]:
        """Return a fast, low-token index of memories (total count, scopes breakdown, and uid/ts/scope/title list without bodies)."""
        return memory.index(limit=limit, offset=offset, scope=scope, exclude_private=exclude_private)

    @mcp.tool()
    def memory_digest(budget: int = 400, exclude_private: bool = False) -> dict[str, Any]:
        """Return a compact startup digest (1 random older memory + up to 3 recent memories)."""
        return memory.digest(budget=budget, exclude_private=exclude_private)

    @mcp.tool()
    def memory_search(
        query: str,
        limit: int = 8,
        mode: str = "relevant",
        scope: str | None = None,
        exclude_private: bool = False,
    ) -> dict[str, Any]:
        """Search episodic memory (hybrid FTS + vector RRF on PostgreSQL or SQLite with memory_vec).

        Args:
            query: Search terms.
            limit: Maximum number of results (1-25).
            mode: 'relevant' (default: hybrid if embeddings configured, else lexical), 'hybrid', 'semantic', 'lexical', or 'recent'.
            scope: Optional scope filter (e.g. 'note', 'milestone').
            exclude_private: Exclude scopes listed in AGENT_VAULT_PRIVATE_MEMORY_SCOPES.
        """
        return memory.search(
            query=query,
            limit=limit,
            mode=mode,
            scope=scope,
            exclude_private=exclude_private,
        )

    @mcp.tool()
    def memory_get(uid: str) -> dict[str, Any]:
        """Retrieve the full content of a memory entry by its uid or unique prefix."""
        return memory.get(uid=uid)

    @mcp.tool()
    def memory_around(uid: str, window: int = 2) -> dict[str, Any]:
        """Retrieve chronological context entries surrounding a target memory uid."""
        return memory.around(uid=uid, window=window)

    @mcp.tool()
    def memory_related(
        uid: str,
        limit: int = 5,
        min_similarity: float = 0.35,
        exclude_private: bool = False,
    ) -> dict[str, Any]:
        """Retrieve semantically linked memories from the memory graph (or live kNN fallback)."""
        return memory.related(
            uid=uid,
            limit=limit,
            min_similarity=min_similarity,
            exclude_private=exclude_private,
        )

    @mcp.tool()
    def memory_append(
        title: str,
        body: str,
        scope: str = "note",
        ts: str | None = None,
        idempotency_key: str | None = None,
        on_duplicate: str = "warn",
        dedup_threshold: float | None = None,
    ) -> dict[str, Any]:
        """Append a new episodic memory idempotently (with SHA-256, idempotency_key, and semantic duplicate detection)."""
        return memory.append(
            title=title,
            body=body,
            scope=scope,
            ts=ts,
            idempotency_key=idempotency_key,
            src="mcp",
            dedup_threshold=dedup_threshold,
            on_duplicate=on_duplicate,
        )

    @mcp.tool()
    def asset_list(
        collection: str | None = None,
        tag: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List multimedia asset entries, optionally filtered by collection or tag."""
        return assets.list_entries(collection=collection, tag=tag, limit=limit, offset=offset)

    @mcp.tool()
    def asset_search(
        query: str,
        collection: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Search cataloged multimedia assets (hybrid FTS + vector RRF on PostgreSQL, or FTS5 on SQLite)."""
        return assets.search(query=query, collection=collection, limit=limit)

    @mcp.tool()
    def asset_get(uid: str) -> dict[str, Any]:
        """Retrieve full metadata, tags, and attached media descriptors for an asset uid."""
        return assets.get(uid=uid)

    @mcp.tool()
    def asset_signed_url(
        media_id: int,
        public_only: bool = False,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Generate an expiring HMAC-signed HTTPS URL to download a cataloged media file.

        Set public_only=True when exporting for public websites to enforce a hard block
        on collections configured in AGENT_VAULT_PRIVATE_COLLECTIONS.
        """
        signed = assets.create_signed_token(
            media_id=media_id,
            public_only=public_only,
            ttl=ttl_seconds,
        )
        signed["url"] = f"{settings.public_url}/assets/signed/{signed['token']}"
        return signed

    @mcp.tool()
    def asset_register(
        title: str,
        collection: str,
        media_items: list[dict[str, Any]],
        description: str = "",
        tags: list[str] | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        """Register an asset entry referencing files already stored in the vault's assets directory.

        Each item in media_items must contain 'rel_path' (relative to assets root) and may
        include 'role', 'label', and 'mime_type'.
        """
        return assets.register(
            title=title,
            collection=collection,
            media_items=media_items,
            description=description,
            tags=tags,
            ts=ts,
        )

    return mcp


def build_stores(settings: Settings) -> tuple[Any, Any, str]:
    """Instantiate configured storage backend ('postgres' or 'sqlite') and embedder."""
    embedder = build_embedding_provider(settings)
    if settings.database_url:
        memory = PostgresMemoryStore(
            database_url=settings.database_url,
            embedder=embedder,
            embedding_dim=settings.embedding_dim,
            private_scopes=settings.private_memory_scopes,
            dedup_threshold=settings.dedup_threshold,
        )
        assets = PostgresAssetStore(
            database_url=settings.database_url,
            assets_root=settings.assets_root,
            private_collections=settings.private_collections,
            signing_secret=settings.signing_secret,
            signed_url_ttl=settings.signed_url_ttl,
            embedder=embedder,
            embedding_dim=settings.embedding_dim,
        )
        return memory, assets, "postgres"

    memory = MemoryStore(
        settings.memory_db_path,
        embedder=embedder,
        private_scopes=settings.private_memory_scopes,
        dedup_threshold=settings.dedup_threshold,
    )
    assets = AssetStore(
        db_path=settings.assets_db_path,
        assets_root=settings.assets_root,
        private_collections=settings.private_collections,
        signing_secret=settings.signing_secret,
        signed_url_ttl=settings.signed_url_ttl,
    )
    return memory, assets, "sqlite"


def build_app(settings: Settings) -> Starlette:
    """Build the complete Starlette ASGI application."""
    memory, assets, backend = build_stores(settings)
    mcp = create_mcp_server(memory=memory, assets=assets, settings=settings)

    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=settings.allowed_hosts,
    )
    mcp_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=False,
        transport_security=transport_security,
    )

    async def healthz(_request: Request) -> JSONResponse:
        mem_ok = memory.integrity_check()
        ast_ok = assets.integrity_check()
        ok = mem_ok and ast_ok
        has_embedder = getattr(memory, "embedder", None) is not None
        payload: dict[str, Any] = {
            "status": "ok" if ok else "degraded",
            "version": __version__,
            "storage_backend": backend,
            "embedding_provider": settings.embedding_provider if has_embedder else "none",
            "embedding_model": settings.embedding_model if has_embedder else None,
            "memory_db_ok": mem_ok,
            "assets_db_ok": ast_ok,
        }
        return JSONResponse(payload, status_code=200 if ok else 503)

    async def upload_asset(request: Request) -> JSONResponse:
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            return JSONResponse({"error": "missing multipart field 'file'"}, status_code=400)
        collection = str(form.get("collection") or "public")
        filename = getattr(upload, "filename", None) or "upload.bin"
        content_type = getattr(upload, "content_type", None)
        data = await upload.read()
        if not data:
            return JSONResponse({"error": "uploaded file is empty"}, status_code=400)
        saved = assets.save_upload(
            collection=collection,
            filename=filename,
            data=data,
            mime_type=content_type,
        )
        return JSONResponse(saved, status_code=201)

    async def download_signed(request: Request) -> Any:
        token = request.path_params["token"]
        try:
            abs_path, mime_type = assets.verify_signed_token(token)
        except ValueError as exc:
            return JSONResponse({"error": "forbidden", "detail": str(exc)}, status_code=403)
        return FileResponse(
            path=str(abs_path),
            media_type=mime_type,
            filename=abs_path.name,
            headers={"Cache-Control": "private, no-store"},
        )

    app = Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/assets/upload", upload_asset, methods=["POST"]),
            Route("/assets/signed/{token}", download_signed, methods=["GET"]),
            Mount("/", app=mcp_app),
        ],
        lifespan=mcp_app.router.lifespan_context,
    )
    app.state.memory_store = memory
    app.state.asset_store = assets
    app.state.settings = settings
    app.add_middleware(BearerAuthMiddleware, token=settings.token)
    return app
