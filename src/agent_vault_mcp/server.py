"""Streamable HTTP MCP server and signed asset HTTP endpoints."""

from __future__ import annotations

import base64
import binascii
import hmac
import logging
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Mount, Route

from . import __version__
from .asset_store import AssetStore
from .auth import AuthContext, legacy_auth_context, required_scope_for_tool
from .auth_store import AuthStore, PostgresAuthStore
from .config import Settings
from .embeddings import build_embedding_provider
from .memory_store import MemoryStore
from .pg_asset_store import PostgresAssetStore
from .pg_memory_store import PostgresMemoryStore
from .taxonomy import is_active_download

logger = logging.getLogger(__name__)


class BearerAuthMiddleware(BaseHTTPMiddleware):
    """Enforce Authorization: Bearer <token> or X-API-Key: <token> on protected paths."""

    def __init__(
        self,
        app: Any,
        token: str,
        auth_store: Any | None = None,
        allow_legacy_token: bool = True,
    ) -> None:
        super().__init__(app)
        self._token = token
        self._auth_store = auth_store
        self._allow_legacy_token = allow_legacy_token
        self._legacy_warning_logged = False

    async def dispatch(self, request: Request, call_next: Any) -> Any:
        path = request.url.path
        if path == "/healthz" or path == "/auth/pair" or path.startswith("/assets/signed/"):
            return await call_next(request)

        auth_header = request.headers.get("authorization", "")
        api_key = request.headers.get("x-api-key", "")

        provided = ""
        if auth_header.lower().startswith("bearer "):
            provided = auth_header[7:].strip()
        elif api_key:
            provided = api_key.strip()

        if not provided:
            return JSONResponse(
                {"error": "unauthorized", "detail": "Valid Bearer token or X-API-Key required"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )

        auth_ctx: AuthContext | None = None
        if self._auth_store is not None:
            auth_ctx = self._auth_store.authenticate_token(provided)

        if (
            auth_ctx is None
            and self._allow_legacy_token
            and self._token
            and hmac.compare_digest(provided, self._token)
        ):
            if not self._legacy_warning_logged:
                self._legacy_warning_logged = True
                logger.warning(
                    "Authenticated with legacy static AGENT_VAULT_TOKEN fallback. "
                    "Migrate clients to device-scoped tokens ('agent-vault token create') "
                    "and set AGENT_VAULT_ALLOW_LEGACY_TOKEN=false once complete."
                )
            auth_ctx = legacy_auth_context()

        if auth_ctx is None:
            return JSONResponse(
                {"error": "unauthorized", "detail": "Valid Bearer token or X-API-Key required"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )

        request.state.auth = auth_ctx
        return await call_next(request)


class _ScopeEnforcementMiddleware:
    """MCP server middleware enforcing per-tool required scopes from request.state.auth."""

    async def __call__(self, ctx: Any, call_next: Any) -> Any:
        if ctx.method == "tools/call":
            req = getattr(ctx, "request", None)
            state = getattr(req, "state", None) if req is not None else None
            auth_ctx: AuthContext | None = getattr(state, "auth", None) if state is not None else None
            if auth_ctx is not None:
                params = ctx.params if isinstance(ctx.params, dict) else {}
                tool_name = str(params.get("name") or "")
                needed = required_scope_for_tool(tool_name)
                if not auth_ctx.has_scope(needed):
                    logger.warning(
                        "Denied MCP tool '%s' for principal '%s' (token '%s'): requires '%s' scope",
                        tool_name,
                        auth_ctx.principal_slug,
                        auth_ctx.token_label,
                        needed,
                    )
                    scopes_csv = ", ".join(sorted(auth_ctx.scopes))
                    return CallToolResult(
                        content=[
                            TextContent(
                                type="text",
                                text=(
                                    f"Forbidden: tool '{tool_name}' requires '{needed}' scope "
                                    f"(token scopes: {scopes_csv})."
                                ),
                            )
                        ],
                        is_error=True,
                    )
        return await call_next(ctx)


def _create_origin_memory(
    memory: Any,
    asset_entry: dict[str, Any],
    description: str = "",
) -> dict[str, Any]:
    """Create a lightweight origin memory for an asset and link it with role='origin'."""
    asset_uid = str(asset_entry["uid"])
    title = str(asset_entry.get("title") or asset_uid)
    collection = str(asset_entry.get("collection") or "public")
    kind = str(asset_entry.get("kind") or "other")
    desc = (description or asset_entry.get("description") or "").strip()
    body_parts = [f"Asset origin [{kind}] in collection '{collection}': {title}"]
    if desc:
        body_parts.append(desc)
    mem = memory.append(
        title=title,
        body="\n\n".join(body_parts),
        scope="asset",
        ts=asset_entry.get("ts"),
        idempotency_key=f"asset-origin:{asset_uid}",
        src="asset-origin",
        tags=asset_entry.get("tags"),
    )
    memory.link_asset(mem["uid"], asset_uid, role="origin")
    return mem


def _apply_scope_schema_hint(mcp: MCPServer, tool_name: str, settings: Settings) -> None:
    """Document allowed scopes in a tool schema and enforce enum when scope_policy='strict'."""
    tm = getattr(mcp, "_tool_manager", None)
    tools = getattr(tm, "_tools", None)
    if not isinstance(tools, dict):
        return
    tool = tools.get(tool_name)
    if tool is None:
        return

    allowed_sorted = sorted(settings.allowed_scopes)
    allowed_csv = ", ".join(allowed_sorted)
    policy_note = (
        f"Allowed scopes (strict): {allowed_csv}."
        if settings.scope_policy == "strict"
        else f"Recommended scopes ({settings.scope_policy}): {allowed_csv}."
    )

    desc = getattr(tool, "description", None)
    if isinstance(desc, str) and allowed_csv not in desc:
        tool.description = f"{desc.rstrip()}\n\n{policy_note}" if desc.strip() else policy_note

    params = getattr(tool, "parameters", None)
    if not isinstance(params, dict):
        return
    props = params.get("properties")
    if not isinstance(props, dict):
        return
    scope_prop = props.get("scope")
    if not isinstance(scope_prop, dict):
        return

    existing_desc = str(scope_prop.get("description") or "").strip()
    scope_prop["description"] = f"{existing_desc} {policy_note}".strip() if existing_desc else policy_note

    if settings.scope_policy == "strict":
        if scope_prop.get("type") == "string":
            scope_prop["enum"] = allowed_sorted
        elif isinstance(scope_prop.get("anyOf"), list):
            for branch in scope_prop["anyOf"]:
                if isinstance(branch, dict) and branch.get("type") == "string":
                    branch["enum"] = allowed_sorted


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
            "semantic dedup, kNN graph links, immutable supersede chains, private scopes, "
            "controlled taxonomy) and a unified multimedia/document/code asset vault."
        ),
        instructions=(
            "Use memory_index (fast compact map of titles/scopes/tags) or memory_digest "
            "before memory_search, memory_related, and memory_get. "
            "Use memory_append to record durable events idempotently (checks semantic duplicates), "
            "memory_supersede to revise history without overwriting it, and memory_link_asset / "
            "memory_unlink_asset to connect memories with assets. "
            "Use vault_tags to inspect governed vocabulary before creating new tags. "
            "Use asset_list or asset_search before asset_get, asset_upload for direct small uploads, "
            "and asset_signed_url when a download link is needed."
        ),
        version=__version__,
        middleware=[_ScopeEnforcementMiddleware()],
    )

    @mcp.tool()
    def memory_index(
        limit: int = 30,
        offset: int = 0,
        scope: str | None = None,
        exclude_private: bool = False,
        include_superseded: bool = False,
        tag: str | None = None,
    ) -> dict[str, Any]:
        """Return a fast, low-token index of memories (total count, scopes breakdown, and uid/ts/scope/title list without bodies)."""
        return memory.index(
            limit=limit,
            offset=offset,
            scope=scope,
            exclude_private=exclude_private,
            include_superseded=include_superseded,
            tag=tag,
        )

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
        include_superseded: bool = False,
        tag: str | None = None,
    ) -> dict[str, Any]:
        """Search episodic memory (hybrid FTS + vector RRF on PostgreSQL or SQLite with memory_vec).

        Args:
            query: Search terms.
            limit: Maximum number of results (1-25).
            mode: 'relevant' (default: hybrid if embeddings configured, else lexical), 'hybrid', 'semantic', 'lexical', or 'recent'.
            scope: Optional scope filter (e.g. 'note', 'milestone').
            exclude_private: Exclude scopes listed in AGENT_VAULT_PRIVATE_MEMORY_SCOPES.
            include_superseded: Include memories that have been superseded by newer revisions.
            tag: Optional normalized tag filter.
        """
        return memory.search(
            query=query,
            limit=limit,
            mode=mode,
            scope=scope,
            exclude_private=exclude_private,
            include_superseded=include_superseded,
            tag=tag,
        )

    @mcp.tool()
    def memory_get(uid: str) -> dict[str, Any]:
        """Retrieve the full content of a memory entry by its uid or unique prefix, including linked asset summaries."""
        mem = dict(memory.get(uid=uid))
        links = mem.get("asset_links") or []
        linked_uids = [str(link["asset_uid"]) for link in links if isinstance(link, dict) and link.get("asset_uid")]
        summaries = assets.get_summaries_by_uids(linked_uids) if linked_uids else {}
        enriched_assets: list[dict[str, Any]] = []
        for link in links:
            if not isinstance(link, dict):
                continue
            a_uid = str(link.get("asset_uid") or "")
            summary = summaries.get(a_uid)
            if summary is None:
                continue
            enriched_assets.append(
                {
                    **summary,
                    "role": link.get("role", "attachment"),
                    "linked_at": link.get("created_at"),
                }
            )
        mem["assets"] = enriched_assets
        return mem

    @mcp.tool()
    def memory_around(uid: str, window: int = 2, include_superseded: bool = False) -> dict[str, Any]:
        """Retrieve chronological context entries surrounding a target memory uid."""
        return memory.around(uid=uid, window=window, include_superseded=include_superseded)

    @mcp.tool()
    def memory_related(
        uid: str,
        limit: int = 5,
        min_similarity: float = 0.35,
        exclude_private: bool = False,
        include_superseded: bool = False,
    ) -> dict[str, Any]:
        """Retrieve semantically linked memories from the memory graph (or live kNN fallback)."""
        return memory.related(
            uid=uid,
            limit=limit,
            min_similarity=min_similarity,
            exclude_private=exclude_private,
            include_superseded=include_superseded,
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
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Append a new episodic memory idempotently (with SHA-256, idempotency_key, tags, and semantic duplicate detection)."""
        return memory.append(
            title=title,
            body=body,
            scope=scope,
            ts=ts,
            idempotency_key=idempotency_key,
            src="mcp",
            dedup_threshold=dedup_threshold,
            on_duplicate=on_duplicate,
            tags=tags,
        )

    @mcp.tool()
    def memory_supersede(
        target_uid: str,
        title: str | None = None,
        body: str | None = None,
        scope: str | None = None,
        ts: str | None = None,
        tags: list[str] | None = None,
        attach_asset_uids: list[str] | None = None,
        detach_asset_uids: list[str] | None = None,
        replace_assets: bool = False,
    ) -> dict[str, Any]:
        """Create a new memory revision that supersedes an existing memory without overwriting history."""
        return memory.supersede(
            target_uid=target_uid,
            title=title,
            body=body,
            scope=scope,
            ts=ts,
            tags=tags,
            attach_asset_uids=attach_asset_uids,
            detach_asset_uids=detach_asset_uids,
            replace_assets=replace_assets,
            src="mcp",
        )

    @mcp.tool()
    def memory_link_asset(
        memory_uid: str,
        asset_uid: str,
        role: str = "attachment",
    ) -> dict[str, Any]:
        """Link an existing memory to an existing cataloged asset by UID."""
        asset = assets.get(asset_uid)
        return memory.link_asset(memory_uid, asset["uid"], role=role)

    @mcp.tool()
    def memory_unlink_asset(memory_uid: str, asset_uid: str) -> dict[str, Any]:
        """Remove a link between a memory and an asset."""
        return memory.unlink_asset(memory_uid, asset_uid)

    @mcp.tool()
    def vault_tags(status: str | None = None, limit: int = 50) -> dict[str, Any]:
        """List tags from the shared governed vocabulary across memories and assets."""
        return memory.list_tags(status=status, limit=limit)

    @mcp.tool()
    def asset_list(
        collection: str | None = None,
        tag: str | None = None,
        kind: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List cataloged assets, optionally filtered by collection, tag, or kind."""
        return assets.list_entries(
            collection=collection,
            tag=tag,
            kind=kind,
            limit=limit,
            offset=offset,
        )

    @mcp.tool()
    def asset_search(
        query: str,
        collection: str | None = None,
        kind: str | None = None,
        tag: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Search cataloged assets (hybrid FTS + vector RRF on PostgreSQL, or FTS5 on SQLite)."""
        return assets.search(
            query=query,
            collection=collection,
            kind=kind,
            tag=tag,
            limit=limit,
        )

    @mcp.tool()
    def asset_get(uid: str) -> dict[str, Any]:
        """Retrieve full metadata, tags, linked memories, and attached media descriptors for an asset uid."""
        result = dict(assets.get(uid=uid))
        result["memories"] = memory.get_memory_links_for_asset(result["uid"])
        return result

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
        kind: str | None = None,
        memory_uid: str | None = None,
    ) -> dict[str, Any]:
        """Register an asset entry referencing files already stored in the vault's assets directory.

        Each item in media_items must contain 'rel_path' (relative to assets root) and may
        include 'role', 'label', and 'mime_type'. Links to memory_uid if provided, otherwise
        creates a lightweight origin memory automatically.
        """
        res = dict(
            assets.register(
                title=title,
                collection=collection,
                media_items=media_items,
                description=description,
                tags=tags,
                ts=ts,
                kind=kind,
            )
        )
        if memory_uid:
            link_res = memory.link_asset(memory_uid, res["uid"], role="origin")
            res["origin_memory_uid"] = (
                link_res.get("memory_uid", memory_uid) if isinstance(link_res, dict) else memory_uid
            )
        else:
            origin_mem = _create_origin_memory(memory, res, description=description)
            res["origin_memory_uid"] = origin_mem["uid"]
        return res

    @mcp.tool()
    def asset_upload(
        filename: str,
        collection: str = "public",
        title: str | None = None,
        description: str = "",
        tags: list[str] | None = None,
        kind: str | None = None,
        memory_uid: str | None = None,
        content_text: str | None = None,
        content_base64: str | None = None,
        mime_type: str | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        """Upload a small file directly via MCP (UTF-8 text or base64), register it, and link its origin memory.

        Provide exactly one of content_text or content_base64. Enforces AGENT_VAULT_MAX_MCP_UPLOAD_BYTES.
        """
        if (content_text is not None) == (content_base64 is not None):
            raise ValueError("Provide exactly one of content_text or content_base64")

        if content_text is not None:
            data = content_text.encode("utf-8")
        else:
            assert content_base64 is not None
            compact = "".join(content_base64.split())
            try:
                data = base64.b64decode(compact, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValueError(f"Invalid base64 content: {exc}") from exc

        if not data:
            raise ValueError("Uploaded content must not be empty")
        if len(data) > settings.max_mcp_upload_bytes:
            raise ValueError(
                f"Upload exceeds maximum MCP upload size of {settings.max_mcp_upload_bytes} bytes "
                f"(got {len(data)} bytes)"
            )

        saved = assets.save_upload(
            collection=collection,
            filename=filename,
            data=data,
            mime_type=mime_type,
        )
        entry_title = (title or "").strip() or filename
        media_item: dict[str, Any] = {
            "rel_path": saved["rel_path"],
            "role": "file",
            "label": filename,
            "mime_type": saved["mime_type"],
        }
        reg = dict(
            assets.register(
                title=entry_title,
                collection=collection,
                media_items=[media_item],
                description=description,
                tags=tags,
                ts=ts,
                kind=kind,
            )
        )
        if memory_uid:
            link_res = memory.link_asset(memory_uid, reg["uid"], role="origin")
            origin_memory_uid = (
                link_res.get("memory_uid", memory_uid) if isinstance(link_res, dict) else memory_uid
            )
        else:
            origin_mem = _create_origin_memory(memory, reg, description=description)
            origin_memory_uid = origin_mem["uid"]

        return {
            **reg,
            "rel_path": saved["rel_path"],
            "mime_type": saved["mime_type"],
            "sha256": saved["sha256"],
            "size_bytes": saved["size_bytes"],
            "origin_memory_uid": origin_memory_uid,
        }

    _apply_scope_schema_hint(mcp, "memory_append", settings)
    _apply_scope_schema_hint(mcp, "memory_supersede", settings)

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
            allowed_scopes=settings.allowed_scopes,
            scope_policy=settings.scope_policy,
            tag_policy=settings.tag_policy,
            max_tags=settings.max_tags,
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
        allowed_scopes=settings.allowed_scopes,
        scope_policy=settings.scope_policy,
        tag_policy=settings.tag_policy,
        max_tags=settings.max_tags,
    )
    assets = AssetStore(
        db_path=settings.assets_db_path,
        assets_root=settings.assets_root,
        private_collections=settings.private_collections,
        signing_secret=settings.signing_secret,
        signed_url_ttl=settings.signed_url_ttl,
    )
    return memory, assets, "sqlite"


def build_auth_store(settings: Settings) -> AuthStore | PostgresAuthStore:
    """Instantiate the configured auth store backend ('postgres' or 'sqlite')."""
    if settings.database_url:
        return PostgresAuthStore(settings.database_url)
    return AuthStore(settings.auth_db_path)


def build_app(settings: Settings) -> Starlette:
    """Build the complete Starlette ASGI application."""
    memory, assets, backend = build_stores(settings)
    auth_store = build_auth_store(settings)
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
            "scope_policy": settings.scope_policy,
            "tag_policy": settings.tag_policy,
            "allowed_scopes": sorted(settings.allowed_scopes),
            "legacy_token_fallback": settings.allow_legacy_token,
        }
        return JSONResponse(payload, status_code=200 if ok else 503)

    async def pair_device(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_request", "detail": "Invalid JSON body"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "invalid_request", "detail": "JSON object required"}, status_code=400)
        code = body.get("code")
        if not isinstance(code, str) or not code.strip():
            return JSONResponse({"error": "invalid_request", "detail": "Field 'code' is required"}, status_code=400)
        raw_label = body.get("label")
        label = raw_label.strip() if isinstance(raw_label, str) and raw_label.strip() else None
        try:
            issued = auth_store.redeem_pairing_code(code, label=label)
        except ValueError as exc:
            return JSONResponse({"error": "forbidden", "detail": str(exc)}, status_code=403)
        return JSONResponse(
            issued,
            status_code=201,
            headers={"Cache-Control": "no-store"},
        )

    async def upload_asset(request: Request) -> JSONResponse:
        auth_ctx: AuthContext | None = getattr(request.state, "auth", None)
        if auth_ctx is not None and not auth_ctx.has_scope("write"):
            return JSONResponse(
                {
                    "error": "forbidden",
                    "required_scope": "write",
                    "detail": "Token lacks required 'write' scope",
                },
                status_code=403,
            )
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > settings.max_upload_bytes:
                    return JSONResponse(
                        {"error": "payload_too_large", "max_bytes": settings.max_upload_bytes},
                        status_code=413,
                    )
            except ValueError:
                pass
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
        if len(data) > settings.max_upload_bytes:
            return JSONResponse(
                {"error": "payload_too_large", "max_bytes": settings.max_upload_bytes},
                status_code=413,
            )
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
        disposition = "attachment" if is_active_download(mime_type, abs_path.name) else "inline"
        return FileResponse(
            path=str(abs_path),
            media_type=mime_type,
            filename=abs_path.name,
            content_disposition_type=disposition,
            headers={
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    app = Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/auth/pair", pair_device, methods=["POST"]),
            Route("/assets/upload", upload_asset, methods=["POST"]),
            Route("/assets/signed/{token}", download_signed, methods=["GET"]),
            Mount("/", app=mcp_app),
        ],
        lifespan=mcp_app.router.lifespan_context,
    )
    app.state.memory_store = memory
    app.state.asset_store = assets
    app.state.auth_store = auth_store
    app.state.settings = settings
    app.add_middleware(
        BearerAuthMiddleware,
        token=settings.token,
        auth_store=auth_store,
        allow_legacy_token=settings.allow_legacy_token,
    )
    return app
