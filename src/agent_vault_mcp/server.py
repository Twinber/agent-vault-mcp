"""Streamable HTTP MCP server and signed asset HTTP endpoints."""

from __future__ import annotations

import base64
import binascii
import hmac
import logging
import secrets
import urllib.parse
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Mount, Route

from . import __version__
from .asset_store import AssetStore
from .auth import AuthContext, normalize_scopes, required_scope_for_tool, static_token_auth_context
from .auth_store import AuthStore, PostgresAuthStore
from .config import Settings
from .embeddings import build_embedding_provider
from .memory_store import MemoryStore
from .multiuser import (
    DEFAULT_OWNER_ID,
    get_active_auth,
    is_admin_context,
    normalize_resource_type,
    reset_active_auth,
    set_active_auth,
)
from .oauth import (
    DEVICE_GRANT_TYPE,
    OIDC_STATE_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    GoogleOIDCClient,
    authorization_server_metadata,
    hash_password,
    is_google_email_allowed,
    protected_resource_metadata,
    render_consent_page,
    render_device_page,
    render_devices_page,
    render_login_page,
    render_status_page,
    sanitize_next_path,
    sign_payload,
    validate_redirect_uri,
    verify_signed_payload,
)
from .pg_asset_store import PostgresAssetStore
from .pg_memory_store import PostgresMemoryStore
from .taxonomy import is_active_download

logger = logging.getLogger(__name__)

_PUBLIC_EXACT_PATHS = frozenset(
    {"/healthz", "/auth/pair", "/login", "/logout", "/device", "/devices", "/devices/token", "/devices/revoke"}
)
_PUBLIC_PREFIXES = ("/assets/signed/", "/.well-known/", "/oauth/")


class BearerAuthMiddleware(BaseHTTPMiddleware):
    """Enforce Authorization: Bearer <token> or X-API-Key: <token> on protected paths."""

    def __init__(
        self,
        app: Any,
        token: str,
        auth_store: Any | None = None,
        public_url: str = "",
        oauth_enabled: bool = True,
    ) -> None:
        super().__init__(app)
        self._token = token
        self._auth_store = auth_store
        self._public_url = public_url.rstrip("/")
        self._oauth_enabled = oauth_enabled

    def _www_auth_header(self) -> str:
        if self._oauth_enabled and self._public_url:
            return f'Bearer resource_metadata="{self._public_url}/.well-known/oauth-protected-resource"'
        return "Bearer"

    async def dispatch(self, request: Request, call_next: Any) -> Any:
        path = request.url.path
        if path in _PUBLIC_EXACT_PATHS or any(path.startswith(p) for p in _PUBLIC_PREFIXES):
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
                headers={"WWW-Authenticate": self._www_auth_header()},
            )

        auth_ctx: AuthContext | None = None
        if self._auth_store is not None:
            auth_ctx = self._auth_store.authenticate_token(provided)

        if auth_ctx is None and self._token and hmac.compare_digest(provided, self._token):
            auth_ctx = static_token_auth_context()

        if auth_ctx is None:
            return JSONResponse(
                {"error": "unauthorized", "detail": "Valid Bearer token or X-API-Key required"},
                status_code=401,
                headers={"WWW-Authenticate": self._www_auth_header()},
            )

        request.state.auth = auth_ctx
        ctx_tok = set_active_auth(auth_ctx)
        try:
            return await call_next(request)
        finally:
            reset_active_auth(ctx_tok)


class _ScopeEnforcementMiddleware:
    """MCP server middleware enforcing per-tool required scopes and binding active AuthContext."""

    async def __call__(self, ctx: Any, call_next: Any) -> Any:
        req = getattr(ctx, "request", None)
        state = getattr(req, "state", None) if req is not None else None
        auth_ctx: AuthContext | None = getattr(state, "auth", None) if state is not None else None
        if ctx.method == "tools/call" and auth_ctx is not None:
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
        ctx_tok = set_active_auth(auth_ctx) if auth_ctx is not None else None
        try:
            return await call_next(ctx)
        finally:
            if ctx_tok is not None:
                reset_active_auth(ctx_tok)


def _caller_context() -> tuple[str | None, bool, str]:
    """Return (principal_id_for_read, is_admin, owner_id_for_write) from active request context."""
    auth_ctx = get_active_auth()
    if auth_ctx is None:
        return None, True, DEFAULT_OWNER_ID
    admin = is_admin_context(auth_ctx)
    owner = auth_ctx.principal_id or DEFAULT_OWNER_ID
    return auth_ctx.principal_id, admin, owner


def _create_origin_memory(
    memory: Any,
    asset_entry: dict[str, Any],
    description: str = "",
    *,
    owner_id: str = DEFAULT_OWNER_ID,
    visibility: str = "private",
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
        owner_id=owner_id,
        visibility=visibility,
    )
    memory.link_asset(mem["uid"], asset_uid, role="origin", is_admin=True)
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
    auth_store: Any | None = None,
) -> MCPServer:
    """Create and configure the MCPServer instance with all memory and asset tools."""
    def _resolve_principal_id(principal_slug: str) -> tuple[str, str]:
        if auth_store is None:
            raise RuntimeError("Auth store is not configured for principal lookup")
        slug = (principal_slug or "").strip().lower()
        if not slug:
            raise ValueError("principal_slug must not be empty")
        principal = auth_store.get_principal_by_slug(slug)
        if principal is None:
            raise ValueError(f"Principal not found: '{principal_slug}'")
        return str(principal["id"]), str(principal["slug"])

    def _require_owner_or_admin(resource_type: str, resource_uid: str) -> tuple[str, dict[str, Any], Any]:
        rtype = normalize_resource_type(resource_type)
        caller_id, is_admin, _ = _caller_context()
        store = memory if rtype == "memory" else assets
        resource = store.get(resource_uid, is_admin=True)
        owner = str(resource.get("owner_id") or DEFAULT_OWNER_ID)
        if not is_admin and caller_id != owner:
            raise PermissionError(
                f"Forbidden: only the owner or an admin can manage grants for {rtype} '{resource['uid']}'"
            )
        return rtype, resource, store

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
        principal_id, is_admin, _ = _caller_context()
        return memory.index(
            limit=limit,
            offset=offset,
            scope=scope,
            exclude_private=exclude_private,
            include_superseded=include_superseded,
            tag=tag,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def memory_digest(budget: int = 400, exclude_private: bool = False) -> dict[str, Any]:
        """Return a compact startup digest (1 random older memory + up to 3 recent memories)."""
        principal_id, is_admin, _ = _caller_context()
        return memory.digest(
            budget=budget,
            exclude_private=exclude_private,
            principal_id=principal_id,
            is_admin=is_admin,
        )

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
        principal_id, is_admin, _ = _caller_context()
        return memory.search(
            query=query,
            limit=limit,
            mode=mode,
            scope=scope,
            exclude_private=exclude_private,
            include_superseded=include_superseded,
            tag=tag,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def memory_get(uid: str) -> dict[str, Any]:
        """Retrieve the full content of a memory entry by its uid or unique prefix, including linked asset summaries."""
        principal_id, is_admin, _ = _caller_context()
        mem = dict(memory.get(uid=uid, principal_id=principal_id, is_admin=is_admin))
        links = mem.get("asset_links") or []
        linked_uids = [str(link["asset_uid"]) for link in links if isinstance(link, dict) and link.get("asset_uid")]
        summaries = (
            assets.get_summaries_by_uids(linked_uids, principal_id=principal_id, is_admin=is_admin)
            if linked_uids
            else {}
        )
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
        principal_id, is_admin, _ = _caller_context()
        return memory.around(
            uid=uid,
            window=window,
            include_superseded=include_superseded,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def memory_related(
        uid: str,
        limit: int = 5,
        min_similarity: float = 0.35,
        exclude_private: bool = False,
        include_superseded: bool = False,
    ) -> dict[str, Any]:
        """Retrieve semantically linked memories from the memory graph (or live kNN fallback)."""
        principal_id, is_admin, _ = _caller_context()
        return memory.related(
            uid=uid,
            limit=limit,
            min_similarity=min_similarity,
            exclude_private=exclude_private,
            include_superseded=include_superseded,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def memory_graph(
        scope: str | None = None,
        limit: int = 300,
        min_similarity: float = 0.45,
        max_edges_per_node: int = 4,
        exclude_private: bool = False,
        include_superseded: bool = False,
    ) -> dict[str, Any]:
        """Return visible memory nodes and deduplicated semantic graph edges in a single query."""
        principal_id, is_admin, _ = _caller_context()
        return memory.graph(
            scope=scope,
            limit=limit,
            min_similarity=min_similarity,
            max_edges_per_node=max_edges_per_node,
            exclude_private=exclude_private,
            include_superseded=include_superseded,
            principal_id=principal_id,
            is_admin=is_admin,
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
        visibility: str = "private",
    ) -> dict[str, Any]:
        """Append a new episodic memory idempotently (with SHA-256, idempotency_key, tags, visibility, and semantic duplicate detection)."""
        _, _, owner_id = _caller_context()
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
            owner_id=owner_id,
            visibility=visibility,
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
        visibility: str | None = None,
    ) -> dict[str, Any]:
        """Create a new memory revision that supersedes an existing memory without overwriting history."""
        principal_id, is_admin, _ = _caller_context()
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
            visibility=visibility,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def memory_link_asset(
        memory_uid: str,
        asset_uid: str,
        role: str = "attachment",
    ) -> dict[str, Any]:
        """Link an existing memory to an existing cataloged asset by UID."""
        principal_id, is_admin, _ = _caller_context()
        asset = assets.get(asset_uid, principal_id=principal_id, is_admin=is_admin)
        return memory.link_asset(
            memory_uid,
            asset["uid"],
            role=role,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def memory_unlink_asset(memory_uid: str, asset_uid: str) -> dict[str, Any]:
        """Remove a link between a memory and an asset."""
        principal_id, is_admin, _ = _caller_context()
        return memory.unlink_asset(
            memory_uid,
            asset_uid,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def vault_tags(status: str | None = None, limit: int = 50) -> dict[str, Any]:
        """List tags from the shared governed vocabulary across memories and assets."""
        return memory.list_tags(status=status, limit=limit)

    @mcp.tool()
    def resource_grant(
        resource_type: str,
        resource_uid: str,
        principal_slug: str,
        permission: str = "read",
    ) -> dict[str, Any]:
        """Grant explicit read or write access on a memory or asset to a principal (owner or admin only)."""
        rtype, resource, store = _require_owner_or_admin(resource_type, resource_uid)
        grantee_id, resolved_slug = _resolve_principal_id(principal_slug)
        res = store.grant_access(rtype, resource["uid"], grantee_id, permission=permission)
        return {**res, "principal_slug": resolved_slug}

    @mcp.tool()
    def resource_revoke(
        resource_type: str,
        resource_uid: str,
        principal_slug: str,
    ) -> dict[str, Any]:
        """Revoke explicit access on a memory or asset from a principal (owner or admin only)."""
        rtype, resource, store = _require_owner_or_admin(resource_type, resource_uid)
        grantee_id, resolved_slug = _resolve_principal_id(principal_slug)
        res = store.revoke_access(rtype, resource["uid"], grantee_id)
        return {**res, "principal_slug": resolved_slug}

    @mcp.tool()
    def resource_grants(
        resource_type: str,
        resource_uid: str,
    ) -> dict[str, Any]:
        """List explicit access grants on a memory or asset (owner or admin only)."""
        rtype, resource, store = _require_owner_or_admin(resource_type, resource_uid)
        grants = store.list_grants(rtype, resource["uid"])
        slug_by_id: dict[str, str] = {}
        if auth_store is not None:
            for p in auth_store.list_principals(include_disabled=True):
                slug_by_id[str(p["id"])] = str(p["slug"])
        enriched = [
            {**g, "principal_slug": slug_by_id.get(g["grantee_principal_id"], g["grantee_principal_id"])}
            for g in grants
        ]
        return {
            "resource_type": rtype,
            "resource_uid": resource["uid"],
            "owner_id": resource.get("owner_id", DEFAULT_OWNER_ID),
            "visibility": resource.get("visibility", "private"),
            "count": len(enriched),
            "grants": enriched,
        }

    @mcp.tool()
    def asset_list(
        collection: str | None = None,
        tag: str | None = None,
        kind: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List cataloged assets, optionally filtered by collection, tag, or kind."""
        principal_id, is_admin, _ = _caller_context()
        return assets.list_entries(
            collection=collection,
            tag=tag,
            kind=kind,
            limit=limit,
            offset=offset,
            principal_id=principal_id,
            is_admin=is_admin,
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
        principal_id, is_admin, _ = _caller_context()
        return assets.search(
            query=query,
            collection=collection,
            kind=kind,
            tag=tag,
            limit=limit,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def asset_get(uid: str) -> dict[str, Any]:
        """Retrieve full metadata, tags, linked memories, and attached media descriptors for an asset uid."""
        principal_id, is_admin, _ = _caller_context()
        result = dict(assets.get(uid=uid, principal_id=principal_id, is_admin=is_admin))
        result["memories"] = memory.get_memory_links_for_asset(
            result["uid"],
            principal_id=principal_id,
            is_admin=is_admin,
        )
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
        principal_id, is_admin, _ = _caller_context()
        signed = assets.create_signed_token(
            media_id=media_id,
            public_only=public_only,
            ttl=ttl_seconds,
            principal_id=principal_id,
            is_admin=is_admin,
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
        visibility: str = "private",
    ) -> dict[str, Any]:
        """Register an asset entry referencing files already stored in the vault's assets directory.

        Each item in media_items must contain 'rel_path' (relative to assets root) and may
        include 'role', 'label', and 'mime_type'. Links to memory_uid if provided, otherwise
        creates a lightweight origin memory automatically.
        """
        principal_id, is_admin, owner_id = _caller_context()
        res = dict(
            assets.register(
                title=title,
                collection=collection,
                media_items=media_items,
                description=description,
                tags=tags,
                ts=ts,
                kind=kind,
                owner_id=owner_id,
                visibility=visibility,
            )
        )
        if memory_uid:
            link_res = memory.link_asset(
                memory_uid,
                res["uid"],
                role="origin",
                principal_id=principal_id,
                is_admin=is_admin,
            )
            res["origin_memory_uid"] = (
                link_res.get("memory_uid", memory_uid) if isinstance(link_res, dict) else memory_uid
            )
        else:
            origin_mem = _create_origin_memory(
                memory,
                res,
                description=description,
                owner_id=res["owner_id"],
                visibility=res["visibility"],
            )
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
        visibility: str = "private",
    ) -> dict[str, Any]:
        """Upload a small file directly via MCP (UTF-8 text or base64), register it, and link its origin memory.

        Provide exactly one of content_text or content_base64. Enforces AGENT_VAULT_MAX_MCP_UPLOAD_BYTES.
        """
        principal_id, is_admin, owner_id = _caller_context()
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
                owner_id=owner_id,
                visibility=visibility,
            )
        )
        if memory_uid:
            link_res = memory.link_asset(
                memory_uid,
                reg["uid"],
                role="origin",
                principal_id=principal_id,
                is_admin=is_admin,
            )
            origin_memory_uid = (
                link_res.get("memory_uid", memory_uid) if isinstance(link_res, dict) else memory_uid
            )
        else:
            origin_mem = _create_origin_memory(
                memory,
                reg,
                description=description,
                owner_id=reg["owner_id"],
                visibility=reg["visibility"],
            )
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
    mcp = create_mcp_server(memory=memory, assets=assets, settings=settings, auth_store=auth_store)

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
            "static_token_enabled": bool(settings.token),
            "oauth_enabled": settings.oauth_enabled,
            "google_oidc_enabled": settings.google_oidc_configured,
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

    # --- OAuth 2.1, Device Flow (RFC 8628), Google OIDC & Self-Service /devices UI ---

    _secure_cookies = settings.public_url.startswith("https://")
    _no_store = {"Cache-Control": "no-store", "Pragma": "no-cache"}

    def _read_session(request: Request) -> dict[str, Any] | None:
        raw = request.cookies.get(SESSION_COOKIE_NAME, "")
        if not raw:
            return None
        try:
            sess = verify_signed_payload(raw, settings.signing_secret)
        except ValueError:
            return None
        pid = str(sess.get("principal_id") or "")
        if not pid:
            return None
        principal = auth_store.get_principal_by_id(pid)
        if principal is None or principal.get("disabled_at") is not None:
            return None
        sess["role"] = principal["role"]
        sess["principal_slug"] = principal["slug"]
        sess["display_name"] = principal["display_name"]
        return sess

    def _set_session_cookie(resp: Any, principal: dict[str, Any], *, auth_method: str) -> Any:
        csrf = secrets.token_urlsafe(24)
        token = sign_payload(
            {
                "principal_id": principal["id"],
                "principal_slug": principal["slug"],
                "display_name": principal["display_name"],
                "role": principal["role"],
                "email": principal.get("email") or "",
                "auth_method": auth_method,
                "csrf": csrf,
            },
            settings.signing_secret,
            ttl_seconds=12 * 3600,
        )
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            token,
            max_age=12 * 3600,
            httponly=True,
            secure=_secure_cookies,
            samesite="lax",
            path="/",
        )
        return resp

    def _parse_oauth_scopes(raw_scope: str | None) -> list[str]:
        tokens = [s.strip() for s in (raw_scope or "").replace(",", " ").split() if s.strip()]
        if not tokens:
            return ["read", "write"]
        return sorted(normalize_scopes(tokens))

    async def _parse_request_params(request: Request) -> dict[str, Any]:
        ctype = (request.headers.get("content-type") or "").lower()
        if "application/json" in ctype:
            try:
                data = await request.json()
                return data if isinstance(data, dict) else {}
            except Exception:
                return {}
        try:
            form = await request.form()
            return {k: str(v) for k, v in form.items()}
        except Exception:
            return {}

    def _current_relative_url(request: Request) -> str:
        qs = request.url.query
        return f"{request.url.path}?{qs}" if qs else request.url.path

    def _issue_oauth_tokens(
        *,
        principal_id: str,
        label: str,
        scopes: list[str],
        client_id: str,
        family_id: str | None = None,
    ) -> dict[str, Any]:
        access = auth_store.create_token(
            principal_slug_or_id=principal_id,
            label=label,
            scopes=scopes,
            ttl_seconds=settings.oauth_access_ttl,
        )
        refresh = auth_store.create_refresh_token(
            client_id=client_id,
            principal_id=principal_id,
            label=label,
            scopes=scopes,
            ttl_seconds=settings.oauth_refresh_ttl,
            family_id=family_id,
        )
        return {
            "access_token": access["token"],
            "token_type": "Bearer",
            "expires_in": settings.oauth_access_ttl,
            "refresh_token": refresh["refresh_token"],
            "scope": " ".join(sorted(scopes)),
        }

    def _google_callback_uri() -> str:
        return f"{settings.public_url}/oauth/google/callback"

    async def well_known_protected(_request: Request) -> JSONResponse:
        return JSONResponse(protected_resource_metadata(settings.public_url))

    async def well_known_auth_server(_request: Request) -> JSONResponse:
        return JSONResponse(authorization_server_metadata(settings.public_url))

    async def oauth_register(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_client_metadata", "error_description": "Invalid JSON"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "invalid_client_metadata", "error_description": "JSON object required"}, status_code=400)
        try:
            client = auth_store.register_oauth_client(
                client_name=str(body.get("client_name") or "MCP Client"),
                redirect_uris=body.get("redirect_uris") or [],
                grant_types=body.get("grant_types"),
                token_endpoint_auth_method=str(body.get("token_endpoint_auth_method") or "none"),
            )
        except ValueError as exc:
            return JSONResponse({"error": "invalid_client_metadata", "error_description": str(exc)}, status_code=400)
        return JSONResponse(client, status_code=201, headers=_no_store)

    async def login_get(request: Request) -> Any:
        next_path = sanitize_next_path(request.query_params.get("next"), "/devices")
        sess = _read_session(request)
        if sess is not None:
            return RedirectResponse(next_path, status_code=302)
        return HTMLResponse(
            render_login_page(
                next_path=next_path,
                google_enabled=settings.google_oidc_configured,
                local_enabled=True,
            ),
            headers=_no_store,
        )

    async def login_post(request: Request) -> Any:
        form = await _parse_request_params(request)
        next_path = sanitize_next_path(str(form.get("next") or ""), "/devices")
        username = str(form.get("username") or "").strip().lower()
        password = str(form.get("password") or "")
        principal: dict[str, Any] | None = None
        if (
            settings.admin_password
            and username == settings.admin_username
            and hmac.compare_digest(password, settings.admin_password)
        ):
            existing = auth_store.get_principal_by_slug(settings.admin_username)
            if existing is None:
                principal = auth_store.create_principal(
                    settings.admin_username, display_name="Administrator", role="admin"
                )
            elif existing.get("disabled_at") is None:
                principal = existing
        if principal is None:
            principal = auth_store.authenticate_password(username, password)
        if principal is None:
            return HTMLResponse(
                render_login_page(
                    next_path=next_path,
                    google_enabled=settings.google_oidc_configured,
                    local_enabled=True,
                    error="Invalid username or password.",
                ),
                status_code=401,
                headers=_no_store,
            )
        resp = RedirectResponse(next_path, status_code=302, headers=_no_store)
        return _set_session_cookie(resp, principal, auth_method="password")

    async def logout_post(request: Request) -> Any:
        sess = _read_session(request)
        form = await _parse_request_params(request)
        if sess is not None:
            csrf = str(form.get("csrf") or "")
            if not csrf or not hmac.compare_digest(csrf, str(sess.get("csrf") or "")):
                return HTMLResponse(render_status_page("Forbidden", "Invalid CSRF token.", is_error=True), status_code=403)
        resp = RedirectResponse("/login", status_code=302, headers=_no_store)
        resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
        return resp

    async def google_start(request: Request) -> Any:
        if not settings.google_oidc_configured:
            return HTMLResponse(
                render_status_page("Google Sign-In Unavailable", "Google OIDC is not configured on this server.", is_error=True),
                status_code=503,
            )
        next_path = sanitize_next_path(request.query_params.get("next"), "/devices")
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        state_cookie = sign_payload(
            {"state": state, "nonce": nonce, "next": next_path},
            settings.signing_secret,
            ttl_seconds=600,
        )
        auth_url = GoogleOIDCClient.build_authorize_url(
            settings,
            redirect_uri=_google_callback_uri(),
            state=state,
            nonce=nonce,
        )
        resp = RedirectResponse(auth_url, status_code=302, headers=_no_store)
        resp.set_cookie(
            OIDC_STATE_COOKIE_NAME,
            state_cookie,
            max_age=600,
            httponly=True,
            secure=_secure_cookies,
            samesite="lax",
            path="/oauth/google",
        )
        return resp

    async def google_callback(request: Request) -> Any:
        if not settings.google_oidc_configured:
            return HTMLResponse(
                render_status_page("Google Sign-In Unavailable", "Google OIDC is not configured.", is_error=True),
                status_code=503,
            )
        raw_state_cookie = request.cookies.get(OIDC_STATE_COOKIE_NAME, "")
        try:
            saved = verify_signed_payload(raw_state_cookie, settings.signing_secret)
        except ValueError:
            return HTMLResponse(
                render_status_page("Sign-in Failed", "Missing or expired OIDC state cookie.", is_error=True),
                status_code=400,
            )
        err = request.query_params.get("error")
        if err:
            return HTMLResponse(
                render_status_page("Sign-in Denied", f"Google sign-in returned: {err}", is_error=True),
                status_code=403,
            )
        got_state = request.query_params.get("state", "")
        code = request.query_params.get("code", "")
        if not code or not hmac.compare_digest(got_state, str(saved.get("state") or "")):
            return HTMLResponse(
                render_status_page("Sign-in Failed", "Invalid OAuth state or missing code.", is_error=True),
                status_code=400,
            )
        try:
            userinfo = GoogleOIDCClient.exchange_code_and_fetch_userinfo(
                settings, code=code, redirect_uri=_google_callback_uri()
            )
        except PermissionError as exc:
            return HTMLResponse(render_status_page("Access Denied", str(exc), is_error=True), status_code=403)
        except Exception as exc:
            logger.warning("Google OIDC callback failed: %s", exc)
            return HTMLResponse(
                render_status_page("Sign-in Failed", "Could not verify your Google account.", is_error=True),
                status_code=502,
            )
        email = str(userinfo["email"]).lower()
        effective_allowed = set(settings.google_allowed_emails) | set(settings.google_admin_emails)
        if not is_google_email_allowed(email, effective_allowed, settings.google_allowed_domains):
            return HTMLResponse(
                render_status_page(
                    "Access Denied",
                    "This Google account is not authorized to access this Agent Vault instance.",
                    is_error=True,
                ),
                status_code=403,
            )
        role = "admin" if email in settings.google_admin_emails else "agent"
        try:
            principal = auth_store.upsert_oidc_principal(
                "google",
                subject=str(userinfo["sub"]),
                email=email,
                display_name=str(userinfo["name"]),
                auto_provision=settings.google_auto_provision,
                default_role=role,
            )
        except PermissionError as exc:
            return HTMLResponse(render_status_page("Access Denied", str(exc), is_error=True), status_code=403)
        next_path = sanitize_next_path(str(saved.get("next") or ""), "/devices")
        resp = RedirectResponse(next_path, status_code=302, headers=_no_store)
        resp.delete_cookie(OIDC_STATE_COOKIE_NAME, path="/oauth/google")
        return _set_session_cookie(resp, principal, auth_method="google")

    def _validate_authorize_params(params: dict[str, str]) -> tuple[dict[str, Any] | None, str]:
        if params.get("response_type") != "code":
            return None, "Only response_type=code is supported."
        client_id = (params.get("client_id") or "").strip()
        client = auth_store.get_oauth_client(client_id)
        if client is None:
            return None, "Unknown client_id."
        redirect_uri = (params.get("redirect_uri") or "").strip()
        if redirect_uri not in client["redirect_uris"]:
            return None, "redirect_uri is not registered for this client."
        challenge = (params.get("code_challenge") or "").strip()
        method = (params.get("code_challenge_method") or "").strip()
        if not challenge or method != "S256":
            return None, "PKCE with code_challenge_method=S256 is required."
        try:
            scopes = _parse_oauth_scopes(params.get("scope"))
        except ValueError as exc:
            return None, str(exc)
        return {
            "client": client,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scopes": scopes,
            "state": params.get("state") or "",
            "resource": (params.get("resource") or "").strip(),
        }, ""

    async def oauth_authorize_get(request: Request) -> Any:
        params = {k: str(v) for k, v in request.query_params.items()}
        parsed, err = _validate_authorize_params(params)
        if parsed is None:
            return HTMLResponse(render_status_page("Invalid Authorization Request", err, is_error=True), status_code=400)
        sess = _read_session(request)
        if sess is None:
            login_url = f"/login?{urllib.parse.urlencode({'next': _current_relative_url(request)})}"
            return RedirectResponse(login_url, status_code=302, headers=_no_store)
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
            headers=_no_store,
        )

    async def oauth_authorize_post(request: Request) -> Any:
        sess = _read_session(request)
        if sess is None:
            return HTMLResponse(render_status_page("Session Expired", "Please sign in again.", is_error=True), status_code=401)
        form = await _parse_request_params(request)
        csrf = str(form.get("csrf") or "")
        if not csrf or not hmac.compare_digest(csrf, str(sess.get("csrf") or "")):
            return HTMLResponse(render_status_page("Forbidden", "Invalid CSRF token.", is_error=True), status_code=403)
        parsed, err = _validate_authorize_params({k: str(v) for k, v in form.items()})
        if parsed is None:
            return HTMLResponse(render_status_page("Invalid Request", err, is_error=True), status_code=400)
        redirect_uri = parsed["redirect_uri"]
        state = parsed["state"]
        sep = "&" if "?" in redirect_uri else "?"
        if form.get("decision") != "approve":
            qs = {"error": "access_denied"}
            if state:
                qs["state"] = state
            return RedirectResponse(f"{redirect_uri}{sep}{urllib.parse.urlencode(qs)}", status_code=302, headers=_no_store)
        code = auth_store.create_authorization_code(
            client_id=parsed["client_id"],
            principal_id=str(sess["principal_id"]),
            redirect_uri=redirect_uri,
            scopes=parsed["scopes"],
            code_challenge=parsed["code_challenge"],
            resource=parsed["resource"] or None,
        )
        qs = {"code": code}
        if state:
            qs["state"] = state
        return RedirectResponse(f"{redirect_uri}{sep}{urllib.parse.urlencode(qs)}", status_code=302, headers=_no_store)

    async def oauth_device_code(request: Request) -> JSONResponse:
        params = await _parse_request_params(request)
        client_id = str(params.get("client_id") or "agent-vault-device").strip()
        client = auth_store.get_oauth_client(client_id)
        client_name = str(params.get("client_name") or (client["client_name"] if client else "CLI Device")).strip()
        try:
            scopes = _parse_oauth_scopes(params.get("scope"))
        except ValueError as exc:
            return JSONResponse({"error": "invalid_scope", "error_description": str(exc)}, status_code=400, headers=_no_store)
        issued = auth_store.create_device_code(
            client_id=client_id,
            client_name=client_name,
            scopes=scopes,
            ttl_seconds=settings.oauth_device_ttl,
            interval_seconds=5,
        )
        ver_uri = f"{settings.public_url}/device"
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
            headers=_no_store,
        )

    async def device_get(request: Request) -> Any:
        sess = _read_session(request)
        if sess is None:
            return RedirectResponse(
                f"/login?{urllib.parse.urlencode({'next': _current_relative_url(request)})}",
                status_code=302,
                headers=_no_store,
            )
        user_code = (request.query_params.get("user_code") or "").strip().upper()
        info = None
        err = ""
        if user_code:
            info = auth_store.get_device_code_by_user_code(user_code)
            if info is None:
                err = "Device code not found."
            elif info["expired"]:
                err = "Device code has expired."
                info = None
            elif info["status"] != "pending":
                err = f"Device code has already been {info['status']}."
                info = None
        return HTMLResponse(
            render_device_page(
                principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                csrf=str(sess["csrf"]),
                user_code=user_code,
                device_info=info,
                error=err,
            ),
            headers=_no_store,
        )

    async def device_post(request: Request) -> Any:
        sess = _read_session(request)
        if sess is None:
            return HTMLResponse(render_status_page("Session Expired", "Please sign in again.", is_error=True), status_code=401)
        form = await _parse_request_params(request)
        csrf = str(form.get("csrf") or "")
        if not csrf or not hmac.compare_digest(csrf, str(sess.get("csrf") or "")):
            return HTMLResponse(render_status_page("Forbidden", "Invalid CSRF token.", is_error=True), status_code=403)
        user_code = str(form.get("user_code") or "").strip().upper()
        approve = form.get("decision") == "approve"
        try:
            res = auth_store.decide_device_code(user_code, str(sess["principal_id"]), approve=approve)
        except ValueError as exc:
            return HTMLResponse(
                render_device_page(
                    principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                    csrf=str(sess["csrf"]),
                    user_code=user_code,
                    error=str(exc),
                ),
                status_code=400,
                headers=_no_store,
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
            headers=_no_store,
        )

    async def oauth_token(request: Request) -> JSONResponse:
        params = await _parse_request_params(request)
        grant_type = str(params.get("grant_type") or "").strip()
        if grant_type == "authorization_code":
            code = str(params.get("code") or "")
            client_id = str(params.get("client_id") or "")
            redirect_uri = str(params.get("redirect_uri") or "")
            code_verifier = str(params.get("code_verifier") or "")
            try:
                redeemed = auth_store.redeem_authorization_code(code, client_id, redirect_uri, code_verifier)
            except (ValueError, PermissionError) as exc:
                return JSONResponse({"error": "invalid_grant", "error_description": str(exc)}, status_code=400, headers=_no_store)
            client = auth_store.get_oauth_client(client_id)
            label = client["client_name"] if client else client_id
            tokens = _issue_oauth_tokens(
                principal_id=redeemed["principal_id"],
                label=label,
                scopes=redeemed["scopes"],
                client_id=client_id,
            )
            return JSONResponse(tokens, status_code=200, headers=_no_store)

        if grant_type == "refresh_token":
            refresh_token = str(params.get("refresh_token") or "")
            client_id = str(params.get("client_id") or "").strip() or None
            try:
                rotated = auth_store.rotate_refresh_token(
                    refresh_token,
                    client_id=client_id,
                    ttl_seconds=settings.oauth_refresh_ttl,
                )
            except (ValueError, PermissionError) as exc:
                return JSONResponse({"error": "invalid_grant", "error_description": str(exc)}, status_code=400, headers=_no_store)
            access = auth_store.create_token(
                principal_slug_or_id=rotated["principal_id"],
                label=rotated["label"],
                scopes=rotated["scopes"],
                ttl_seconds=settings.oauth_access_ttl,
            )
            return JSONResponse(
                {
                    "access_token": access["token"],
                    "token_type": "Bearer",
                    "expires_in": settings.oauth_access_ttl,
                    "refresh_token": rotated["refresh_token"],
                    "scope": " ".join(rotated["scopes"]),
                },
                status_code=200,
                headers=_no_store,
            )

        if grant_type == DEVICE_GRANT_TYPE:
            device_code = str(params.get("device_code") or "")
            client_id = str(params.get("client_id") or "").strip() or None
            polled = auth_store.poll_device_code(device_code, client_id=client_id)
            if "error" in polled:
                return JSONResponse({"error": polled["error"]}, status_code=400, headers=_no_store)
            tokens = _issue_oauth_tokens(
                principal_id=polled["principal_id"],
                label=polled["client_name"],
                scopes=polled["scopes"],
                client_id=polled["client_id"],
            )
            return JSONResponse(tokens, status_code=200, headers=_no_store)

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400, headers=_no_store)

    async def oauth_revoke(request: Request) -> JSONResponse:
        params = await _parse_request_params(request)
        token_val = str(params.get("token") or "").strip()
        if token_val:
            auth_store.revoke_token_by_plaintext(token_val)
        return JSONResponse({"revoked": True}, status_code=200, headers=_no_store)

    async def devices_get(request: Request) -> Any:
        sess = _read_session(request)
        if sess is None:
            return RedirectResponse(
                f"/login?{urllib.parse.urlencode({'next': '/devices'})}",
                status_code=302,
                headers=_no_store,
            )
        is_admin = sess.get("role") == "admin"
        target_principal = None if is_admin else str(sess["principal_id"])
        tokens = auth_store.list_tokens(principal_slug_or_id=target_principal, include_revoked=False)
        refresh = auth_store.list_refresh_tokens(principal_slug_or_id=target_principal, include_revoked=False)
        return HTMLResponse(
            render_devices_page(
                principal_label=f"{sess['display_name']} ({sess['principal_slug']})",
                csrf=str(sess["csrf"]),
                tokens=tokens,
                refresh_tokens=refresh,
                is_admin=is_admin,
                message=request.query_params.get("msg", ""),
            ),
            headers=_no_store,
        )

    async def devices_token_post(request: Request) -> Any:
        sess = _read_session(request)
        if sess is None:
            return HTMLResponse(
                render_status_page("Session Expired", "Please sign in again.", is_error=True),
                status_code=401,
                headers=_no_store,
            )
        form = await _parse_request_params(request)
        csrf = str(form.get("csrf") or "")
        if not csrf or not hmac.compare_digest(csrf, str(sess.get("csrf") or "")):
            return HTMLResponse(
                render_status_page("Forbidden", "Invalid CSRF token.", is_error=True),
                status_code=403,
                headers=_no_store,
            )
        is_admin = sess.get("role") == "admin"
        target_principal = None if is_admin else str(sess["principal_id"])
        label = str(form.get("label") or "").strip()
        raw_scopes = str(form.get("scopes") or "read write")
        raw_days = str(form.get("expires_days") or "").strip()

        def _render_err(msg: str) -> HTMLResponse:
            tokens = auth_store.list_tokens(principal_slug_or_id=target_principal, include_revoked=False)
            refresh = auth_store.list_refresh_tokens(principal_slug_or_id=target_principal, include_revoked=False)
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
                headers=_no_store,
            )

        if not label or len(label) > 100:
            return _render_err("Please enter a token label (1–100 characters).")

        scope_parts = [p for p in raw_scopes.replace(",", " ").split() if p]
        try:
            scopes_set = normalize_scopes(scope_parts or ["read", "write"])
        except ValueError as exc:
            return _render_err(str(exc))

        if not is_admin and "admin" in scopes_set:
            return HTMLResponse(
                render_status_page("Forbidden", "Only admins can create admin-scoped tokens.", is_error=True),
                status_code=403,
                headers=_no_store,
            )

        ttl_seconds: int | None = None
        if raw_days:
            try:
                days = int(raw_days)
            except ValueError:
                return _render_err("Invalid expiration value.")
            if days < 1 or days > 3650:
                return _render_err("Expiration must be between 1 and 3650 days.")
            ttl_seconds = days * 86400

        created = auth_store.create_token(
            str(sess["principal_id"]),
            label,
            scopes=sorted(scopes_set),
            ttl_seconds=ttl_seconds,
        )
        tokens = auth_store.list_tokens(principal_slug_or_id=target_principal, include_revoked=False)
        refresh = auth_store.list_refresh_tokens(principal_slug_or_id=target_principal, include_revoked=False)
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
            headers=_no_store,
        )

    async def devices_revoke_post(request: Request) -> Any:
        sess = _read_session(request)
        if sess is None:
            return HTMLResponse(render_status_page("Session Expired", "Please sign in again.", is_error=True), status_code=401)
        form = await _parse_request_params(request)
        csrf = str(form.get("csrf") or "")
        if not csrf or not hmac.compare_digest(csrf, str(sess.get("csrf") or "")):
            return HTMLResponse(render_status_page("Forbidden", "Invalid CSRF token.", is_error=True), status_code=403)
        kind = str(form.get("kind") or "")
        tid = str(form.get("id") or "").strip()
        is_admin = sess.get("role") == "admin"
        if kind == "access":
            allowed = True
            if not is_admin:
                mine = auth_store.list_tokens(principal_slug_or_id=str(sess["principal_id"]))
                allowed = any(t["id"] == tid for t in mine)
            if not allowed:
                return HTMLResponse(render_status_page("Forbidden", "Cannot revoke another user's token.", is_error=True), status_code=403)
            try:
                auth_store.revoke_token(tid)
            except KeyError:
                pass
        elif kind == "refresh":
            ok = auth_store.revoke_refresh_token(tid, principal_id=None if is_admin else str(sess["principal_id"]))
            if not ok and not is_admin:
                return HTMLResponse(render_status_page("Forbidden", "Cannot revoke another user's session.", is_error=True), status_code=403)
        return RedirectResponse("/devices?msg=Device+revoked.", status_code=302, headers=_no_store)

    routes = [
        Route("/healthz", healthz, methods=["GET"]),
        Route("/auth/pair", pair_device, methods=["POST"]),
        Route("/assets/upload", upload_asset, methods=["POST"]),
        Route("/assets/signed/{token}", download_signed, methods=["GET"]),
    ]
    if settings.oauth_enabled:
        routes.extend(
            [
                Route("/.well-known/oauth-protected-resource", well_known_protected, methods=["GET"]),
                Route("/.well-known/oauth-protected-resource/mcp", well_known_protected, methods=["GET"]),
                Route("/.well-known/oauth-authorization-server", well_known_auth_server, methods=["GET"]),
                Route("/oauth/register", oauth_register, methods=["POST"]),
                Route("/oauth/authorize", oauth_authorize_get, methods=["GET"]),
                Route("/oauth/authorize", oauth_authorize_post, methods=["POST"]),
                Route("/oauth/token", oauth_token, methods=["POST"]),
                Route("/oauth/revoke", oauth_revoke, methods=["POST"]),
                Route("/oauth/device/code", oauth_device_code, methods=["POST"]),
                Route("/oauth/google/start", google_start, methods=["GET"]),
                Route("/oauth/google/callback", google_callback, methods=["GET"]),
                Route("/login", login_get, methods=["GET"]),
                Route("/login", login_post, methods=["POST"]),
                Route("/logout", logout_post, methods=["POST"]),
                Route("/device", device_get, methods=["GET"]),
                Route("/device", device_post, methods=["POST"]),
                Route("/devices", devices_get, methods=["GET"]),
                Route("/devices/token", devices_token_post, methods=["POST"]),
                Route("/devices/revoke", devices_revoke_post, methods=["POST"]),
            ]
        )
    routes.append(Mount("/", app=mcp_app))

    app = Starlette(
        routes=routes,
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
        public_url=settings.public_url,
        oauth_enabled=settings.oauth_enabled,
    )
    return app
