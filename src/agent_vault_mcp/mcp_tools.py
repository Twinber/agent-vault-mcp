"""MCPServer tool definitions, scope enforcement middleware, and origin-memory helpers."""

from __future__ import annotations

import base64
import binascii
import logging
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult, TextContent

from . import __version__
from .audit_log import audit_event
from .auth import AuthContext, required_scope_for_tool
from .config import Settings
from .multiuser import (
    DEFAULT_OWNER_ID,
    get_active_auth,
    is_admin_context,
    normalize_resource_type,
    reset_active_auth,
    set_active_auth,
)
from .protocols import AssetStoreProtocol, AuthStoreProtocol, MemoryStoreProtocol

logger = logging.getLogger(__name__)


class _ScopeEnforcementMiddleware:
    """MCP server middleware enforcing fail-closed auth context and per-tool required scopes."""

    async def __call__(self, ctx: Any, call_next: Any) -> Any:
        req = getattr(ctx, "request", None)
        state = getattr(req, "state", None) if req is not None else None
        auth_ctx: AuthContext | None = getattr(state, "auth", None) if state is not None else None
        if auth_ctx is None:
            auth_ctx = get_active_auth()

        if ctx.method == "tools/call":
            params = ctx.params if isinstance(ctx.params, dict) else {}
            tool_name = str(params.get("name") or "")
            if auth_ctx is None:
                audit_event(
                    "mcp.tool_denied",
                    outcome="denied",
                    detail={"tool": tool_name, "reason": "missing_auth_context"},
                )
                return CallToolResult(
                    content=[
                        TextContent(
                            type="text",
                            text="Unauthorized: authentication context is required for MCP tool calls.",
                        )
                    ],
                    is_error=True,
                )
            needed = required_scope_for_tool(tool_name)
            if not auth_ctx.has_scope(needed):
                logger.warning(
                    "Denied MCP tool '%s' for principal '%s' (token '%s'): requires '%s' scope",
                    tool_name,
                    auth_ctx.principal_slug,
                    auth_ctx.token_label,
                    needed,
                )
                audit_event(
                    "mcp.tool_denied",
                    outcome="denied",
                    actor=auth_ctx.principal_slug,
                    detail={"tool": tool_name, "required_scope": needed},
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


def _caller_context() -> tuple[str, bool, str]:
    """Return (principal_id_for_read, is_admin, owner_id_for_write) fail-closed from active context."""
    auth_ctx = get_active_auth()
    if auth_ctx is None or not (auth_ctx.principal_id or "").strip():
        raise PermissionError("Authentication required: missing active caller context")
    admin = is_admin_context(auth_ctx)
    pid = auth_ctx.principal_id.strip()
    return pid, admin, pid


def _strip_untrusted_media_metadata(media_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop client-supplied hash/size fields so stores always recompute truth from disk."""
    cleaned: list[dict[str, Any]] = []
    for item in media_items or []:
        if not isinstance(item, dict):
            raise ValueError("Each item in media_items must be an object")
        sanitized = {k: v for k, v in item.items() if k not in ("sha256", "size_bytes")}
        cleaned.append(sanitized)
    return cleaned


def create_mcp_server(
    memory: MemoryStoreProtocol,
    assets: AssetStoreProtocol,
    settings: Settings,
    auth_store: AuthStoreProtocol | None = None,
) -> MCPServer:
    """Create and configure the MCPServer instance with all memory and asset tools."""

    def _resolve_principal_id(principal_slug: str, *, reject_disabled: bool = False) -> tuple[str, str]:
        if auth_store is None:
            raise RuntimeError("Auth store is not configured for principal lookup")
        slug = (principal_slug or "").strip().lower()
        if not slug:
            raise ValueError("principal_slug must not be empty")
        principal = auth_store.get_principal_by_slug(slug)
        if principal is None:
            raise ValueError(f"Principal not found: '{principal_slug}'")
        if reject_disabled and principal.get("disabled_at"):
            raise ValueError(f"Cannot grant access to disabled principal: '{principal_slug}'")
        return str(principal["id"]), str(principal["slug"])

    def _require_owner_or_admin(resource_type: str, resource_uid: str) -> tuple[str, dict[str, Any], Any]:
        rtype = normalize_resource_type(resource_type)
        caller_id, is_admin, _ = _caller_context()
        store: Any = memory if rtype == "memory" else assets
        generic_err = f"Forbidden: {rtype} not found or caller lacks permission to manage grants."
        try:
            resource = store.get(resource_uid, principal_id=caller_id, is_admin=is_admin)
        except (KeyError, PermissionError, ValueError) as exc:
            raise PermissionError(generic_err) from exc
        owner = str(resource.get("owner_id") or DEFAULT_OWNER_ID)
        if not is_admin and caller_id != owner:
            raise PermissionError(generic_err)
        return rtype, resource, store

    mcp = MCPServer(
        name="agent-vault",
        title="Agent Vault MCP",
        description=(
            "Self-hosted MCP server providing hybrid episodic memory (FTS + vector RRF, "
            "semantic dedup, kNN graph links, immutable supersede chains, per-user strict scopes "
            "and tags) and a unified visibility-controlled multimedia/document/code asset vault."
        ),
        instructions=(
            "Use memory_index or memory_digest before memory_search, memory_related, and memory_get. "
            "Scopes and tags are strictly enforced per user: call vault_scopes and vault_tags before "
            "writing to reuse existing entries. NEVER call vault_scope_manage or vault_tag_manage "
            "without first asking the user and receiving explicit confirmation. "
            "Use memory_append to record durable events idempotently (timestamps are normalized to UTC), "
            "memory_supersede to revise history without overwriting it, and memory_link_asset / "
            "memory_unlink_asset to connect memories with assets when relevant. "
            "Standalone assets do not create synthetic memories. "
            "Use asset_list or asset_search before asset_get, asset_upload for direct small uploads, "
            "and asset_signed_url when a download link is needed (visibility='public' is required for public_only=True)."
        ),
        version=__version__,
        middleware=[_ScopeEnforcementMiddleware()],
    )

    @mcp.tool()
    def memory_index(
        limit: int = 30,
        offset: int = 0,
        scope: str | None = None,
        include_superseded: bool = False,
        tag: str | None = None,
    ) -> dict[str, Any]:
        """Return a fast, low-token index of memories (total count, scopes breakdown, and uid/ts/scope/title list without bodies)."""
        principal_id, is_admin, _ = _caller_context()
        return memory.index(
            limit=limit,
            offset=offset,
            scope=scope,
            include_superseded=include_superseded,
            tag=tag,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def memory_digest(budget: int = 400) -> dict[str, Any]:
        """Return a compact startup digest (1 random older memory + up to 3 recent memories)."""
        principal_id, is_admin, _ = _caller_context()
        return memory.digest(
            budget=budget,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def memory_search(
        query: str,
        limit: int = 8,
        mode: str = "relevant",
        scope: str | None = None,
        include_superseded: bool = False,
        tag: str | None = None,
    ) -> dict[str, Any]:
        """Search episodic memory (hybrid FTS + vector RRF on PostgreSQL or SQLite with memory_vec).

        Args:
            query: Search terms.
            limit: Maximum number of results (1-25).
            mode: 'relevant' (default: hybrid if embeddings configured, else lexical), 'hybrid', 'semantic', 'lexical', or 'recent'.
            scope: Optional scope filter (e.g. 'journal', 'technical', 'project', 'personal').
            include_superseded: Include memories that have been superseded by newer revisions.
            tag: Optional normalized tag filter.
        """
        principal_id, is_admin, _ = _caller_context()
        return memory.search(
            query=query,
            limit=limit,
            mode=mode,
            scope=scope,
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
        visible_links: list[dict[str, Any]] = []
        for link in links:
            if not isinstance(link, dict):
                continue
            a_uid = str(link.get("asset_uid") or "")
            summary = summaries.get(a_uid)
            if summary is None:
                continue
            visible_links.append(link)
            enriched_assets.append(
                {
                    **summary,
                    "role": link.get("role", "attachment"),
                    "linked_at": link.get("created_at"),
                }
            )
        mem["asset_links"] = visible_links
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
        include_superseded: bool = False,
    ) -> dict[str, Any]:
        """Retrieve semantically linked memories from the memory graph (or live kNN fallback)."""
        principal_id, is_admin, _ = _caller_context()
        return memory.related(
            uid=uid,
            limit=limit,
            min_similarity=min_similarity,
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
        include_superseded: bool = False,
    ) -> dict[str, Any]:
        """Return visible memory nodes and deduplicated semantic graph edges in a single query."""
        principal_id, is_admin, _ = _caller_context()
        return memory.graph(
            scope=scope,
            limit=limit,
            min_similarity=min_similarity,
            max_edges_per_node=max_edges_per_node,
            include_superseded=include_superseded,
            principal_id=principal_id,
            is_admin=is_admin,
        )

    @mcp.tool()
    def memory_append(
        title: str,
        body: str,
        scope: str,
        ts: str | None = None,
        idempotency_key: str | None = None,
        on_duplicate: str = "warn",
        dedup_threshold: float | None = None,
        tags: list[str] | None = None,
        visibility: str = "private",
    ) -> dict[str, Any]:
        """Append a new episodic memory idempotently using one of the user's configured scopes and tags."""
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
        if visibility is not None and not is_admin:
            existing = memory.get(target_uid, principal_id=principal_id, is_admin=False)
            owner = str(existing.get("owner_id") or DEFAULT_OWNER_ID)
            if principal_id != owner and visibility.strip().lower() != str(existing.get("visibility") or "private"):
                raise PermissionError("Forbidden: only the owner or an admin can change memory visibility.")

        validated_attach: list[str] | None = None
        if attach_asset_uids is not None:
            validated_attach = []
            for raw_uid in attach_asset_uids:
                a_uid = str(raw_uid or "").strip()
                if not a_uid:
                    continue
                asset = assets.get(a_uid, principal_id=principal_id, is_admin=is_admin)
                validated_attach.append(str(asset["uid"]))

        res = dict(
            memory.supersede(
                target_uid=target_uid,
                title=title,
                body=body,
                scope=scope,
                ts=ts,
                tags=tags,
                attach_asset_uids=validated_attach,
                detach_asset_uids=detach_asset_uids,
                replace_assets=replace_assets,
                src="mcp",
                visibility=visibility,
                principal_id=principal_id,
                is_admin=is_admin,
            )
        )
        raw_asset_uids = res.get("asset_uids")
        if raw_asset_uids and not is_admin:
            visible = assets.get_summaries_by_uids(
                [str(u) for u in raw_asset_uids if u],
                principal_id=principal_id,
                is_admin=False,
            )
            res["asset_uids"] = [u for u in raw_asset_uids if str(u) in visible]
        return res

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
    def vault_scopes() -> dict[str, Any]:
        """List allowed scopes and their descriptions for the authenticated user."""
        _, _, owner_id = _caller_context()
        return memory.list_scopes(owner_id=owner_id)

    @mcp.tool()
    def vault_scope_manage(
        action: str,
        name: str,
        description: str = "",
        target_name: str | None = None,
    ) -> dict[str, Any]:
        """Manage the authenticated user's scopes (action: 'create', 'update', 'merge', or 'delete').

        CRITICAL: NEVER call this tool without first asking the user and receiving explicit human confirmation.
        """
        _, _, owner_id = _caller_context()
        act = (action or "").strip().lower()
        if act == "create":
            return memory.create_scope(owner_id, name, description=description)
        if act == "update":
            return memory.update_scope(owner_id, name, description=description)
        if act == "merge":
            if not target_name or not target_name.strip():
                raise ValueError("target_name is required when action='merge'")
            return memory.merge_scope(owner_id, name, target_name)
        if act == "delete":
            return memory.delete_scope(owner_id, name)
        raise ValueError("action must be one of: create, update, merge, delete")

    @mcp.tool()
    def vault_tags(limit: int = 50) -> dict[str, Any]:
        """List the authenticated user's allowed tags with combined memory and asset counts."""
        _, _, owner_id = _caller_context()
        asset_counts = assets.tag_counts(owner_id=owner_id)
        return memory.list_tags(
            limit=limit,
            owner_id=owner_id,
            extra_tag_counts=asset_counts,
        )

    @mcp.tool()
    def vault_tag_manage(
        action: str,
        tag: str,
        description: str = "",
        target_tag: str | None = None,
    ) -> dict[str, Any]:
        """Manage the authenticated user's allowed tags across memories and assets (action: 'create', 'update', 'merge', or 'delete').

        CRITICAL: NEVER call this tool without first asking the user and receiving explicit human confirmation.
        """
        _, _, owner_id = _caller_context()
        act = (action or "").strip().lower()
        if act == "create":
            return memory.create_tag(owner_id, tag, description=description)
        if act == "update":
            return memory.update_tag(owner_id, tag, description=description)
        if act == "merge":
            if not target_tag or not target_tag.strip():
                raise ValueError("target_tag is required when action='merge'")
            mem_res = memory.merge_tag(owner_id, tag, target_tag)
            assets_updated = assets.rename_tag(tag, target_tag, owner_id=owner_id)
            return {**mem_res, "assets_updated": assets_updated}
        if act == "delete":
            mem_res = memory.delete_tag(owner_id, tag)
            assets_updated = assets.delete_tag(tag, owner_id=owner_id)
            return {**mem_res, "assets_updated": assets_updated}
        raise ValueError("action must be one of: create, update, merge, delete")

    @mcp.tool()
    def resource_grant(
        resource_type: str,
        resource_uid: str,
        principal_slug: str,
        permission: str = "read",
    ) -> dict[str, Any]:
        """Grant explicit read or write access on a memory or asset to a principal (owner or admin only)."""
        rtype, resource, store = _require_owner_or_admin(resource_type, resource_uid)
        grantee_id, resolved_slug = _resolve_principal_id(principal_slug, reject_disabled=True)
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
        grantee_id, resolved_slug = _resolve_principal_id(principal_slug, reject_disabled=False)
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
        tag: str | None = None,
        kind: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List cataloged assets, optionally filtered by tag or kind."""
        principal_id, is_admin, _ = _caller_context()
        return assets.list_entries(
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
        kind: str | None = None,
        tag: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Search cataloged assets (hybrid FTS + vector RRF on PostgreSQL, or FTS5 on SQLite)."""
        principal_id, is_admin, _ = _caller_context()
        return assets.search(
            query=query,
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
        unless asset visibility is 'public'.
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
        include 'role', 'label', and 'mime_type'. Client-supplied hashes/sizes are ignored and
        recomputed from disk. Non-admins may only register files inside their own directory.
        """
        principal_id, is_admin, owner_id = _caller_context()
        validated_tags = memory.validate_tags(tags, owner_id=owner_id)
        sanitized_items = _strip_untrusted_media_metadata(media_items)
        res = dict(
            assets.register(
                title=title,
                media_items=sanitized_items,
                description=description,
                tags=validated_tags,
                ts=ts,
                kind=kind,
                owner_id=owner_id,
                visibility=visibility,
                is_admin=is_admin,
            )
        )
        linked_uid: str | None = None
        if memory_uid:
            link_res = memory.link_asset(
                memory_uid,
                res["uid"],
                role="attachment",
                principal_id=principal_id,
                is_admin=is_admin,
            )
            linked_uid = str(link_res.get("memory_uid", memory_uid) if isinstance(link_res, dict) else memory_uid)
        res["linked_memory_uid"] = linked_uid
        return res

    @mcp.tool()
    def asset_upload(
        filename: str,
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
        """Upload a small file directly via MCP (UTF-8 text or base64), register it, and optionally link it to a memory.

        Provide exactly one of content_text or content_base64. Enforces AGENT_VAULT_MAX_MCP_UPLOAD_BYTES.
        Standalone assets do not create synthetic memories.
        """
        principal_id, is_admin, owner_id = _caller_context()
        validated_tags = memory.validate_tags(tags, owner_id=owner_id)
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
            filename=filename,
            data=data,
            mime_type=mime_type,
            owner_id=owner_id,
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
                media_items=[media_item],
                description=description,
                tags=validated_tags,
                ts=ts,
                kind=kind,
                owner_id=owner_id,
                visibility=visibility,
                is_admin=is_admin,
                cleanup_on_error=True,
            )
        )
        linked_uid: str | None = None
        if memory_uid:
            link_res = memory.link_asset(
                memory_uid,
                reg["uid"],
                role="attachment",
                principal_id=principal_id,
                is_admin=is_admin,
            )
            linked_uid = str(link_res.get("memory_uid", memory_uid) if isinstance(link_res, dict) else memory_uid)
        return {
            **reg,
            "rel_path": saved["rel_path"],
            "mime_type": saved["mime_type"],
            "sha256": saved["sha256"],
            "size_bytes": saved["size_bytes"],
            "linked_memory_uid": linked_uid,
        }

    return mcp
