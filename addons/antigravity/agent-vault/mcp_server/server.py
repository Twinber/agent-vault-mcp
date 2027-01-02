#!/usr/bin/env python3
"""
Agent Vault — Client-Agnostic All-in-One MCP Plugin for Antigravity.

Connects to any self-hosted Agent Vault MCP server (https://github.com/Twinber/agent-vault-mcp)
via the active in-app profile (`${PLUGIN_DATA}/profiles.json`), providing:
  1. Interactive Viewer (`agent_vault_open` + app-only UI tools):
     - Episodic Memory with hybrid FTS + vector RRF search, visibility badges,
       temporal navigation, semantic links, and a 3D Semantic Constellation graph.
     - Unified Asset Vault with kind filters, clickable shared tags, safe previews,
       loopback Range (206) streaming, and bi-directional memory <-> asset links.
     - Visual Taxonomy Manager for per-user scopes and tags.
  2. Full Agent MCP Toolset (model-visible, routed through the active profile):
     - Memory, taxonomy (human-confirmation gated), grants, and asset tools
       including local-file `asset_upload(file_path=...)` and SHA-256 verified
       `asset_download(...)`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import mimetypes
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

# Allow sibling imports regardless of cwd
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cache import (  # noqa: E402
    LRUTTLCache,
    enforce_dir_quota,
    ensure_private_dir,
    get_path_lock,
    resolve_within,
    sanitize_sha256_prefix,
)
from media_server import LocalMediaServer  # noqa: E402
from profiles import (  # noqa: E402
    DEFAULT_CLIENT_ID,
    ProfileStore,
    poll_device_flow,
    redeem_pairing_code,
    refresh_access_token,
    start_device_flow,
    validate_profile_id,
    verify_connection,
)
from taxonomy import (  # noqa: E402
    ASSET_KINDS,
    classify_kind,
    infer_entry_kind,
    is_active_type,
    is_audio_ext,
    is_previewable_text,
    is_raster_image_ext,
    is_video_ext,
    language_for_path,
    normalize_kind_filter,
    normalize_tag_filter,
)
from thumbnails import make_thumb_data_uri, transcode_audio_preview  # noqa: E402
from vault_client import (  # noqa: E402
    SessionExpiredError,
    ToolNotFoundError,
    TransportError,
    UnauthorizedError,
    VaultMCPClient,
)

logger = logging.getLogger("agent_vault_app")

APP_URI = "ui://agent-vault/app.html"
APP_MIME = "text/html;profile=mcp-app"
APP_VERSION = "0.4.2"


def _configure_stdio_utf8() -> None:
    """Reconfigure stdio streams to UTF-8 so Windows cp1252 consoles never fail."""
    for stream_name, err_mode in (("stdin", "replace"), ("stdout", "strict"), ("stderr", "replace")):
        stream = getattr(sys, stream_name, None)
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors=err_mode)
            except (OSError, ValueError):
                pass
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        logger.warning("Ignoring invalid integer for %s=%r", name, raw)
        return default


MEDIA_CACHE_MAX_BYTES = _env_int("AGENT_VAULT_MEDIA_CACHE_MAX_BYTES", 256 * 1024 * 1024)
THUMB_CACHE_MAX_BYTES = _env_int("AGENT_VAULT_THUMB_CACHE_MAX_BYTES", 32 * 1024 * 1024)
MAX_VIDEO_THUMB_BYTES = _env_int("AGENT_VAULT_MAX_VIDEO_THUMB_BYTES", 4 * 1024 * 1024)


def _parse_data_dir() -> Path:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--data-dir", dest="data_dir", default="")
    args, _ = parser.parse_known_args()
    raw = (
        args.data_dir
        or os.environ.get("AGENT_VAULT_APP_DATA_DIR", "").strip()
        or str(Path.home() / ".cache" / "agent-vault-app")
    )
    return Path(raw).expanduser().resolve()


DATA_DIR = _parse_data_dir()
THUMB_CACHE_DIR = DATA_DIR / "thumbs"
MEDIA_CACHE_DIR = DATA_DIR / "media"
PROFILE_STORE = ProfileStore(DATA_DIR)

_VAULT_TLS = threading.local()
_VAULT_CLIENTS_LOCK = threading.Lock()
_REFRESH_LOCK = threading.Lock()
_ACTIVE_PROFILE_GEN = 0
_PROFILE_GENS: dict[str, int] = {}
_MEDIA_SERVER_REF: LocalMediaServer | None = None

_VAULT_ENTRY_CACHE: LRUTTLCache[dict[str, Any]] = LRUTTLCache(max_size=256, ttl_seconds=300.0)
_VAULT_THUMB_URI_CACHE: LRUTTLCache[str] = LRUTTLCache(max_size=256, ttl_seconds=600.0)
_VAULT_GRAPH_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_VAULT_GRAPH_LOCK = threading.Lock()

# Backward-compatible aliases exposed to helper callers/tests.
_classify_kind = classify_kind
_infer_entry_kind = infer_entry_kind


def clear_all_caches() -> None:
    """Clear all in-memory entry, thumbnail, and constellation graph caches."""
    _VAULT_ENTRY_CACHE.clear()
    _VAULT_THUMB_URI_CACHE.clear()
    with _VAULT_GRAPH_LOCK:
        _VAULT_GRAPH_CACHE["ts"] = 0.0
        _VAULT_GRAPH_CACHE["data"] = None


def _invalidate_profile(profile_id: str | None) -> None:
    """Bump generation for one profile without closing sockets held by other threads."""
    with _VAULT_CLIENTS_LOCK:
        if profile_id:
            _PROFILE_GENS[profile_id] = _PROFILE_GENS.get(profile_id, 0) + 1


def _reset_active_profile_state() -> None:
    """Bump profile generation, rotate media URL secret, and clear all in-memory caches.

    Avoids closing thread-local HTTPConnection sockets owned by other worker threads; each
    worker lazily closes and recreates its stale client on next checkout.
    """
    global _ACTIVE_PROFILE_GEN
    with _VAULT_CLIENTS_LOCK:
        _ACTIVE_PROFILE_GEN += 1
        _PROFILE_GENS.clear()
    ms = _MEDIA_SERVER_REF
    if ms is not None:
        ms.rotate_secret()
    clear_all_caches()


def _active_profile_id() -> str | None:
    active = PROFILE_STORE.get_active()
    if not active:
        return None
    try:
        return validate_profile_id(str(active["id"]))
    except ValueError:
        return None


def _active_media_cache_dir() -> Path:
    pid = _active_profile_id()
    if pid:
        return MEDIA_CACHE_DIR / pid
    return MEDIA_CACHE_DIR


def _active_thumb_cache_dir() -> Path:
    pid = _active_profile_id()
    if pid:
        return THUMB_CACHE_DIR / pid
    return THUMB_CACHE_DIR


def _get_vault_config_status() -> tuple[bool, str]:
    active = PROFILE_STORE.get_active()
    if not active:
        return False, "No vault profile is connected yet. Connect your first vault to get started."
    if not str(active.get("url") or "").strip() or not str(active.get("token") or "").strip():
        return False, "Active vault profile is missing URL or token."
    return True, ""


def _get_vault_client(profile: str | None = None) -> VaultMCPClient | None:
    target = PROFILE_STORE.resolve(profile)
    if not target:
        return None
    profile_id = str(target["id"])
    base_url = str(target["url"]).rstrip("/")
    if base_url.endswith("/mcp"):
        base_url = base_url[:-4]
    token = str(target["token"])
    with _VAULT_CLIENTS_LOCK:
        gen = _ACTIVE_PROFILE_GEN
        p_gen = _PROFILE_GENS.get(profile_id, 0)
    clients: dict[str, tuple[VaultMCPClient, int]] | None = getattr(_VAULT_TLS, "clients", None)
    cli_gen = getattr(_VAULT_TLS, "gen", -1)
    if clients is None or cli_gen != gen:
        if clients:
            for old_cli, _old_pg in list(clients.values()):
                try:
                    old_cli.close()
                except Exception as exc:
                    logger.debug("Error closing stale thread-local vault client: %s", exc)
        clients = {}
        _VAULT_TLS.clients = clients
        _VAULT_TLS.gen = gen
    existing = clients.get(profile_id)
    if existing is not None:
        cli, saved_pg = existing
        if saved_pg == p_gen and cli.token == token and cli.base_url == base_url:
            return cli
        try:
            cli.close()
        except Exception as exc:
            logger.debug("Error closing stale vault client for profile %s: %s", profile_id, exc)
        clients.pop(profile_id, None)
    cli = VaultMCPClient(base_url, token)
    cli._profile_id = profile_id  # type: ignore[attr-defined]
    clients[profile_id] = (cli, p_gen)
    return cli


def _close_all_vault_clients() -> None:
    clients: dict[str, tuple[VaultMCPClient, int]] | None = getattr(_VAULT_TLS, "clients", None)
    if clients:
        for cli, _pg in list(clients.values()):
            try:
                cli.close()
            except Exception as exc:
                logger.debug("Error closing vault client: %s", exc)
        clients.clear()


def _try_refresh_token(profile_id: str | None, failed_token: str) -> bool:
    with _REFRESH_LOCK:
        target = (
            PROFILE_STORE.get_by_id(profile_id)
            if profile_id
            else PROFILE_STORE.get_active()
        )
        if not target:
            return False
        current_token = str(target.get("token") or "").strip()
        if current_token and current_token != failed_token:
            # Another thread already rotated the token while we waited on _REFRESH_LOCK.
            return True
        rt = str(target.get("refresh_token") or "").strip()
        if not rt:
            return False
        pid = str(target["id"])
        base_url = str(target["url"])
        client_id = str(target.get("client_id") or DEFAULT_CLIENT_ID).strip() or DEFAULT_CLIENT_ID
        try:
            refreshed = refresh_access_token(base_url, rt, client_id=client_id)
        except Exception as exc:
            logger.warning("Failed refreshing token for profile %s: %s", pid, exc)
            return False
        PROFILE_STORE.update_tokens(
            pid,
            str(refreshed["access_token"]),
            refresh_token=str(refreshed.get("refresh_token") or rt),
        )
        active = PROFILE_STORE.get_active()
        if active and str(active.get("id")) == pid:
            _reset_active_profile_state()
        else:
            _invalidate_profile(pid)
        return True


def _try_refresh_active_token(failed_token: str) -> bool:
    return _try_refresh_token(None, failed_token)


def _vault_call(
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    profile: str | None = None,
) -> dict[str, Any]:
    cli = _get_vault_client(profile=profile)
    if cli is None:
        raise RuntimeError(
            "No vault profile is connected yet. Connect a vault in Agent Vault first."
        )
    failed_token = str(getattr(cli, "token", "") or "")
    target_pid: str | None = getattr(cli, "_profile_id", None)
    try:
        return cli.call_tool(tool_name, arguments or {})
    except UnauthorizedError as exc:
        if _try_refresh_token(target_pid, failed_token):
            refreshed_cli = _get_vault_client(profile=profile)
            if refreshed_cli is not None:
                return refreshed_cli.call_tool(tool_name, arguments or {})
        raise RuntimeError(
            "Authentication failed (HTTP 401). Reconnect this vault profile or update its token."
        ) from exc
    except (SessionExpiredError, TransportError) as exc:
        logger.info("Retrying %s once after session/transport issue: %s", tool_name, exc)
        cli.session_id = None
        return cli.call_tool(tool_name, arguments or {})


def _vault_upload_file(file_path: Path, *, profile: str | None = None) -> dict[str, Any]:
    cli = _get_vault_client(profile=profile)
    if cli is None:
        raise RuntimeError(
            "No vault profile is connected yet. Connect a vault in Agent Vault first."
        )
    failed_token = str(getattr(cli, "token", "") or "")
    target_pid: str | None = getattr(cli, "_profile_id", None)
    try:
        return cli.upload_file(file_path)
    except UnauthorizedError as exc:
        if _try_refresh_token(target_pid, failed_token):
            refreshed_cli = _get_vault_client(profile=profile)
            if refreshed_cli is not None:
                return refreshed_cli.upload_file(file_path)
        raise RuntimeError(
            "Authentication failed (HTTP 401). Reconnect this vault profile or update its token."
        ) from exc


def _is_unknown_param_error(err: Exception) -> bool:
    msg = str(err).lower()
    return any(
        needle in msg
        for needle in (
            "unexpected keyword",
            "extra_forbidden",
            "unexpected argument",
            "unknown parameter",
            "unknown argument",
            "additional properties",
            "got an unexpected",
        )
    )


def _vault_call_compat(
    tool_name: str,
    arguments: dict[str, Any],
    optional_keys: tuple[str, ...],
) -> tuple[dict[str, Any], bool]:
    """Call a remote tool, retrying without v0.4.0 optional args on v0.3.0 servers."""
    present = [k for k in optional_keys if k in arguments]
    try:
        return _vault_call(tool_name, arguments), False
    except RuntimeError as exc:
        if not present or not _is_unknown_param_error(exc):
            raise
        trimmed = {k: v for k, v in arguments.items() if k not in optional_keys}
        return _vault_call(tool_name, trimmed), True


def _is_media_allowed(target: Path) -> bool:
    root = _active_media_cache_dir()
    resolved = resolve_within(root, target)
    return resolved is not None and resolved.is_file()


def _build_local_media_path(media_id: int, rel_path: str, sha256: str = "") -> Path:
    mid = int(media_id)
    if mid <= 0:
        raise ValueError("media_id must be a positive integer")
    raw_name = Path(str(rel_path or "")).name
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", raw_name).lstrip(".") or f"media_{mid}"
    if "\x00" in str(rel_path or "") or "\x00" in str(sha256 or ""):
        raise ValueError("Invalid null byte in media identifier")
    key = sanitize_sha256_prefix(sha256, str(mid), length=12)
    root = _active_media_cache_dir()
    candidate = root / f"{mid}_{key}_{safe_name}"
    resolved = resolve_within(root, candidate)
    if resolved is None:
        raise ValueError("Resolved media path escapes cache directory")
    return resolved


def _ensure_media_local(
    media_id: int,
    rel_path: str,
    sha256: str = "",
    *,
    max_bytes: int | None = None,
) -> Path:
    # Validate and confine path strictly BEFORE touching filesystem or creating directories.
    root = _active_media_cache_dir()
    local_path = _build_local_media_path(media_id, rel_path, sha256)
    mid = int(media_id)
    key = sanitize_sha256_prefix(sha256, str(mid), length=12)
    lock = get_path_lock(f"media:{root.name}:{mid}:{key}")

    with lock:
        if local_path.is_file() and local_path.stat().st_size > 0:
            try:
                now = time.time()
                os.utime(local_path, (now, local_path.stat().st_mtime))
            except OSError as exc:
                logger.debug("Could not touch atime for %s: %s", local_path, exc)
            return local_path

        ensure_private_dir(root)
        signed = _vault_call(
            "asset_signed_url",
            {"media_id": mid, "public_only": False, "ttl_seconds": 300},
        )
        cli = _get_vault_client()
        if cli is None:
            raise RuntimeError("Agent Vault client unavailable")
        downloaded = cli.download_signed(signed["url"], local_path, max_bytes=max_bytes)
        enforce_dir_quota(root, MEDIA_CACHE_MAX_BYTES, exclude=downloaded)
        return downloaded


def _asset_get_cached(uid: str) -> dict[str, Any]:
    cached = _VAULT_ENTRY_CACHE.get(uid)
    if cached is not None:
        return cached
    entry = _vault_call("asset_get", {"uid": uid})
    _VAULT_ENTRY_CACHE.set(uid, entry)
    return entry


def _excerpt(text: str, max_len: int = 160) -> str:
    clean = re.sub(r"\s+", " ", (text or "")).strip()
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 1].rstrip() + "…"


def _make_thumb_data_uri(
    file_path: str,
    max_w: int = 384,
    max_h: int = 240,
    quality: int = 76,
) -> str:
    return make_thumb_data_uri(
        file_path,
        media_root=_active_media_cache_dir(),
        thumb_cache_dir=_active_thumb_cache_dir(),
        max_cache_bytes=THUMB_CACHE_MAX_BYTES,
        max_w=max_w,
        max_h=max_h,
        quality=quality,
    )


def _normalize_top_tags(raw_top_tags: Any, fallback_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(raw_top_tags, list) and raw_top_tags:
        out: list[dict[str, Any]] = []
        for item in raw_top_tags:
            if isinstance(item, dict) and item.get("tag"):
                out.append({"tag": str(item["tag"]), "count": int(item.get("count", 0))})
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                out.append({"tag": str(item[0]), "count": int(item[1])})
        if out:
            return out
    counts: dict[str, int] = {}
    for m in fallback_items:
        for t in (m.get("tags") or []):
            key = str(t).strip().lower()
            if key:
                counts[key] = counts.get(key, 0) + 1
    return [
        {"tag": k, "count": v}
        for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
    ]


# ============================================================================
# Data Providers (exclusively backed by remote/local Agent Vault MCP server)
# ============================================================================


def _memory_entry_from_index(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "uid": r["uid"],
        "ts": r["ts"],
        "scope": r["scope"],
        "visibility": str(r.get("visibility") or "private"),
        "status": str(r.get("status") or "active"),
        "supersedes_uid": r.get("supersedes_uid") or None,
        "superseded_by_uid": r.get("superseded_by_uid") or None,
        "tags": [str(t) for t in (r.get("tags") or [])],
        "title": r["title"],
        "excerpt": "",
        "matched_by": [],
        "vector_similarity": None,
    }


def memory_list(
    scope: str = "all",
    query: str = "",
    limit: int = DEFAULT_PAGE_SIZE,
    offset: int = 0,
    include_superseded: bool = False,
    tag: str = "",
) -> dict[str, Any]:
    scope_arg = scope.strip() if (scope and scope != "all") else None
    tag_arg = _normalize_tag_filter(tag)
    req_limit = max(1, min(int(limit or DEFAULT_PAGE_SIZE), MAX_PAGE_SIZE))
    req_offset = max(0, int(offset or 0))

    degraded = None
    strategy = None
    scopes: list[dict[str, Any]] = []
    raw_top_tags: Any = []

    if query and query.strip():
        search_args: dict[str, Any] = {
            "query": query.strip(),
            "limit": min(req_limit, 50),
            "mode": "relevant",
            "scope": scope_arg,
        }
        if include_superseded:
            search_args["include_superseded"] = True
        if tag_arg:
            search_args["tag"] = tag_arg
        search_res, search_fell_back = _vault_call_compat(
            "memory_search", search_args, ("include_superseded", "tag")
        )
        degraded = search_res.get("degraded")
        strategy = search_res.get("strategy")
        memories = [
            {
                "uid": r["uid"],
                "ts": r["ts"],
                "scope": r["scope"],
                "visibility": str(r.get("visibility") or "private"),
                "status": str(r.get("status") or "active"),
                "supersedes_uid": r.get("supersedes_uid") or None,
                "superseded_by_uid": r.get("superseded_by_uid") or None,
                "tags": [str(t) for t in (r.get("tags") or [])],
                "title": r["title"],
                "excerpt": _excerpt(r.get("snippet", ""), 150),
                "matched_by": r.get("matched_by") or [],
                "vector_similarity": r.get("vector_similarity"),
            }
            for r in search_res.get("results", [])
        ]
        if search_fell_back and tag_arg:
            memories = [m for m in memories if tag_arg in [t.lower() for t in m["tags"]]]
        if not include_superseded:
            memories = [m for m in memories if m["status"] != "superseded"]
        total_available = len(memories)
        has_more = False
        if req_offset == 0:
            try:
                idx_meta = _vault_call("memory_index", {"limit": 1, "offset": 0})
                scope_counts = idx_meta.get("scopes") or {}
                scopes = [
                    {"scope": k, "count": int(v)}
                    for k, v in sorted(scope_counts.items(), key=lambda kv: (-int(kv[1]), kv[0]))
                ]
                raw_top_tags = idx_meta.get("top_tags") or []
            except Exception as exc:
                logger.debug("Skipping scope metadata fetch during search: %s", exc)
    else:
        entries: list[dict[str, Any]] = []
        idx_fell_back = False
        cur_offset = req_offset
        total_available = 0
        while len(entries) < req_limit:
            page_n = min(100, req_limit - len(entries))
            args: dict[str, Any] = {
                "limit": page_n,
                "offset": cur_offset,
            }
            if scope_arg:
                args["scope"] = scope_arg
            if include_superseded and not idx_fell_back:
                args["include_superseded"] = True
            if tag_arg and not idx_fell_back:
                args["tag"] = tag_arg
            idx_page, page_fell_back = _vault_call_compat(
                "memory_index", args, ("include_superseded", "tag")
            )
            idx_fell_back = idx_fell_back or page_fell_back
            if cur_offset == req_offset:
                total_available = int(idx_page.get("total", 0))
                if req_offset == 0:
                    scope_counts = idx_page.get("scopes") or {}
                    scopes = [
                        {"scope": k, "count": int(v)}
                        for k, v in sorted(scope_counts.items(), key=lambda kv: (-int(kv[1]), kv[0]))
                    ]
                    raw_top_tags = idx_page.get("top_tags") or []
            batch = idx_page.get("entries", [])
            if not batch:
                break
            entries.extend(batch)
            cur_offset += len(batch)
            if len(batch) < page_n or (total_available and cur_offset >= total_available):
                break
        memories = [_memory_entry_from_index(r) for r in entries[:req_limit]]
        raw_count = len(memories)
        if idx_fell_back and tag_arg:
            memories = [m for m in memories if tag_arg in [t.lower() for t in m["tags"]]]
        if not include_superseded:
            memories = [m for m in memories if m["status"] != "superseded"]
        has_more = (req_offset + raw_count) < total_available and raw_count > 0

    top_tags = _normalize_top_tags(raw_top_tags, memories)

    return {
        "memories": memories,
        "total": len(memories),
        "total_available": total_available,
        "offset": req_offset,
        "has_more": has_more,
        "scopes": scopes,
        "top_tags": top_tags,
        "degraded": degraded,
        "strategy": strategy,
    }


def memory_get(uid: str, *, io_pool: ThreadPoolExecutor | None = None) -> dict[str, Any]:
    row = _vault_call("memory_get", {"uid": str(uid)})
    target_uid = row["uid"]

    def _fetch_around() -> list[dict[str, Any]]:
        try:
            return _vault_call("memory_around", {"uid": target_uid, "window": 1}).get("entries", [])
        except Exception as exc:
            logger.warning("memory_around failed for %s: %s", target_uid, exc)
            return []

    def _fetch_related() -> tuple[list[dict[str, Any]], str]:
        try:
            rel = _vault_call(
                "memory_related",
                {"uid": target_uid, "limit": 5, "min_similarity": 0.35},
            )
            return rel.get("related", []), str(rel.get("source", "empty"))
        except Exception as exc:
            logger.debug("memory_related failed for %s: %s", target_uid, exc)
            return [], "empty"

    if io_pool is not None:
        f_around = io_pool.submit(_fetch_around)
        f_related = io_pool.submit(_fetch_related)
        around = f_around.result()
        related_items, related_source = f_related.result()
    else:
        around = _fetch_around()
        related_items, related_source = _fetch_related()

    prev_item, next_item = None, None
    for idx, item in enumerate(around):
        if item.get("is_target"):
            if idx > 0:
                p = around[idx - 1]
                prev_item = {"uid": p["uid"], "title": p["title"], "ts": p["ts"]}
            if idx + 1 < len(around):
                n = around[idx + 1]
                next_item = {"uid": n["uid"], "title": n["title"], "ts": n["ts"]}
            break

    linked_assets: list[dict[str, Any]] = []
    raw_assets = row.get("assets")
    if isinstance(raw_assets, list):
        for a in raw_assets:
            if not isinstance(a, dict) or not a.get("uid"):
                continue
            linked_assets.append(
                {
                    "uid": str(a["uid"]),
                    "title": str(a.get("title") or a["uid"]),
                    "kind": infer_entry_kind(a),
                    "ts": str(a.get("ts") or ""),
                    "role": str(a.get("role") or "attachment"),
                    "visibility": str(a.get("visibility") or "private"),
                    "media_count": int(a.get("media_count", 1)),
                    "primary_media_id": a.get("primary_media_id"),
                    "primary_mime_type": str(a.get("primary_mime_type") or ""),
                    "primary_rel_path": str(a.get("primary_rel_path") or ""),
                }
            )
    elif isinstance(row.get("asset_links"), list):
        for link in row["asset_links"]:
            if isinstance(link, dict) and link.get("asset_uid"):
                linked_assets.append(
                    {
                        "uid": str(link["asset_uid"]),
                        "title": str(link["asset_uid"]),
                        "kind": "other",
                        "ts": str(link.get("created_at") or ""),
                        "role": str(link.get("role") or "attachment"),
                        "visibility": "private",
                        "media_count": 0,
                        "primary_media_id": None,
                        "primary_mime_type": "",
                        "primary_rel_path": "",
                    }
                )

    return {
        "memory": {
            "uid": row["uid"],
            "ts": row["ts"],
            "scope": row["scope"],
            "visibility": str(row.get("visibility") or "private"),
            "status": str(row.get("status") or "active"),
            "supersedes_uid": row.get("supersedes_uid") or None,
            "superseded_by_uid": row.get("superseded_by_uid") or None,
            "tags": [str(t) for t in (row.get("tags") or [])],
            "title": row["title"],
            "body": row["body"],
            "sha256": row.get("sha256", ""),
            "src": row.get("src", "mcp"),
            "created_at": row.get("created_at", ""),
            "prev": prev_item,
            "next": next_item,
            "related": related_items,
            "related_source": related_source,
            "assets": linked_assets,
        }
    }


def _filter_graph_payload(payload: dict[str, Any], scope: str | None) -> dict[str, Any]:
    clean_scope = scope.strip() if (scope and scope != "all") else None
    all_nodes = payload.get("nodes") or []
    all_edges = payload.get("edges") or []
    if clean_scope:
        nodes = [n for n in all_nodes if n.get("scope") == clean_scope]
        allowed = {n["uid"] for n in nodes}
        edges = [e for e in all_edges if e["source"] in allowed and e["target"] in allowed]
    else:
        nodes = list(all_nodes)
        edges = list(all_edges)
    scope_counts: dict[str, int] = {}
    for n in nodes:
        sc = n.get("scope") or "journal"
        scope_counts[sc] = scope_counts.get(sc, 0) + 1
    scopes = [
        {"scope": k, "count": v}
        for k, v in sorted(scope_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return {
        "nodes": nodes,
        "edges": edges,
        "scopes": scopes,
        "has_semantic_graph": bool(payload.get("has_semantic_graph", False)),
        "note": payload.get("note", ""),
    }


def memory_graph(
    scope: str = "all",
    *,
    io_pool: ThreadPoolExecutor | None = None,
) -> dict[str, Any]:
    now = time.time()
    with _VAULT_GRAPH_LOCK:
        cached_data = _VAULT_GRAPH_CACHE.get("data")
        cached_ts = float(_VAULT_GRAPH_CACHE.get("ts") or 0.0)
    if cached_data is not None and (now - cached_ts) < 600.0:
        return _filter_graph_payload(cached_data, scope)

    # Fast path (server >= v0.6.1): single-query server-side memory_graph tool.
    # Only fall back to N+1 fan-out when the remote server explicitly lacks `memory_graph`.
    try:
        res = _vault_call(
            "memory_graph",
            {"limit": 300, "min_similarity": 0.45, "max_edges_per_node": 4},
        )
        if isinstance(res, dict) and isinstance(res.get("nodes"), list) and isinstance(res.get("edges"), list):
            nodes = [
                {
                    "uid": n["uid"],
                    "ts": n["ts"],
                    "scope": n["scope"],
                    "title": n["title"],
                    "visibility": str(n.get("visibility") or "private"),
                }
                for n in res["nodes"]
            ]
            edges = res["edges"]
            full_payload = {
                "nodes": nodes,
                "edges": edges,
                "has_semantic_graph": bool(edges),
                "note": "" if edges else "No semantic links found yet. Run `agent-vault weave` on your server.",
            }
            with _VAULT_GRAPH_LOCK:
                _VAULT_GRAPH_CACHE["ts"] = time.time()
                _VAULT_GRAPH_CACHE["data"] = full_payload
            return _filter_graph_payload(full_payload, scope)
    except ToolNotFoundError as exc:
        logger.info("Remote server lacks memory_graph tool; falling back to memory_related fan-out: %s", exc)

    idx1 = _vault_call("memory_index", {"limit": 100, "offset": 0})
    raw_nodes = list(idx1.get("entries", []))
    total_avail = int(idx1.get("total", len(raw_nodes)))
    offset = len(raw_nodes)
    while offset < min(total_avail, 300):
        idx_n = _vault_call("memory_index", {"limit": 100, "offset": offset})
        batch = idx_n.get("entries", [])
        if not batch:
            break
        raw_nodes.extend(batch)
        offset += len(batch)

    nodes = [
        {
            "uid": n["uid"],
            "ts": n["ts"],
            "scope": n["scope"],
            "title": n["title"],
            "visibility": str(n.get("visibility") or "private"),
        }
        for n in raw_nodes
    ]
    node_uids = {n["uid"] for n in nodes}

    def _fetch_rel(uid: str) -> tuple[str, list[dict[str, Any]]]:
        try:
            res = _vault_call(
                "memory_related",
                {"uid": uid, "limit": 4, "min_similarity": 0.45},
            )
            return uid, res.get("related", [])
        except Exception as exc:
            logger.debug("memory_related failed during graph fallback for %s: %s", uid, exc)
            return uid, []

    edge_map: dict[tuple[str, str], float] = {}
    uids = [n["uid"] for n in nodes]
    if io_pool is not None:
        results = list(io_pool.map(_fetch_rel, uids))
    else:
        results = [_fetch_rel(u) for u in uids]

    for src_uid, rels in results:
        for rel in rels:
            dst_uid = rel.get("uid")
            if not dst_uid or dst_uid == src_uid or dst_uid not in node_uids:
                continue
            pair = (src_uid, dst_uid) if src_uid < dst_uid else (dst_uid, src_uid)
            sim = round(float(rel.get("similarity") or 0.0), 4)
            if sim > edge_map.get(pair, 0.0):
                edge_map[pair] = sim

    edges = [
        {"source": a, "target": b, "similarity": sim}
        for (a, b), sim in sorted(edge_map.items(), key=lambda kv: -kv[1])
    ]
    full_payload = {
        "nodes": nodes,
        "edges": edges,
        "has_semantic_graph": bool(edges),
        "note": "" if edges else "No semantic links found yet. Run `agent-vault weave` on your server.",
    }
    with _VAULT_GRAPH_LOCK:
        _VAULT_GRAPH_CACHE["ts"] = time.time()
        _VAULT_GRAPH_CACHE["data"] = full_payload
    return _filter_graph_payload(full_payload, scope)


def asset_list(
    kind: str = "all",
    tag: str = "",
    query: str = "",
    limit: int = DEFAULT_PAGE_SIZE,
    offset: int = 0,
) -> dict[str, Any]:
    kind_arg = normalize_kind_filter(kind)
    tag_arg = normalize_tag_filter(tag)
    req_limit = max(1, min(int(limit or DEFAULT_PAGE_SIZE), MAX_PAGE_SIZE))
    req_offset = max(0, int(offset or 0))

    degraded = None
    remote_total: int | None = None
    remote_kinds: dict[str, int] | None = None
    raw_top_tags: Any = []
    has_more = False

    if query and query.strip():
        search_args: dict[str, Any] = {
            "query": query.strip(),
            "limit": min(req_limit, 50),
        }
        if kind_arg:
            search_args["kind"] = kind_arg
        if tag_arg:
            search_args["tag"] = tag_arg
        res, fell_back = _vault_call_compat("asset_search", search_args, ("kind", "tag"))
        degraded = res.get("degraded")
        raw_entries = res.get("results", [])
        entries = [
            {
                "uid": r["uid"],
                "kind": infer_entry_kind(r),
                "visibility": str(r.get("visibility") or "private"),
                "ts": r["ts"],
                "title": r["title"],
                "excerpt": _excerpt(r.get("description", ""), 130),
                "media_count": int(r.get("media_count", 1)),
                "tags": [str(t) for t in (r.get("tags") or [])],
                "matched_by": r.get("matched_by") or [],
                "vector_similarity": r.get("vector_similarity"),
            }
            for r in raw_entries
        ]
        if fell_back:
            if kind_arg:
                entries = [e for e in entries if e["kind"] == kind_arg]
            if tag_arg:
                entries = [e for e in entries if tag_arg in [t.lower() for t in e["tags"]]]
        remote_total = len(entries)
        raw_top_tags = res.get("top_tags") or []
    else:
        raw_entries = []
        fell_back = False
        cur_offset = req_offset
        while len(raw_entries) < req_limit:
            page_n = min(100, req_limit - len(raw_entries))
            args: dict[str, Any] = {"limit": page_n, "offset": cur_offset}
            if tag_arg:
                args["tag"] = tag_arg
            if kind_arg and not fell_back:
                args["kind"] = kind_arg
            res, used_fallback = _vault_call_compat("asset_list", args, ("kind",))
            if used_fallback:
                fell_back = True
            if cur_offset == req_offset:
                if res.get("total") is not None:
                    try:
                        remote_total = int(res["total"])
                    except (TypeError, ValueError):
                        pass
                if isinstance(res.get("kinds"), dict):
                    remote_kinds = {str(k): int(v) for k, v in res["kinds"].items()}
                if isinstance(res.get("top_tags"), list):
                    raw_top_tags = res["top_tags"]
            batch = res.get("entries", [])
            if not batch:
                break
            raw_entries.extend(batch)
            cur_offset += len(batch)
            if len(batch) < page_n:
                break
        entries = [
            {
                "uid": r["uid"],
                "kind": infer_entry_kind(r),
                "visibility": str(r.get("visibility") or "private"),
                "ts": r["ts"],
                "title": r["title"],
                "excerpt": "",
                "media_count": int(r.get("media_count", 1)),
                "tags": [str(t) for t in (r.get("tags") or [])],
                "matched_by": [],
                "vector_similarity": None,
            }
            for r in raw_entries[:req_limit]
        ]
        raw_count = len(entries)
        if fell_back and kind_arg:
            entries = [e for e in entries if e["kind"] == kind_arg]
            remote_total = len(entries)
        elif remote_total is not None:
            has_more = (req_offset + raw_count) < remote_total and raw_count > 0

    if remote_kinds is not None:
        kinds_map = dict(remote_kinds)
    else:
        kinds_map = {}
        for e in entries:
            k = str(e.get("kind") or "other")
            kinds_map[k] = kinds_map.get(k, 0) + 1

    top_tags = _normalize_top_tags(raw_top_tags, entries)

    return {
        "entries": entries,
        "kinds": [
            {"kind": k, "count": v}
            for k, v in sorted(kinds_map.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "top_tags": top_tags,
        "total": int(remote_total) if remote_total is not None else len(entries),
        "offset": req_offset,
        "has_more": has_more,
        "degraded": degraded,
    }


def asset_get(uid: str) -> dict[str, Any]:
    row = _vault_call("asset_get", {"uid": str(uid)})
    _VAULT_ENTRY_CACHE.set(str(uid), row)
    media = []
    for m in row.get("media", []):
        rel_path = str(m["rel_path"])
        mime_type = str(m.get("mime_type") or "application/octet-stream")
        m_kind = classify_kind(mime_type, rel_path)
        media.append(
            {
                "media_id": m["media_id"],
                "role": m.get("role", "image"),
                "kind": m_kind,
                "label": m.get("label", ""),
                "rel_path": rel_path,
                "sha256": m.get("sha256", ""),
                "size_bytes": m.get("size_bytes"),
                "descriptor": f"vault_media:{m['media_id']}:{m.get('sha256', '')}:{rel_path}",
                "mime_type": mime_type,
                "previewable_text": is_previewable_text(rel_path),
                "is_active_type": is_active_type(mime_type, rel_path),
            }
        )
    entry_kind = infer_entry_kind(row)
    linked_memories: list[dict[str, Any]] = []
    raw_memories = row.get("memories")
    if isinstance(raw_memories, list):
        for m in raw_memories:
            if not isinstance(m, dict) or not m.get("uid"):
                continue
            linked_memories.append(
                {
                    "uid": str(m["uid"]),
                    "scope": str(m.get("scope") or "journal"),
                    "title": str(m.get("title") or m["uid"]),
                    "ts": str(m.get("ts") or ""),
                    "role": str(m.get("role") or "attachment"),
                    "status": str(m.get("status") or "active"),
                    "visibility": str(m.get("visibility") or "private"),
                }
            )
    return {
        "entry": {
            "uid": row["uid"],
            "kind": entry_kind,
            "visibility": str(row.get("visibility") or "private"),
            "ts": row["ts"],
            "title": row["title"],
            "description": row.get("description", ""),
            "media_type": entry_kind if entry_kind in ASSET_KINDS else "other",
            "file_sha256": (row.get("media") or [{}])[0].get("sha256", ""),
            "media": media,
            "tags": [str(t) for t in (row.get("tags") or [])],
            "memories": linked_memories,
        }
    }


def asset_thumbs(
    uids: list[str],
    *,
    io_pool: ThreadPoolExecutor | None = None,
) -> dict[str, Any]:
    if not uids:
        return {"thumbs": {}}
    clean_uids = [str(u) for u in uids[:24]]

    def _thumb_for_uid(uid: str) -> tuple[str, str]:
        cached_uri = _VAULT_THUMB_URI_CACHE.get(uid)
        if cached_uri is not None:
            return uid, cached_uri
        try:
            entry = _asset_get_cached(uid)
            media = entry.get("media") or []
            if not media:
                _VAULT_THUMB_URI_CACHE.set(uid, "")
                return uid, ""
            primary = media[0]
            rel_path = str(primary.get("rel_path") or "")
            mime_type = str(primary.get("mime_type") or "")
            # Never raster-thumbnail active or non-visual files (including SVG/HTML/PDF/code/archives).
            if is_active_type(mime_type, rel_path):
                _VAULT_THUMB_URI_CACHE.set(uid, "")
                return uid, ""
            kind = classify_kind(mime_type, rel_path)
            if kind not in ("image", "video"):
                _VAULT_THUMB_URI_CACHE.set(uid, "")
                return uid, ""
            mid = int(primary["media_id"])
            sha256 = str(primary.get("sha256") or "")
            if kind == "video":
                local_candidate = _build_local_media_path(mid, rel_path, sha256)
                already_cached = local_candidate.is_file() and local_candidate.stat().st_size > 0
                raw_size = primary.get("size_bytes")
                size_bytes = int(raw_size) if raw_size is not None else None
                if not already_cached and (size_bytes is None or size_bytes > MAX_VIDEO_THUMB_BYTES):
                    logger.debug(
                        "Skipping video thumbnail download for %s (size=%s, cap=%d)",
                        uid,
                        size_bytes,
                        MAX_VIDEO_THUMB_BYTES,
                    )
                    _VAULT_THUMB_URI_CACHE.set(uid, "")
                    return uid, ""
                local_path = _ensure_media_local(
                    mid, rel_path, sha256, max_bytes=None if already_cached else MAX_VIDEO_THUMB_BYTES
                )
            else:
                local_path = _ensure_media_local(mid, rel_path, sha256)
            uri = _make_thumb_data_uri(str(local_path), max_w=384, max_h=240, quality=76)
            if uri:
                _VAULT_THUMB_URI_CACHE.set(uid, uri)
            return uid, uri
        except Exception as exc:
            logger.debug("Thumbnail generation failed for %s: %s", uid, exc)
            return uid, ""

    thumbs: dict[str, str] = {}
    if io_pool is not None:
        results = list(io_pool.map(_thumb_for_uid, clean_uids))
    else:
        results = [_thumb_for_uid(u) for u in clean_uids]
    for uid, uri in results:
        if uri:
            thumbs[uid] = uri
    return {"thumbs": thumbs}


def asset_preview_text(
    media_id: int,
    rel_path: str,
    sha256: str = "",
    max_bytes: int = 32768,
) -> dict[str, Any]:
    """Download a text/code asset to local cache and return a safe UTF-8 text preview."""
    mid = int(media_id)
    if mid <= 0:
        raise ValueError("media_id must be a positive integer")
    if not rel_path or not str(rel_path).strip():
        raise ValueError("rel_path is required")
    cap = max(256, min(int(max_bytes or 32768), 262144))
    resolved = _ensure_media_local(mid, str(rel_path), str(sha256 or "")).resolve()
    if not _is_media_allowed(resolved):
        raise FileNotFoundError("Asset file not accessible")

    size = resolved.stat().st_size
    is_active = is_active_type(filename=resolved.name)
    lang = language_for_path(resolved.name)

    with open(resolved, "rb") as f:
        raw = f.read(cap + 1)

    truncated = len(raw) > cap or size > cap
    chunk = raw[:cap]

    if b"\x00" in chunk[:8192]:
        return {
            "ok": False,
            "binary": True,
            "text": "",
            "size_bytes": size,
            "bytes_read": 0,
            "truncated": False,
            "language": lang,
            "filename": resolved.name,
            "is_active_type": is_active,
            "error": "Binary file cannot be previewed as text.",
        }

    text = chunk.decode("utf-8", errors="replace")
    if truncated and text.endswith("\ufffd") and len(chunk) >= 4:
        for trim in range(1, 4):
            try:
                text = chunk[:-trim].decode("utf-8")
                break
            except UnicodeDecodeError:
                continue

    return {
        "ok": True,
        "binary": False,
        "text": text,
        "size_bytes": size,
        "bytes_read": len(chunk),
        "truncated": truncated,
        "language": lang,
        "filename": resolved.name,
        "is_active_type": is_active,
    }


def asset_media_data(
    descriptor: str,
    role: str = "image",
    media_server: LocalMediaServer | None = None,
) -> dict[str, Any]:
    if not descriptor.startswith("vault_media:"):
        raise FileNotFoundError("Invalid media descriptor")
    parts = descriptor.split(":", 3)
    if len(parts) != 4:
        raise FileNotFoundError("Malformed media descriptor")
    _, mid_str, sha256, rel_path = parts
    resolved = _ensure_media_local(int(mid_str), rel_path, sha256).resolve()
    if not _is_media_allowed(resolved):
        raise FileNotFoundError("Media file not accessible")

    size = resolved.stat().st_size
    is_active = is_active_type(filename=resolved.name)
    mime = mimetypes.guess_type(str(resolved))[0] or "application/octet-stream"

    if role == "video" or is_video_ext(resolved.name):
        if media_server is None:
            raise RuntimeError("Local media server unavailable")
        stream_url = media_server.sign_url(resolved, download=False, ttl_seconds=600)
        poster = _make_thumb_data_uri(str(resolved), max_w=960, max_h=600, quality=80)
        return {"kind": "video", "url": stream_url, "poster": poster, "size_bytes": size, "mime_type": mime}

    if role == "audio" or is_audio_ext(resolved.name):
        audio_mime = "audio/wav" if mime == "audio/x-wav" else mime
        if size <= 680 * 1024:
            b64 = base64.b64encode(resolved.read_bytes()).decode("ascii")
            return {"kind": "audio", "data_uri": f"data:{audio_mime};base64,{b64}", "size_bytes": size, "mime_type": audio_mime}
        preview_uri = transcode_audio_preview(resolved, _active_thumb_cache_dir(), THUMB_CACHE_MAX_BYTES)
        if preview_uri:
            return {"kind": "audio", "data_uri": preview_uri, "size_bytes": size, "mime_type": "audio/mpeg"}
        if media_server is None:
            raise RuntimeError("Local media server unavailable")
        stream_url = media_server.sign_url(resolved, download=False, ttl_seconds=600)
        return {"kind": "audio", "url": stream_url, "size_bytes": size, "mime_type": audio_mime}

    if not is_active and is_raster_image_ext(resolved.name):
        uri = _make_thumb_data_uri(str(resolved), max_w=1600, max_h=1200, quality=86)
        return {"kind": "image", "data_uri": uri, "size_bytes": size, "mime_type": mime}

    if media_server is None:
        raise RuntimeError("Local media server unavailable")
    download_url = media_server.sign_url(resolved, download=True, ttl_seconds=300)
    inferred_kind = classify_kind(mime, resolved.name)
    return {
        "kind": inferred_kind,
        "url": download_url,
        "size_bytes": size,
        "mime_type": "application/octet-stream" if is_active else mime,
        "filename": resolved.name,
        "is_active_type": is_active,
    }


def taxonomy_list(*, io_pool: ThreadPoolExecutor | None = None) -> dict[str, Any]:
    """Fetch per-user scopes and tags (with memory + asset counts) from the remote vault."""
    def _fetch_scopes() -> dict[str, Any]:
        return _vault_call("vault_scopes", {})

    def _fetch_tags() -> dict[str, Any]:
        return _vault_call("vault_tags", {"limit": 200})

    try:
        if io_pool is not None:
            f_sc = io_pool.submit(_fetch_scopes)
            f_tg = io_pool.submit(_fetch_tags)
            sc_res = f_sc.result()
            tg_res = f_tg.result()
        else:
            sc_res = _fetch_scopes()
            tg_res = _fetch_tags()
    except ToolNotFoundError:
        return {
            "supported": False,
            "scopes": [],
            "tags": [],
            "error": (
                "The connected Agent Vault server does not support per-user taxonomy "
                "management yet. Upgrade the server to enable Scopes and Tags management."
            ),
        }
    except RuntimeError as exc:
        if "requires 'admin' scope" in str(exc):
            return {
                "supported": False,
                "scopes": [],
                "tags": [],
                "error": (
                    "The connected Agent Vault server does not support per-user taxonomy "
                    "management yet (legacy server rejected unknown tool 'vault_scopes'). "
                    "Upgrade the server to v0.6.4+ to enable Scopes and Tags management."
                ),
            }
        raise

    return {
        "supported": True,
        "scopes": list(sc_res.get("scopes") or []),
        "tags": list(tg_res.get("tags") or []),
        "error": "",
    }


def scope_manage(
    action: str,
    name: str,
    description: str = "",
    target_name: str | None = None,
) -> dict[str, Any]:
    args: dict[str, Any] = {
        "action": action,
        "name": name,
        "description": description or "",
    }
    if target_name is not None and str(target_name).strip():
        args["target_name"] = str(target_name).strip()
    res = _vault_call("vault_scope_manage", args)
    clear_all_caches()
    return res


def tag_manage(
    action: str,
    tag: str,
    description: str = "",
    target_tag: str | None = None,
) -> dict[str, Any]:
    args: dict[str, Any] = {
        "action": action,
        "tag": tag,
        "description": description or "",
    }
    if target_tag is not None and str(target_tag).strip():
        args["target_tag"] = str(target_tag).strip()
    res = _vault_call("vault_tag_manage", args)
    clear_all_caches()
    return res


def asset_download_local(
    uid: str,
    dest_path: str | None = None,
    media_index: int = 0,
    public_only: bool = False,
    *,
    profile: str | None = None,
) -> dict[str, Any]:
    """Download a cataloged asset file locally with SHA-256 verification."""
    clean_uid = str(uid or "").strip()
    if not clean_uid:
        raise ValueError("uid is required")
    entry = _vault_call("asset_get", {"uid": clean_uid}, profile=profile)
    media_list = entry.get("media") or []
    if not media_list:
        raise RuntimeError(f"No media files attached to asset '{clean_uid}'")
    idx = int(media_index or 0)
    if idx < 0 or idx >= len(media_list):
        raise ValueError(f"media_index {idx} out of range (0..{len(media_list) - 1})")
    media = media_list[idx]
    media_id = int(media["media_id"])
    expected_sha = str(media.get("sha256") or "").strip().lower()
    rel_name = Path(str(media.get("rel_path") or f"asset_{media_id}")).name or f"asset_{media_id}"

    signed = _vault_call(
        "asset_signed_url",
        {"media_id": media_id, "public_only": bool(public_only)},
        profile=profile,
    )
    cli = _get_vault_client(profile=profile)
    if cli is None:
        raise RuntimeError("Agent Vault client unavailable")

    if dest_path and str(dest_path).strip():
        dest = Path(str(dest_path)).expanduser().resolve()
    else:
        dl_dir = DATA_DIR / "downloads"
        ensure_private_dir(dl_dir)
        dest = (dl_dir / rel_name).resolve()

    # Download to a temp file beside dest and verify SHA-256 before replacing any existing file.
    fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=".avm-dl-", suffix=".part")
    os.close(fd)
    tmp_dest = Path(tmp_name)
    try:
        cli.download_signed(signed["url"], tmp_dest)
        digest = hashlib.sha256()
        with open(tmp_dest, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        actual_sha = digest.hexdigest().lower()
        if expected_sha and actual_sha != expected_sha:
            raise RuntimeError(
                f"SHA-256 verification failed for '{clean_uid}': expected {expected_sha}, got {actual_sha}"
            )
        actual_size = tmp_dest.stat().st_size
        os.replace(tmp_dest, dest)
    except BaseException:
        tmp_dest.unlink(missing_ok=True)
        raise

    return {
        "uid": str(entry.get("uid") or clean_uid),
        "visibility": str(entry.get("visibility") or "private"),
        "local_path": str(dest),
        "sha256": actual_sha,
        "size_bytes": actual_size,
        "public_only": bool(public_only),
    }


def asset_upload_proxy(args: dict[str, Any], *, profile: str | None = None) -> dict[str, Any]:
    """Upload an asset via local file_path (HTTP multipart + asset_register) or inline MCP args."""
    file_path_raw = args.get("file_path")
    content_text = args.get("content_text")
    content_base64 = args.get("content_base64")
    has_file = file_path_raw is not None and str(file_path_raw).strip() != ""
    has_inline = (content_text is not None) or (content_base64 is not None)

    if has_file and has_inline:
        raise ValueError("Provide either file_path OR one of content_text/content_base64, not both")

    if not has_file:
        inline_args = {
            k: v for k, v in args.items() if k not in ("file_path", "role", "label")
        }
        res = _vault_call("asset_upload", inline_args, profile=profile)
        clear_all_caches()
        return res

    src = Path(str(file_path_raw)).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"File not found: {src}")
    up = _vault_upload_file(src, profile=profile)

    reg_title = str(args.get("title") or "").strip() or src.name
    role = str(args.get("role") or "file").strip() or "file"
    mime_type = str(args.get("mime_type") or up.get("mime_type") or "").strip() or "application/octet-stream"
    reg_args: dict[str, Any] = {
        "title": reg_title,
        "description": str(args.get("description") or ""),
        "media_items": [
            {
                "rel_path": up["rel_path"],
                "role": role,
                "label": str(args.get("label") or reg_title),
                "mime_type": mime_type,
            }
        ],
        "visibility": str(args.get("visibility") or "private"),
    }
    if args.get("tags") is not None:
        reg_args["tags"] = args["tags"]
    if args.get("kind") is not None:
        reg_args["kind"] = args["kind"]
    if args.get("ts") is not None:
        reg_args["ts"] = args["ts"]
    if args.get("memory_uid") is not None:
        reg_args["memory_uid"] = args["memory_uid"]

    reg = _vault_call("asset_register", reg_args, profile=profile)
    clear_all_caches()
    return {
        **reg,
        "rel_path": up.get("rel_path"),
        "mime_type": mime_type,
        "sha256": up.get("sha256"),
        "size_bytes": up.get("size_bytes"),
        "upload": up,
        "registered": reg,
    }


def _normalize_tag_filter(raw: str | None) -> str | None:
    return normalize_tag_filter(raw)


# ============================================================================
# MCP Tools & Protocol Server (26 model-visible tools + 20 app-only UI tools)
# ============================================================================

_MUTATING_AGENT_TOOLS = frozenset(
    {
        "memory_append",
        "memory_supersede",
        "memory_link_asset",
        "memory_unlink_asset",
        "vault_scope_manage",
        "vault_tag_manage",
        "asset_register",
        "asset_upload",
        "resource_grant",
        "resource_revoke",
    }
)

_PROXIED_AGENT_TOOLS = frozenset(
    {
        "memory_index",
        "memory_digest",
        "memory_search",
        "memory_get",
        "memory_around",
        "memory_related",
        "memory_graph",
        "memory_append",
        "memory_supersede",
        "memory_link_asset",
        "memory_unlink_asset",
        "vault_scopes",
        "vault_scope_manage",
        "vault_tags",
        "vault_tag_manage",
        "resource_grant",
        "resource_revoke",
        "resource_grants",
        "asset_list",
        "asset_search",
        "asset_get",
        "asset_signed_url",
        "asset_register",
    }
)

MCP_TOOLS = [
    {
        "name": "agent_vault_open",
        "title": "Agent Vault",
        "description": (
            "Opens the interactive Agent Vault viewer (episodic memory, 3D semantic "
            "constellation graph, and multimedia asset gallery) in the side pane or full screen."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tab": {
                    "type": "string",
                    "enum": ["memory", "assets"],
                    "description": "Initial tab to display (default: 'memory')",
                },
                "query": {"type": "string", "description": "Optional initial search query"},
                "uid": {"type": "string", "description": "Optional memory or asset UID to open"},
            },
        },
        "_meta": {
            "ui": {"resourceUri": APP_URI},
            "com.google.antigravity/ui": {
                "entrypoints": [
                    {"type": "aux_pane", "title": "Agent Vault"},
                    {"type": "global", "title": "Agent Vault"},
                ]
            },
        },
    },
    {
        "name": "agent_vault_bootstrap",
        "description": "App-only: clears caches and loads initial vault lists and overview counts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tab": {"type": "string"},
                "kind": {"type": "string"},
                "tag": {"type": "string"},
                "include_superseded": {"type": "boolean"},
                "query": {"type": "string"},
                "uid": {"type": "string"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_memory_list",
        "description": "App-only: lists and searches episodic memories from Agent Vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope": {"type": "string"},
                "query": {"type": "string"},
                "limit": {"type": "integer"},
                "offset": {"type": "integer"},
                "include_superseded": {"type": "boolean"},
                "tag": {"type": "string"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_memory_get",
        "description": "App-only: fetches full memory body, temporal neighbors, and semantic links.",
        "inputSchema": {
            "type": "object",
            "required": ["uid"],
            "properties": {"uid": {"type": "string"}},
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_memory_graph",
        "description": "App-only: fetches nodes and semantic kNN edges for the 3D constellation view.",
        "inputSchema": {
            "type": "object",
            "properties": {"scope": {"type": "string"}},
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_asset_list",
        "description": "App-only: lists and searches unified asset entries across kinds and tags.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string"},
                "tag": {"type": "string"},
                "query": {"type": "string"},
                "limit": {"type": "integer"},
                "offset": {"type": "integer"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_asset_get",
        "description": "App-only: fetches full metadata and media descriptors for an asset entry.",
        "inputSchema": {
            "type": "object",
            "required": ["uid"],
            "properties": {"uid": {"type": "string"}},
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_asset_thumbs",
        "description": "App-only: returns cached JPEG thumbnail data URIs for a batch of asset UIDs.",
        "inputSchema": {
            "type": "object",
            "required": ["uids"],
            "properties": {"uids": {"type": "array", "items": {"type": "string"}}},
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_asset_media",
        "description": "App-only: returns high-res image/audio data URI, per-file signed Range URL for video, or safe download URL.",
        "inputSchema": {
            "type": "object",
            "required": ["descriptor"],
            "properties": {"descriptor": {"type": "string"}, "role": {"type": "string"}},
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_asset_preview_text",
        "description": "App-only: downloads a code or text document asset to cache and returns a safe truncated UTF-8 text preview.",
        "inputSchema": {
            "type": "object",
            "required": ["media_id", "rel_path"],
            "properties": {
                "media_id": {"type": "integer"},
                "rel_path": {"type": "string"},
                "sha256": {"type": "string"},
                "max_bytes": {"type": "integer"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_profile_list",
        "description": "App-only: lists saved vault connection profiles without exposing secrets.",
        "inputSchema": {"type": "object", "properties": {}},
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_profile_switch",
        "description": "App-only: switches the active vault connection profile and clears caches.",
        "inputSchema": {
            "type": "object",
            "required": ["profile_id"],
            "properties": {"profile_id": {"type": "string"}},
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_profile_add_token",
        "description": "App-only: validates and saves a vault profile using a bearer API token.",
        "inputSchema": {
            "type": "object",
            "required": ["label", "url", "token"],
            "properties": {
                "label": {"type": "string"},
                "url": {"type": "string"},
                "token": {"type": "string"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_profile_pair",
        "description": "App-only: redeems a single-use pairing code and saves the vault profile.",
        "inputSchema": {
            "type": "object",
            "required": ["label", "url", "code"],
            "properties": {
                "label": {"type": "string"},
                "url": {"type": "string"},
                "code": {"type": "string"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_profile_device_start",
        "description": "App-only: starts an RFC 8628 browser sign-in device flow for a vault server.",
        "inputSchema": {
            "type": "object",
            "required": ["label", "url"],
            "properties": {
                "label": {"type": "string"},
                "url": {"type": "string"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_profile_device_poll",
        "description": "App-only: polls an active RFC 8628 device flow once and saves the profile if approved.",
        "inputSchema": {
            "type": "object",
            "required": ["label", "url", "device_code"],
            "properties": {
                "label": {"type": "string"},
                "url": {"type": "string"},
                "device_code": {"type": "string"},
                "client_id": {"type": "string"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_profile_rename",
        "description": "App-only: renames an existing saved vault profile.",
        "inputSchema": {
            "type": "object",
            "required": ["profile_id", "label"],
            "properties": {
                "profile_id": {"type": "string"},
                "label": {"type": "string"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_profile_delete",
        "description": "App-only: deletes a saved vault profile and switches if it was active.",
        "inputSchema": {
            "type": "object",
            "required": ["profile_id"],
            "properties": {"profile_id": {"type": "string"}},
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_taxonomy_list",
        "description": "App-only: lists per-user scopes and tags (with memory and asset counts) for the active vault profile.",
        "inputSchema": {"type": "object", "properties": {}},
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_scope_manage",
        "description": "App-only: creates, updates, merges, or deletes a scope for the active vault profile.",
        "inputSchema": {
            "type": "object",
            "required": ["action", "name"],
            "properties": {
                "action": {"type": "string", "enum": ["create", "update", "merge", "delete"]},
                "name": {"type": "string"},
                "description": {"type": "string"},
                "target_name": {"type": "string"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "agent_vault_tag_manage",
        "description": "App-only: creates, updates, merges, or deletes a tag for the active vault profile.",
        "inputSchema": {
            "type": "object",
            "required": ["action", "tag"],
            "properties": {
                "action": {"type": "string", "enum": ["create", "update", "merge", "delete"]},
                "tag": {"type": "string"},
                "description": {"type": "string"},
                "target_tag": {"type": "string"},
            },
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    # ------------------------------------------------------------------------
    # Model-visible Agent MCP Tools (routed through the active vault profile)
    # ------------------------------------------------------------------------
    {
        "name": "memory_index",
        "description": "Return a fast, low-token index of memories (total count, scopes breakdown, top_tags, and uid/ts/scope/title list without bodies).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "default": 30},
                "offset": {"type": "integer", "default": 0},
                "scope": {"type": "string"},
                "include_superseded": {"type": "boolean", "default": False},
                "tag": {"type": "string"},
            },
        },
    },
    {
        "name": "memory_digest",
        "description": "Return a compact startup pulse of episodic memory (1 random older active memory + up to 3 recent active memories).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "budget": {"type": "integer", "default": 400},
            },
        },
    },
    {
        "name": "memory_search",
        "description": "Search episodic memory using hybrid FTS + vector RRF (falls back to lexical if embeddings are unavailable).",
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer", "default": 8},
                "mode": {
                    "type": "string",
                    "enum": ["relevant", "hybrid", "semantic", "lexical", "recent"],
                    "default": "relevant",
                },
                "scope": {"type": "string"},
                "include_superseded": {"type": "boolean", "default": False},
                "tag": {"type": "string"},
            },
        },
    },
    {
        "name": "memory_get",
        "description": "Retrieve the full content of a memory entry by UID or unique prefix, including version lineage, tags, and linked assets.",
        "inputSchema": {
            "type": "object",
            "required": ["uid"],
            "properties": {"uid": {"type": "string"}},
        },
    },
    {
        "name": "memory_around",
        "description": "Retrieve chronological context entries surrounding a target memory UID.",
        "inputSchema": {
            "type": "object",
            "required": ["uid"],
            "properties": {
                "uid": {"type": "string"},
                "window": {"type": "integer", "default": 2},
                "include_superseded": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "memory_related",
        "description": "Retrieve semantically linked memories from the memory graph (or live kNN fallback).",
        "inputSchema": {
            "type": "object",
            "required": ["uid"],
            "properties": {
                "uid": {"type": "string"},
                "limit": {"type": "integer", "default": 5},
                "min_similarity": {"type": "number", "default": 0.35},
                "include_superseded": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "memory_graph",
        "description": "Return visible memory nodes and deduplicated semantic graph edges in a single query.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope": {"type": "string"},
                "limit": {"type": "integer", "default": 300},
                "min_similarity": {"type": "number", "default": 0.45},
                "max_edges_per_node": {"type": "integer", "default": 4},
                "include_superseded": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "memory_append",
        "description": "Append a new episodic memory idempotently (timestamps normalized to UTC). Scope and tags are strictly enforced per user; call vault_scopes and vault_tags first.",
        "inputSchema": {
            "type": "object",
            "required": ["title", "body", "scope"],
            "properties": {
                "title": {"type": "string"},
                "body": {"type": "string"},
                "scope": {"type": "string"},
                "ts": {"type": "string"},
                "idempotency_key": {"type": "string"},
                "on_duplicate": {"type": "string", "enum": ["warn", "skip", "allow"], "default": "warn"},
                "dedup_threshold": {"type": "number"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "visibility": {"type": "string", "enum": ["private", "shared", "public"], "default": "private"},
            },
        },
    },
    {
        "name": "memory_supersede",
        "description": "Create a new active revision superseding an existing memory without overwriting history. Preserves lineage, tags, grants, and asset links.",
        "inputSchema": {
            "type": "object",
            "required": ["target_uid"],
            "properties": {
                "target_uid": {"type": "string"},
                "title": {"type": "string"},
                "body": {"type": "string"},
                "scope": {"type": "string"},
                "ts": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "attach_asset_uids": {"type": "array", "items": {"type": "string"}},
                "detach_asset_uids": {"type": "array", "items": {"type": "string"}},
                "replace_assets": {"type": "boolean", "default": False},
                "visibility": {"type": "string", "enum": ["private", "shared", "public"]},
            },
        },
    },
    {
        "name": "memory_link_asset",
        "description": "Link an existing memory to an existing cataloged asset by UID.",
        "inputSchema": {
            "type": "object",
            "required": ["memory_uid", "asset_uid"],
            "properties": {
                "memory_uid": {"type": "string"},
                "asset_uid": {"type": "string"},
                "role": {"type": "string", "enum": ["origin", "attachment", "reference"], "default": "attachment"},
            },
        },
    },
    {
        "name": "memory_unlink_asset",
        "description": "Remove a link between a memory and an asset.",
        "inputSchema": {
            "type": "object",
            "required": ["memory_uid", "asset_uid"],
            "properties": {
                "memory_uid": {"type": "string"},
                "asset_uid": {"type": "string"},
            },
        },
    },
    {
        "name": "vault_scopes",
        "description": "List allowed scopes and their descriptions for the active vault user.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "vault_scope_manage",
        "description": "Manage the active user's scopes (action: create, update, merge, delete). CRITICAL: NEVER call this tool without first asking the human user and receiving explicit confirmation.",
        "inputSchema": {
            "type": "object",
            "required": ["action", "name"],
            "properties": {
                "action": {"type": "string", "enum": ["create", "update", "merge", "delete"]},
                "name": {"type": "string"},
                "description": {"type": "string"},
                "target_name": {"type": "string"},
            },
        },
    },
    {
        "name": "vault_tags",
        "description": "List the active user's allowed tags with combined memory_count and asset_count.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "default": 50},
            },
        },
    },
    {
        "name": "vault_tag_manage",
        "description": "Manage the active user's allowed tags across memories and assets (action: create, update, merge, delete). CRITICAL: NEVER call this tool without first asking the human user and receiving explicit confirmation.",
        "inputSchema": {
            "type": "object",
            "required": ["action", "tag"],
            "properties": {
                "action": {"type": "string", "enum": ["create", "update", "merge", "delete"]},
                "tag": {"type": "string"},
                "description": {"type": "string"},
                "target_tag": {"type": "string"},
            },
        },
    },
    {
        "name": "resource_grant",
        "description": "Grant explicit read or write access on a memory or asset to another principal by slug (owner or admin only).",
        "inputSchema": {
            "type": "object",
            "required": ["resource_type", "resource_uid", "principal_slug"],
            "properties": {
                "resource_type": {"type": "string", "enum": ["memory", "asset"]},
                "resource_uid": {"type": "string"},
                "principal_slug": {"type": "string"},
                "permission": {"type": "string", "enum": ["read", "write"], "default": "read"},
            },
        },
    },
    {
        "name": "resource_revoke",
        "description": "Revoke explicit access on a memory or asset from a principal by slug (owner or admin only).",
        "inputSchema": {
            "type": "object",
            "required": ["resource_type", "resource_uid", "principal_slug"],
            "properties": {
                "resource_type": {"type": "string", "enum": ["memory", "asset"]},
                "resource_uid": {"type": "string"},
                "principal_slug": {"type": "string"},
            },
        },
    },
    {
        "name": "resource_grants",
        "description": "List explicit access grants on a memory or asset (owner or admin only).",
        "inputSchema": {
            "type": "object",
            "required": ["resource_type", "resource_uid"],
            "properties": {
                "resource_type": {"type": "string", "enum": ["memory", "asset"]},
                "resource_uid": {"type": "string"},
            },
        },
    },
    {
        "name": "asset_list",
        "description": "List cataloged assets, optionally filtered by tag or kind.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tag": {"type": "string"},
                "kind": {"type": "string"},
                "limit": {"type": "integer", "default": 20},
                "offset": {"type": "integer", "default": 0},
            },
        },
    },
    {
        "name": "asset_search",
        "description": "Search cataloged assets using hybrid FTS + vector search with optional kind and tag filters.",
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string"},
                "kind": {"type": "string"},
                "tag": {"type": "string"},
                "limit": {"type": "integer", "default": 10},
            },
        },
    },
    {
        "name": "asset_get",
        "description": "Retrieve full metadata, visibility, tags, linked memories, and attached media descriptors for an asset UID.",
        "inputSchema": {
            "type": "object",
            "required": ["uid"],
            "properties": {"uid": {"type": "string"}},
        },
    },
    {
        "name": "asset_signed_url",
        "description": "Generate an expiring HMAC-signed HTTPS URL to download a cataloged media file. Set public_only=true for public exports (requires visibility='public').",
        "inputSchema": {
            "type": "object",
            "required": ["media_id"],
            "properties": {
                "media_id": {"type": "integer"},
                "public_only": {"type": "boolean", "default": False},
                "ttl_seconds": {"type": "integer"},
            },
        },
    },
    {
        "name": "asset_register",
        "description": "Register an asset referencing files already stored in the vault assets directory. Standalone assets do not create synthetic memories; pass memory_uid to link explicitly.",
        "inputSchema": {
            "type": "object",
            "required": ["title", "media_items"],
            "properties": {
                "title": {"type": "string"},
                "media_items": {"type": "array", "items": {"type": "object"}},
                "description": {"type": "string", "default": ""},
                "tags": {"type": "array", "items": {"type": "string"}},
                "ts": {"type": "string"},
                "kind": {"type": "string"},
                "memory_uid": {"type": "string"},
                "visibility": {"type": "string", "enum": ["private", "shared", "public"], "default": "private"},
            },
        },
    },
    {
        "name": "asset_upload",
        "description": "Upload and register an asset from either a local file_path (multipart HTTP upload + asset_register) OR inline content_text / content_base64 (with filename). Standalone assets do not create synthetic memories.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string", "description": "Local file path to upload via HTTP POST /assets/upload"},
                "filename": {"type": "string", "description": "Required when using content_text or content_base64"},
                "title": {"type": "string"},
                "description": {"type": "string", "default": ""},
                "tags": {"type": "array", "items": {"type": "string"}},
                "kind": {"type": "string"},
                "role": {"type": "string", "default": "file"},
                "label": {"type": "string"},
                "memory_uid": {"type": "string"},
                "content_text": {"type": "string"},
                "content_base64": {"type": "string"},
                "mime_type": {"type": "string"},
                "ts": {"type": "string"},
                "visibility": {"type": "string", "enum": ["private", "shared", "public"], "default": "private"},
            },
        },
    },
    {
        "name": "asset_download",
        "description": "Download a cataloged asset to a local path with SHA-256 verification. Set public_only=true when exporting for public websites (hard-blocked unless visibility='public').",
        "inputSchema": {
            "type": "object",
            "required": ["uid"],
            "properties": {
                "uid": {"type": "string"},
                "dest_path": {"type": "string"},
                "media_index": {"type": "integer", "default": 0},
                "public_only": {"type": "boolean", "default": False},
            },
        },
    },
]


_PROFILE_SCHEMA_PROP: dict[str, Any] = {
    "type": "string",
    "description": (
        "Optional saved vault profile label or ID to route this call to "
        "without switching the viewer's active profile (omit to use the active profile)."
    ),
}
for _tool in MCP_TOOLS:
    if _tool["name"] in _PROXIED_AGENT_TOOLS or _tool["name"] in ("asset_upload", "asset_download"):
        _schema: dict[str, Any] = _tool.setdefault("inputSchema", {})  # type: ignore[assignment]
        _props: dict[str, Any] = _schema.setdefault("properties", {})
        _props["profile"] = dict(_PROFILE_SCHEMA_PROP)


class AgentVaultMCPAppServer:
    def __init__(self) -> None:
        global _MEDIA_SERVER_REF
        ensure_private_dir(MEDIA_CACHE_DIR)
        ensure_private_dir(THUMB_CACHE_DIR)
        self.media_server = LocalMediaServer([MEDIA_CACHE_DIR])
        _MEDIA_SERVER_REF = self.media_server
        self._write_lock = threading.Lock()
        self._rpc_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="avm-rpc")
        self._io_pool = ThreadPoolExecutor(max_workers=6, thread_name_prefix="avm-io")
        self._closed = False

    def close(self) -> None:
        """Cleanly shut down executors, remote MCP sessions, and the loopback media server."""
        if self._closed:
            return
        self._closed = True
        try:
            self._rpc_pool.shutdown(wait=True, cancel_futures=True)
        except Exception as exc:
            logger.debug("Error shutting down _rpc_pool: %s", exc)
        try:
            self._io_pool.shutdown(wait=True, cancel_futures=True)
        except Exception as exc:
            logger.debug("Error shutting down _io_pool: %s", exc)
        _close_all_vault_clients()
        self.media_server.close()

    def _send(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, ensure_ascii=True) + "\n"
        with self._write_lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    def _send_error(self, req_id: Any, code: int, message: str) -> None:
        self._send({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})

    def _load_html(self) -> str:
        env_path = os.environ.get("AGENT_VAULT_APP_HTML", "").strip()
        candidates = [Path(env_path)] if env_path else []
        candidates.append(Path(__file__).resolve().parent.parent / "ui" / "dist" / "agent-vault.html")
        for c in candidates:
            if c.exists():
                return c.read_text(encoding="utf-8")
        return "<!doctype html><html><body><h2>Agent Vault UI is not built yet. Run `npm run build` inside ui/.</h2></body></html>"

    def _resource_meta(self) -> dict[str, Any]:
        return {
            "ui": {
                "prefersBorder": False,
                "csp": {
                    "resourceDomains": [self.media_server.origin],
                    "connectDomains": [self.media_server.origin],
                },
            }
        }

    def _bootstrap_payload(
        self,
        tab: str = "memory",
        kind: str = "all",
        tag: str = "",
        include_superseded: bool = False,
        query: str = "",
        uid: str = "",
    ) -> dict[str, Any]:
        clear_all_caches()
        tab_clean = tab if tab in ("memory", "assets") else "memory"
        kind_clean = normalize_kind_filter(kind) or "all"
        tag_clean = normalize_tag_filter(tag) or ""

        profiles_public = PROFILE_STORE.list_public()
        configured, config_error = _get_vault_config_status()
        if not configured:
            return {
                "configured": False,
                "needs_onboarding": True,
                "error": config_error,
                "profiles": profiles_public,
                "tab": tab_clean,
                "kind": kind_clean,
                "tag": tag_clean,
                "query": query or "",
                "uid": uid or "",
                "overview": {"memory": {"total": 0}, "assets": {"total": 0, "kinds": {}}},
                "memory": {"memories": [], "scopes": [], "top_tags": [], "total": 0, "offset": 0, "has_more": False},
                "assets": {"entries": [], "kinds": [], "top_tags": [], "total": 0, "offset": 0, "has_more": False},
            }

        mem_data: dict[str, Any] = {
            "memories": [],
            "scopes": [],
            "top_tags": [],
            "total": 0,
            "total_available": 0,
            "offset": 0,
            "has_more": False,
        }
        asset_data: dict[str, Any] = {
            "entries": [],
            "kinds": [],
            "top_tags": [],
            "total": 0,
            "offset": 0,
            "has_more": False,
        }
        err_msg = ""

        def _fetch_mem() -> dict[str, Any]:
            return memory_list(
                query=query if tab_clean == "memory" else "",
                tag=tag_clean if tab_clean == "memory" else "",
                limit=DEFAULT_PAGE_SIZE,
                offset=0,
                include_superseded=include_superseded,
            )

        def _fetch_ast() -> dict[str, Any]:
            return asset_list(
                kind=kind_clean,
                tag=tag_clean if tab_clean == "assets" else "",
                query=query if tab_clean == "assets" else "",
                limit=DEFAULT_PAGE_SIZE,
                offset=0,
            )

        f_mem = self._io_pool.submit(_fetch_mem)
        f_ast = self._io_pool.submit(_fetch_ast)
        try:
            mem_data = f_mem.result()
        except Exception as exc:
            err_msg = str(exc)
            logger.warning("Bootstrap memory_list failed: %s", exc)
        try:
            asset_data = f_ast.result()
        except Exception as exc:
            if not err_msg:
                err_msg = str(exc)
            logger.warning("Bootstrap asset_list failed: %s", exc)

        # Derive overview counts directly from memory_list and asset_list (no redundant get_overview RPC).
        ov_kinds = {
            str(k["kind"]): int(k["count"])
            for k in (asset_data.get("kinds") or [])
            if isinstance(k, dict) and k.get("kind")
        }
        ov = {
            "memory": {"total": int(mem_data.get("total_available", mem_data.get("total", 0)))},
            "assets": {
                "total": int(asset_data.get("total", 0)),
                "kinds": ov_kinds,
            },
        }

        return {
            "configured": True,
            "needs_onboarding": False,
            "error": err_msg,
            "profiles": profiles_public,
            "tab": tab_clean,
            "kind": kind_clean,
            "tag": tag_clean,
            "query": query or "",
            "uid": uid or "",
            "overview": ov,
            "memory": mem_data,
            "assets": asset_data,
        }

    def execute_tool(self, name: str, args: dict[str, Any]) -> tuple[str, bool, dict[str, Any] | None]:
        try:
            if name == "agent_vault_open":
                payload = self._bootstrap_payload(
                    tab=args.get("tab") or "memory",
                    query=args.get("query") or "",
                    uid=args.get("uid") or "",
                )
                if not payload["configured"]:
                    return payload["error"], False, payload
                ov = payload["overview"]
                summary = (
                    f"Agent Vault opened on '{payload['tab']}' · "
                    f"Memories: {ov['memory']['total']} · "
                    f"Assets: {ov['assets']['total']}."
                )
                return summary, False, payload

            if name == "agent_vault_bootstrap":
                payload = self._bootstrap_payload(
                    tab=args.get("tab") or "memory",
                    kind=args.get("kind") or "all",
                    tag=args.get("tag") or "",
                    include_superseded=bool(args.get("include_superseded", False)),
                    query=args.get("query") or "",
                    uid=args.get("uid") or "",
                )
                return json.dumps({"ok": True, "configured": payload["configured"]}), False, payload

            if name == "agent_vault_memory_list":
                data = memory_list(
                    scope=args.get("scope") or "all",
                    query=args.get("query") or "",
                    limit=args.get("limit") or DEFAULT_PAGE_SIZE,
                    offset=args.get("offset") or 0,
                    include_superseded=bool(args.get("include_superseded", False)),
                    tag=args.get("tag") or "",
                )
                return json.dumps({"ok": True, "total": data["total"]}), False, data

            if name == "agent_vault_memory_get":
                return (
                    json.dumps({"ok": True}),
                    False,
                    memory_get(args.get("uid") or "", io_pool=self._io_pool),
                )

            if name == "agent_vault_memory_graph":
                data = memory_graph(scope=args.get("scope") or "all", io_pool=self._io_pool)
                return (
                    json.dumps({"ok": True, "nodes": len(data["nodes"]), "edges": len(data["edges"])}),
                    False,
                    data,
                )

            if name == "agent_vault_asset_list":
                data = asset_list(
                    kind=args.get("kind") or "all",
                    tag=args.get("tag") or "",
                    query=args.get("query") or "",
                    limit=args.get("limit") or DEFAULT_PAGE_SIZE,
                    offset=args.get("offset") or 0,
                )
                return json.dumps({"ok": True, "total": data["total"]}), False, data

            if name == "agent_vault_asset_get":
                return json.dumps({"ok": True}), False, asset_get(args.get("uid") or "")

            if name == "agent_vault_asset_thumbs":
                return (
                    json.dumps({"ok": True}),
                    False,
                    asset_thumbs(args.get("uids") or [], io_pool=self._io_pool),
                )

            if name == "agent_vault_asset_media":
                return (
                    json.dumps({"ok": True}),
                    False,
                    asset_media_data(
                        args.get("descriptor") or "",
                        role=args.get("role") or "image",
                        media_server=self.media_server,
                    ),
                )

            if name == "agent_vault_asset_preview_text":
                return (
                    json.dumps({"ok": True}),
                    False,
                    asset_preview_text(
                        media_id=args.get("media_id") or 0,
                        rel_path=args.get("rel_path") or "",
                        sha256=args.get("sha256") or "",
                        max_bytes=args.get("max_bytes") or 32768,
                    ),
                )

            if name == "agent_vault_profile_list":
                data = PROFILE_STORE.list_public()
                return json.dumps({"ok": True, "count": len(data["profiles"])}), False, data

            if name == "agent_vault_profile_switch":
                data = PROFILE_STORE.switch(str(args.get("profile_id") or ""))
                _reset_active_profile_state()
                return json.dumps({"ok": True, "active_profile_id": data["active_profile_id"]}), False, data

            if name == "agent_vault_profile_add_token":
                label = str(args.get("label") or "")
                url = str(args.get("url") or "")
                token = str(args.get("token") or "").strip()
                verify_connection(url, token)
                created, public_state = PROFILE_STORE.upsert_profile(
                    label=label,
                    url=url,
                    token=token,
                    auth_type="token",
                    activate=True,
                )
                _reset_active_profile_state()
                return (
                    json.dumps({"ok": True, "profile_id": created["id"]}),
                    False,
                    {"profile": created, "profiles": public_state},
                )

            if name == "agent_vault_profile_pair":
                label = str(args.get("label") or "")
                url = str(args.get("url") or "")
                code = str(args.get("code") or "")
                paired = redeem_pairing_code(url, code, label=label)
                created, public_state = PROFILE_STORE.upsert_profile(
                    label=label or paired["label"],
                    url=url,
                    token=paired["token"],
                    refresh_token=paired.get("refresh_token", ""),
                    auth_type="pair",
                    activate=True,
                )
                _reset_active_profile_state()
                return (
                    json.dumps({"ok": True, "profile_id": created["id"]}),
                    False,
                    {"profile": created, "profiles": public_state},
                )

            if name == "agent_vault_profile_device_start":
                label = str(args.get("label") or "").strip()
                url = str(args.get("url") or "")
                started = start_device_flow(url, client_name=label or "Agent Vault Antigravity")
                return json.dumps({"ok": True}), False, started

            if name == "agent_vault_profile_device_poll":
                label = str(args.get("label") or "")
                url = str(args.get("url") or "")
                device_code = str(args.get("device_code") or "")
                client_id = str(args.get("client_id") or DEFAULT_CLIENT_ID)
                polled = poll_device_flow(url, device_code, client_id=client_id)
                if polled.get("status") != "approved":
                    return json.dumps({"ok": True, "status": polled.get("status")}), False, polled
                created, public_state = PROFILE_STORE.upsert_profile(
                    label=label,
                    url=url,
                    token=str(polled["access_token"]),
                    refresh_token=str(polled.get("refresh_token") or ""),
                    client_id=str(polled.get("client_id") or client_id),
                    auth_type="device",
                    activate=True,
                )
                _reset_active_profile_state()
                return (
                    json.dumps({"ok": True, "status": "approved", "profile_id": created["id"]}),
                    False,
                    {"status": "approved", "profile": created, "profiles": public_state},
                )

            if name == "agent_vault_profile_rename":
                data = PROFILE_STORE.rename(
                    str(args.get("profile_id") or ""),
                    str(args.get("label") or ""),
                )
                return json.dumps({"ok": True}), False, data

            if name == "agent_vault_profile_delete":
                del_pid = str(args.get("profile_id") or "").strip()
                was_active, data = PROFILE_STORE.delete(del_pid)
                if del_pid:
                    try:
                        safe_pid = validate_profile_id(del_pid)
                        shutil.rmtree(MEDIA_CACHE_DIR / safe_pid, ignore_errors=True)
                        shutil.rmtree(THUMB_CACHE_DIR / safe_pid, ignore_errors=True)
                    except ValueError:
                        pass
                self.media_server.rotate_secret()
                if was_active:
                    _reset_active_profile_state()
                return json.dumps({"ok": True, "was_active": was_active}), False, {"was_active": was_active, "profiles": data}

            if name == "agent_vault_taxonomy_list":
                data = taxonomy_list(io_pool=self._io_pool)
                return json.dumps({"ok": True, "supported": data["supported"]}), False, data

            if name == "agent_vault_scope_manage":
                data = scope_manage(
                    action=str(args.get("action") or ""),
                    name=str(args.get("name") or ""),
                    description=str(args.get("description") or ""),
                    target_name=args.get("target_name"),
                )
                return json.dumps({"ok": True}), False, data

            if name == "agent_vault_tag_manage":
                data = tag_manage(
                    action=str(args.get("action") or ""),
                    tag=str(args.get("tag") or ""),
                    description=str(args.get("description") or ""),
                    target_tag=args.get("target_tag"),
                )
                return json.dumps({"ok": True}), False, data

            if name == "asset_upload":
                raw_profile = args.get("profile")
                if raw_profile is not None and not isinstance(raw_profile, str):
                    raise ValueError("profile must be a string")
                remote_args = {k: v for k, v in args.items() if k != "profile"}
                data = asset_upload_proxy(remote_args, profile=raw_profile)
                return json.dumps(data, ensure_ascii=False), False, data

            if name == "asset_download":
                raw_profile = args.get("profile")
                if raw_profile is not None and not isinstance(raw_profile, str):
                    raise ValueError("profile must be a string")
                data = asset_download_local(
                    uid=str(args.get("uid") or ""),
                    dest_path=args.get("dest_path"),
                    media_index=int(args.get("media_index") or 0),
                    public_only=bool(args.get("public_only", False)),
                    profile=raw_profile,
                )
                return json.dumps(data, ensure_ascii=False), False, data

            if name in _PROXIED_AGENT_TOOLS:
                raw_profile = args.get("profile")
                if raw_profile is not None and not isinstance(raw_profile, str):
                    raise ValueError("profile must be a string")
                remote_args = {k: v for k, v in args.items() if k != "profile"}
                data = _vault_call(name, remote_args, profile=raw_profile)
                if name in _MUTATING_AGENT_TOOLS:
                    clear_all_caches()
                return json.dumps(data, ensure_ascii=False), False, data

            return f"Unknown tool: {name}", True, None
        except Exception as err:
            logger.debug("Tool '%s' failed: %s", name, err)
            return str(err), True, None

    def handle(self, req: dict[str, Any]) -> None:
        req_id = req.get("id")
        method = req.get("method")
        if method == "initialize":
            self._send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "serverInfo": {"name": "agent-vault-app", "version": APP_VERSION},
                        "capabilities": {"tools": {}, "resources": {}},
                    },
                }
            )
        elif method in ("notifications/initialized", "initialized"):
            if req_id is not None:
                self._send({"jsonrpc": "2.0", "id": req_id, "result": {}})
        elif method == "ping":
            self._send({"jsonrpc": "2.0", "id": req_id, "result": {}})
        elif method == "resources/list":
            self._send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "resources": [
                            {
                                "uri": APP_URI,
                                "name": "Agent Vault",
                                "description": "Episodic memory, 3D semantic constellation graph, and multimedia assets viewer.",
                                "mimeType": APP_MIME,
                                "_meta": self._resource_meta(),
                            }
                        ]
                    },
                }
            )
        elif method == "resources/read":
            uri = (req.get("params") or {}).get("uri")
            if uri != APP_URI:
                self._send_error(req_id, -32602, f"Unknown resource URI: {uri}")
                return
            self._send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "contents": [
                            {
                                "uri": APP_URI,
                                "mimeType": APP_MIME,
                                "text": self._load_html(),
                                "_meta": self._resource_meta(),
                            }
                        ]
                    },
                }
            )
        elif method == "tools/list":
            self._send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}})
        elif method == "tools/call":
            params = req.get("params") or {}
            name = params.get("name")
            args = params.get("arguments") or {}
            if name not in {t["name"] for t in MCP_TOOLS}:
                self._send_error(req_id, -32601, f"Unknown tool: {name}")
                return

            def _run_tool() -> None:
                try:
                    text, is_err, structured = self.execute_tool(name, args)
                    res: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": is_err}
                    if structured is not None:
                        res["structuredContent"] = structured
                    self._send({"jsonrpc": "2.0", "id": req_id, "result": res})
                except Exception as err:
                    self._send_error(req_id, -32603, str(err))

            self._rpc_pool.submit(_run_tool)
        else:
            if req_id is not None:
                self._send_error(req_id, -32601, f"Method '{method}' not found")

    def run(self) -> None:
        _configure_stdio_utf8()
        try:
            for line in sys.stdin:
                line = line.strip()
                if not line:
                    continue
                try:
                    req = json.loads(line)
                except ValueError as err:
                    self._send_error(None, -32700, f"Parse error: {err}")
                    continue
                try:
                    self.handle(req)
                except Exception as err:
                    req_id = req.get("id") if isinstance(req, dict) else None
                    self._send_error(req_id, -32603, str(err))
        finally:
            self.close()


if __name__ == "__main__":
    _configure_stdio_utf8()
    logging.basicConfig(
        level=os.environ.get("AGENT_VAULT_APP_LOG_LEVEL", "WARNING").upper(),
        format="[agent-vault] %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    AgentVaultMCPAppServer().run()
