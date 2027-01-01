#!/usr/bin/env python3
"""
Agent Vault — Client-Agnostic MCP App Server for Antigravity.

Visualizes any self-hosted Agent Vault MCP server (https://github.com/Twinber/agent-vault-mcp):
  1. Episodic Memory — hybrid FTS + vector RRF search, private scope toggle,
     temporal navigation (memory_around), semantic links (memory_related),
     and an interactive 3D Semantic Constellation graph (pure Canvas 2D).
  2. Unified Asset Vault — dynamic collections, asset kind filters (image, video,
     audio, document, code, archive, other), privacy blur toggle, lazy batched
     thumbnails, high-res image viewer, inline audio, loopback HTTP Range (206)
     streaming for video (per-file HMAC signed URLs), safe escaped text preview
     for code/documents, and bi-directional memory ↔ asset links.

Token-Zero design:
Only `agent_vault_open` is exposed to the LLM; all browsing/search/detail/media
tools carry `_meta.ui.visibility = ["app"]` (app-only).
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import mimetypes
import os
import re
import sys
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
APP_VERSION = "0.3.0"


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
_VAULT_CLIENTS: list[VaultMCPClient] = []
_REFRESH_LOCK = threading.Lock()
_ACTIVE_PROFILE_GEN = 0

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


def _reset_active_profile_state() -> None:
    """Bump profile generation, close remote MCP clients, and clear all in-memory caches."""
    global _ACTIVE_PROFILE_GEN
    with _VAULT_CLIENTS_LOCK:
        _ACTIVE_PROFILE_GEN += 1
        clients = list(_VAULT_CLIENTS)
        _VAULT_CLIENTS.clear()
    for cli in clients:
        try:
            cli.close()
        except Exception as exc:
            logger.debug("Error closing vault client on profile switch: %s", exc)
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


def _get_vault_client() -> VaultMCPClient | None:
    active = PROFILE_STORE.get_active()
    if not active:
        return None
    profile_id = str(active["id"])
    base_url = str(active["url"])
    token = str(active["token"])
    with _VAULT_CLIENTS_LOCK:
        gen = _ACTIVE_PROFILE_GEN
    cli = getattr(_VAULT_TLS, "client", None)
    cli_gen = getattr(_VAULT_TLS, "gen", -1)
    cli_pid = getattr(_VAULT_TLS, "profile_id", None)
    if cli is not None and cli_gen == gen and cli_pid == profile_id and cli.token == token:
        return cli
    if cli is not None:
        try:
            cli.close()
        except Exception as exc:
            logger.debug("Error closing stale thread-local vault client: %s", exc)
        _VAULT_TLS.client = None
    cli = VaultMCPClient(base_url, token)
    _VAULT_TLS.client = cli
    _VAULT_TLS.gen = gen
    _VAULT_TLS.profile_id = profile_id
    with _VAULT_CLIENTS_LOCK:
        if gen == _ACTIVE_PROFILE_GEN:
            _VAULT_CLIENTS.append(cli)
    return cli


def _close_all_vault_clients() -> None:
    with _VAULT_CLIENTS_LOCK:
        clients = list(_VAULT_CLIENTS)
        _VAULT_CLIENTS.clear()
    for cli in clients:
        try:
            cli.close()
        except Exception as exc:
            logger.debug("Error closing vault client: %s", exc)


def _try_refresh_active_token(failed_token: str) -> bool:
    with _REFRESH_LOCK:
        active = PROFILE_STORE.get_active()
        if not active:
            return False
        current_token = str(active.get("token") or "").strip()
        if current_token and current_token != failed_token:
            # Another thread already rotated the token while we waited on _REFRESH_LOCK.
            return True
        rt = str(active.get("refresh_token") or "").strip()
        if not rt:
            return False
        pid = str(active["id"])
        base_url = str(active["url"])
        client_id = str(active.get("client_id") or DEFAULT_CLIENT_ID).strip() or DEFAULT_CLIENT_ID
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
        _reset_active_profile_state()
        return True


def _vault_call(tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    cli = _get_vault_client()
    if cli is None:
        raise RuntimeError(
            "No vault profile is connected yet. Connect a vault in Agent Vault first."
        )
    failed_token = str(getattr(cli, "token", "") or "")
    try:
        return cli.call_tool(tool_name, arguments or {})
    except UnauthorizedError as exc:
        if _try_refresh_active_token(failed_token):
            refreshed_cli = _get_vault_client()
            if refreshed_cli is not None:
                return refreshed_cli.call_tool(tool_name, arguments or {})
        raise RuntimeError(
            "Authentication failed (HTTP 401). Reconnect this vault profile or update its token."
        ) from exc
    except (SessionExpiredError, TransportError) as exc:
        logger.info("Retrying %s once after session/transport issue: %s", tool_name, exc)
        cli.session_id = None
        return cli.call_tool(tool_name, arguments or {})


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
        "is_private": bool(r.get("is_private", False)),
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
    exclude_private: bool = False,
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
            "exclude_private": exclude_private,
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
                "is_private": bool(r.get("is_private", False)),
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
                idx_meta = _vault_call("memory_index", {"limit": 1, "offset": 0, "exclude_private": exclude_private})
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
                "exclude_private": exclude_private,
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
                    "collection": str(a.get("collection") or "default"),
                    "title": str(a.get("title") or a["uid"]),
                    "kind": infer_entry_kind(a),
                    "ts": str(a.get("ts") or ""),
                    "role": str(a.get("role") or "attachment"),
                    "is_private": bool(a.get("is_private", False)),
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
                        "collection": "",
                        "title": str(link["asset_uid"]),
                        "kind": "other",
                        "ts": str(link.get("created_at") or ""),
                        "role": str(link.get("role") or "attachment"),
                        "is_private": False,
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
            "is_private": bool(row.get("is_private", False)),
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
        sc = n.get("scope") or "note"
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
                    "is_private": bool(n.get("is_private", False)),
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
            "is_private": bool(n.get("is_private", False)),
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
    collection: str = "all",
    kind: str = "all",
    tag: str = "",
    query: str = "",
    limit: int = DEFAULT_PAGE_SIZE,
    offset: int = 0,
) -> dict[str, Any]:
    col_arg = collection.strip() if (collection and collection != "all") else None
    kind_arg = normalize_kind_filter(kind)
    tag_arg = normalize_tag_filter(tag)
    req_limit = max(1, min(int(limit or DEFAULT_PAGE_SIZE), MAX_PAGE_SIZE))
    req_offset = max(0, int(offset or 0))

    degraded = None
    remote_total: int | None = None
    remote_collections: dict[str, int] | None = None
    remote_kinds: dict[str, int] | None = None
    has_more = False

    if query and query.strip():
        search_args: dict[str, Any] = {
            "query": query.strip(),
            "collection": col_arg,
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
                "collection": r["collection"],
                "kind": infer_entry_kind(r),
                "is_private": bool(r.get("is_private", False)),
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
    else:
        raw_entries = []
        fell_back = False
        cur_offset = req_offset
        while len(raw_entries) < req_limit:
            page_n = min(100, req_limit - len(raw_entries))
            args: dict[str, Any] = {"limit": page_n, "offset": cur_offset}
            if col_arg:
                args["collection"] = col_arg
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
                if isinstance(res.get("collections"), dict):
                    remote_collections = {str(k): int(v) for k, v in res["collections"].items()}
                if isinstance(res.get("kinds"), dict):
                    remote_kinds = {str(k): int(v) for k, v in res["kinds"].items()}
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
                "collection": r["collection"],
                "kind": infer_entry_kind(r),
                "is_private": bool(r.get("is_private", False)),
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

    if remote_collections is not None:
        collections = dict(remote_collections)
    else:
        collections = {}
        for e in entries:
            c = str(e.get("collection") or "default")
            collections[c] = collections.get(c, 0) + 1

    if remote_kinds is not None:
        kinds_map = dict(remote_kinds)
    else:
        kinds_map = {}
        for e in entries:
            k = str(e.get("kind") or "other")
            kinds_map[k] = kinds_map.get(k, 0) + 1

    return {
        "entries": entries,
        "collections": [
            {"collection": k, "count": v}
            for k, v in sorted(collections.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "kinds": [
            {"kind": k, "count": v}
            for k, v in sorted(kinds_map.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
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
                    "scope": str(m.get("scope") or "note"),
                    "title": str(m.get("title") or m["uid"]),
                    "ts": str(m.get("ts") or ""),
                    "role": str(m.get("role") or "attachment"),
                    "status": str(m.get("status") or "active"),
                    "is_private": bool(m.get("is_private", False)),
                }
            )
    return {
        "entry": {
            "uid": row["uid"],
            "collection": row["collection"],
            "kind": entry_kind,
            "is_private": bool(row.get("is_private", False)),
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
        if size <= 680 * 1024:
            b64 = base64.b64encode(resolved.read_bytes()).decode("ascii")
            return {"kind": "audio", "data_uri": f"data:{mime};base64,{b64}", "size_bytes": size, "mime_type": mime}
        preview_uri = transcode_audio_preview(resolved, _active_thumb_cache_dir(), THUMB_CACHE_MAX_BYTES)
        if preview_uri:
            return {"kind": "audio", "data_uri": preview_uri, "size_bytes": size, "mime_type": "audio/mpeg"}
        if media_server is None:
            raise RuntimeError("Local media server unavailable")
        stream_url = media_server.sign_url(resolved, download=False, ttl_seconds=600)
        return {"kind": "audio", "url": stream_url, "size_bytes": size, "mime_type": mime}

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


def _normalize_tag_filter(raw: str | None) -> str | None:
    return normalize_tag_filter(raw)


# ============================================================================
# MCP Tools & Protocol Server (Token-Zero: 1 public tool + 17 app-only tools)
# ============================================================================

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
                "collection": {
                    "type": "string",
                    "description": "Optional collection filter when opening 'assets' (default: 'all')",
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
                "collection": {"type": "string"},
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
                "exclude_private": {"type": "boolean"},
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
        "description": "App-only: lists and searches unified asset entries across collections and kinds.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "collection": {"type": "string"},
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
]


class AgentVaultMCPAppServer:
    def __init__(self) -> None:
        ensure_private_dir(MEDIA_CACHE_DIR)
        ensure_private_dir(THUMB_CACHE_DIR)
        self.media_server = LocalMediaServer([MEDIA_CACHE_DIR])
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
        collection: str = "all",
        kind: str = "all",
        tag: str = "",
        include_superseded: bool = False,
        query: str = "",
        uid: str = "",
    ) -> dict[str, Any]:
        clear_all_caches()
        tab_clean = tab if tab in ("memory", "assets") else "memory"
        col_clean = collection.strip() if collection and collection.strip() else "all"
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
                "collection": col_clean,
                "kind": kind_clean,
                "tag": tag_clean,
                "query": query or "",
                "uid": uid or "",
                "overview": {"memory": {"total": 0}, "assets": {"total": 0, "collections": {}, "kinds": {}}},
                "memory": {"memories": [], "scopes": [], "top_tags": [], "total": 0, "offset": 0, "has_more": False},
                "assets": {"entries": [], "collections": [], "kinds": [], "total": 0, "offset": 0, "has_more": False},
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
            "collections": [],
            "kinds": [],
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
                collection=col_clean,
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
        ov_collections = {
            str(c["collection"]): int(c["count"])
            for c in (asset_data.get("collections") or [])
            if isinstance(c, dict) and c.get("collection")
        }
        ov_kinds = {
            str(k["kind"]): int(k["count"])
            for k in (asset_data.get("kinds") or [])
            if isinstance(k, dict) and k.get("kind")
        }
        ov = {
            "memory": {"total": int(mem_data.get("total_available", mem_data.get("total", 0)))},
            "assets": {
                "total": int(asset_data.get("total", 0)),
                "collections": ov_collections,
                "kinds": ov_kinds,
            },
        }

        return {
            "configured": True,
            "needs_onboarding": False,
            "error": err_msg,
            "profiles": profiles_public,
            "tab": tab_clean,
            "collection": col_clean,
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
                    collection=args.get("collection") or "all",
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
                    collection=args.get("collection") or "all",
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
                    exclude_private=bool(args.get("exclude_private", False)),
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
                    collection=args.get("collection") or "all",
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
                was_active, data = PROFILE_STORE.delete(str(args.get("profile_id") or ""))
                if was_active:
                    _reset_active_profile_state()
                return json.dumps({"ok": True, "was_active": was_active}), False, {"was_active": was_active, "profiles": data}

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
