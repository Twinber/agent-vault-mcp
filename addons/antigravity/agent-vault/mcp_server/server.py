#!/usr/bin/env python3
"""
Agent Vault — Client-Agnostic MCP App Server for Antigravity.

Visualizes any self-hosted Agent Vault MCP server (https://github.com/Twinber/agent-vault-mcp):
  1. Episodic Memory — hybrid FTS + vector RRF search, private scope toggle,
     temporal navigation (memory_around), semantic links (memory_related),
     and an interactive 3D Semantic Constellation graph (pure Canvas 2D).
  2. Multimedia Asset Vault — dynamic collections, privacy blur toggle,
     lazy batched thumbnails, high-res image viewer, inline audio, and
     loopback HTTP Range (206) streaming for video.

Token-Zero design:
Only `agent_vault_open` is exposed to the LLM; all browsing/search/detail/media
tools carry `_meta.ui.visibility = ["app"]` (app-only).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import mimetypes
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

try:
    from PIL import Image
except Exception:
    Image = None

# Allow sibling imports regardless of cwd
sys.path.insert(0, str(Path(__file__).resolve().parent))
from vault_client import VaultMCPClient, load_vault_config  # noqa: E402

APP_URI = "ui://agent-vault/app.html"
APP_MIME = "text/html;profile=mcp-app"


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

_VAULT_TLS = threading.local()
_VAULT_CONFIG_WARNED = False
_VAULT_ENTRY_CACHE: dict[str, dict[str, Any]] = {}
_VAULT_ENTRY_LOCK = threading.Lock()
_VAULT_GRAPH_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_VAULT_GRAPH_LOCK = threading.Lock()


def _get_vault_config_status() -> tuple[bool, str]:
    try:
        load_vault_config()
        return True, ""
    except Exception as exc:
        return False, str(exc)


def _get_vault_client() -> VaultMCPClient | None:
    global _VAULT_CONFIG_WARNED
    cli = getattr(_VAULT_TLS, "client", None)
    if cli is not None:
        return cli
    try:
        base_url, token = load_vault_config()
    except Exception as exc:
        if not _VAULT_CONFIG_WARNED:
            _VAULT_CONFIG_WARNED = True
            sys.stderr.write(f"[agent-vault] {exc}\n")
        return None
    cli = VaultMCPClient(base_url, token)
    _VAULT_TLS.client = cli
    return cli


def _vault_call(tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    cli = _get_vault_client()
    if cli is None:
        raise RuntimeError(
            "Agent Vault server is not configured. Set AGENT_VAULT_URL and "
            "AGENT_VAULT_TOKEN in the plugin settings."
        )
    try:
        return cli.call_tool(tool_name, arguments or {})
    except Exception:
        # Re-initialize session once in case the remote mcp-session-id expired.
        cli.session_id = None
        return cli.call_tool(tool_name, arguments or {})


def _ensure_media_local(media_id: int, rel_path: str, sha256: str = "") -> Path:
    safe_name = Path(rel_path).name or f"media_{media_id}"
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", safe_name)
    key = (sha256 or str(media_id))[:12]
    local_path = MEDIA_CACHE_DIR / f"{media_id}_{key}_{safe_name}"
    if local_path.is_file() and local_path.stat().st_size > 0:
        return local_path
    MEDIA_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    signed = _vault_call(
        "asset_signed_url",
        {"media_id": int(media_id), "public_only": False, "ttl_seconds": 300},
    )
    cli = _get_vault_client()
    if cli is None:
        raise RuntimeError("Agent Vault client unavailable")
    return cli.download_signed(signed["url"], local_path)


def _asset_get_cached(uid: str) -> dict[str, Any]:
    with _VAULT_ENTRY_LOCK:
        cached = _VAULT_ENTRY_CACHE.get(uid)
    if cached is not None:
        return cached
    entry = _vault_call("asset_get", {"uid": uid})
    with _VAULT_ENTRY_LOCK:
        _VAULT_ENTRY_CACHE[uid] = entry
    return entry


def _asset_list_all(
    collection: str | None = None,
    tag: str | None = None,
    max_items: int = 300,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    offset = 0
    while len(items) < max_items:
        page = min(50, max_items - len(items))
        args: dict[str, Any] = {"limit": page, "offset": offset}
        if collection:
            args["collection"] = collection
        if tag:
            args["tag"] = tag
        res = _vault_call("asset_list", args)
        batch = res.get("entries", [])
        if not batch:
            break
        items.extend(batch)
        if len(batch) < page:
            break
        offset += len(batch)
    return items


def _excerpt(text: str, max_len: int = 160) -> str:
    clean = re.sub(r"\s+", " ", (text or "")).strip()
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 1].rstrip() + "…"


class LocalMediaServer:
    """Thread-safe loopback HTTP server with RFC 7233 Range support for cached video/audio."""

    def __init__(self, allowed_roots: list[Path]) -> None:
        self.token = secrets.token_urlsafe(24)
        self.allowed_roots = [Path(r).resolve() for r in allowed_roots]
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.port = 0
        self.origin = ""
        self._start()

    def _is_allowed(self, target: Path) -> bool:
        try:
            res = target.resolve()
        except Exception:
            return False
        if not res.is_file():
            return False
        return any(res == root or root in res.parents for root in self.allowed_roots)

    def _start(self) -> None:
        srv = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _common(self, ctype: str, length: int, extra: dict[str, str] | None = None) -> None:
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(length))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Range")
                self.send_header("Cross-Origin-Resource-Policy", "cross-origin")
                self.send_header("Cache-Control", "private, max-age=300")
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)

            def do_OPTIONS(self) -> None:
                self.send_response(204)
                self._common("text/plain", 0)
                self.end_headers()

            def do_HEAD(self) -> None:
                self._serve(send_body=False)

            def do_GET(self) -> None:
                self._serve(send_body=True)

            def _serve(self, send_body: bool = True) -> None:
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path != "/media":
                    self.send_error(404, "Not found")
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                token = (qs.get("token") or [""])[0]
                if not secrets.compare_digest(token, srv.token):
                    self.send_error(403, "Forbidden")
                    return
                raw_path = (qs.get("path") or [""])[0]
                if not raw_path:
                    self.send_error(400, "Missing path")
                    return
                target = Path(raw_path)
                if not srv._is_allowed(target):
                    self.send_error(404, "Not found")
                    return

                resolved = target.resolve()
                size = resolved.stat().st_size
                ctype, _ = mimetypes.guess_type(str(resolved))
                if not ctype:
                    ctype = {
                        ".png": "image/png",
                        ".jpg": "image/jpeg",
                        ".jpeg": "image/jpeg",
                        ".webp": "image/webp",
                        ".gif": "image/gif",
                        ".mp4": "video/mp4",
                        ".webm": "video/webm",
                        ".wav": "audio/wav",
                        ".mp3": "audio/mpeg",
                    }.get(resolved.suffix.lower(), "application/octet-stream")

                range_hdr = self.headers.get("Range")
                start, end, status, extra = 0, size - 1, 200, {}
                if range_hdr and range_hdr.startswith("bytes="):
                    try:
                        spec = range_hdr.replace("bytes=", "", 1).split(",")[0].strip()
                        rs, re_ = spec.split("-")
                        if rs == "":
                            start = max(0, size - int(re_))
                            end = size - 1
                        else:
                            start = int(rs)
                            end = int(re_) if re_ else size - 1
                        if start >= size or start > end:
                            self.send_response(416)
                            self.send_header("Content-Range", f"bytes */{size}")
                            self.send_header("Content-Length", "0")
                            self.end_headers()
                            return
                        end = min(end, size - 1)
                        status = 206
                        extra["Content-Range"] = f"bytes {start}-{end}/{size}"
                    except Exception:
                        start, end, status, extra = 0, size - 1, 200, {}

                length = max(0, end - start + 1)
                self.send_response(status)
                self._common(ctype, length, extra)
                self.end_headers()
                if not send_body or length == 0:
                    return
                try:
                    with open(resolved, "rb") as f:
                        f.seek(start)
                        rem = length
                        while rem > 0:
                            chunk = f.read(min(65536, rem))
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            rem -= len(chunk)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()


def _is_media_allowed(target: Path) -> bool:
    root = MEDIA_CACHE_DIR.resolve()
    try:
        res = target.resolve()
    except Exception:
        return False
    if not res.is_file():
        return False
    return res == root or root in res.parents


def _make_thumb_data_uri(
    file_path: str,
    max_w: int = 384,
    max_h: int = 240,
    quality: int = 76,
) -> str:
    if not file_path:
        return ""
    p = Path(file_path)
    if not _is_media_allowed(p):
        return ""
    resolved = p.resolve()
    stat = resolved.stat()
    cache_key = hashlib.sha256(
        f"{resolved}|{stat.st_mtime_ns}|{max_w}x{max_h}q{quality}".encode()
    ).hexdigest()[:20]
    THUMB_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_file = THUMB_CACHE_DIR / f"{cache_key}.jpg"

    if cache_file.exists():
        raw = cache_file.read_bytes()
        return "data:image/jpeg;base64," + base64.b64encode(raw).decode("ascii")

    ext = resolved.suffix.lower()
    jpg_bytes: bytes | None = None
    if ext in (".mp4", ".webm", ".mov", ".mkv"):
        try:
            tmp_out = THUMB_CACHE_DIR / f".tmp_{cache_key}.jpg"
            subprocess.run(
                [
                    "ffmpeg", "-y", "-ss", "00:00:01", "-i", str(resolved),
                    "-frames:v", "1", "-vf", f"scale='min({max_w},iw)':-2",
                    "-q:v", "5", str(tmp_out),
                ],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8, check=False,
            )
            if not tmp_out.exists() or tmp_out.stat().st_size == 0:
                subprocess.run(
                    [
                        "ffmpeg", "-y", "-i", str(resolved),
                        "-frames:v", "1", "-vf", f"scale='min({max_w},iw)':-2",
                        "-q:v", "5", str(tmp_out),
                    ],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8, check=False,
                )
            if tmp_out.exists() and tmp_out.stat().st_size > 0:
                jpg_bytes = tmp_out.read_bytes()
                tmp_out.replace(cache_file)
        except Exception:
            pass
    elif Image is not None:
        try:
            with Image.open(resolved) as im:
                if im.mode not in ("RGB", "L") or im.mode == "L":
                    im = im.convert("RGB")
                im.thumbnail((max_w, max_h), Image.Resampling.LANCZOS)
                buf = io.BytesIO()
                im.save(buf, format="JPEG", quality=quality, optimize=True)
                jpg_bytes = buf.getvalue()
                cache_file.write_bytes(jpg_bytes)
        except Exception:
            pass
    elif ext in (".jpg", ".jpeg", ".png", ".webp", ".gif") and stat.st_size <= 512 * 1024:
        mime = mimetypes.guess_type(str(resolved))[0] or "image/jpeg"
        b64 = base64.b64encode(resolved.read_bytes()).decode("ascii")
        return f"data:{mime};base64,{b64}"

    if jpg_bytes:
        return "data:image/jpeg;base64," + base64.b64encode(jpg_bytes).decode("ascii")
    return ""


# ============================================================================
# Data Providers (exclusively backed by remote/local Agent Vault MCP server)
# ============================================================================


def get_overview() -> dict[str, Any]:
    overview: dict[str, Any] = {
        "memory": {"total": 0},
        "assets": {"total": 0, "collections": {}},
    }
    if _get_vault_client() is None:
        return overview
    try:
        idx = _vault_call("memory_index", {"limit": 1, "offset": 0})
        overview["memory"]["total"] = int(idx.get("total", 0))
    except Exception:
        pass
    try:
        all_entries = _asset_list_all(max_items=500)
        overview["assets"]["total"] = len(all_entries)
        cols: dict[str, int] = {}
        for item in all_entries:
            col = str(item.get("collection") or "default")
            cols[col] = cols.get(col, 0) + 1
        overview["assets"]["collections"] = cols
    except Exception:
        pass
    return overview


def memory_list(
    scope: str = "all",
    query: str = "",
    limit: int = 200,
    exclude_private: bool = False,
) -> dict[str, Any]:
    scope_arg = scope.strip() if (scope and scope != "all") else None
    req_limit = max(1, min(int(limit or 200), 300))

    idx_page1 = _vault_call(
        "memory_index",
        {"limit": min(100, req_limit), "offset": 0, "exclude_private": exclude_private},
    )
    scope_counts = idx_page1.get("scopes") or {}
    scopes = [
        {"scope": k, "count": int(v)}
        for k, v in sorted(scope_counts.items(), key=lambda kv: (-int(kv[1]), kv[0]))
    ]

    degraded = None
    strategy = None

    if query and query.strip():
        search_res = _vault_call(
            "memory_search",
            {
                "query": query.strip(),
                "limit": min(req_limit, 25),
                "mode": "relevant",
                "scope": scope_arg,
                "exclude_private": exclude_private,
            },
        )
        degraded = search_res.get("degraded")
        strategy = search_res.get("strategy")
        memories = [
            {
                "uid": r["uid"],
                "ts": r["ts"],
                "scope": r["scope"],
                "is_private": bool(r.get("is_private", False)),
                "title": r["title"],
                "excerpt": _excerpt(r.get("snippet", ""), 150),
                "matched_by": r.get("matched_by") or [],
                "vector_similarity": r.get("vector_similarity"),
            }
            for r in search_res.get("results", [])
        ]
    else:
        if scope_arg:
            idx_scoped = _vault_call(
                "memory_index",
                {
                    "limit": min(100, req_limit),
                    "offset": 0,
                    "scope": scope_arg,
                    "exclude_private": exclude_private,
                },
            )
            entries = list(idx_scoped.get("entries", []))
            total_available = int(idx_scoped.get("total", len(entries)))
        else:
            entries = list(idx_page1.get("entries", []))
            total_available = int(idx_page1.get("total", len(entries)))
        offset = len(entries)
        while req_limit > len(entries) and offset < total_available:
            page_n = min(100, req_limit - len(entries))
            args: dict[str, Any] = {
                "limit": page_n,
                "offset": offset,
                "exclude_private": exclude_private,
            }
            if scope_arg:
                args["scope"] = scope_arg
            idx_next = _vault_call("memory_index", args)
            batch = idx_next.get("entries", [])
            if not batch:
                break
            entries.extend(batch)
            offset += len(batch)
        memories = [
            {
                "uid": r["uid"],
                "ts": r["ts"],
                "scope": r["scope"],
                "is_private": bool(r.get("is_private", False)),
                "title": r["title"],
                "excerpt": "",
                "matched_by": [],
                "vector_similarity": None,
            }
            for r in entries[:req_limit]
        ]

    return {
        "memories": memories,
        "total": len(memories),
        "scopes": scopes,
        "degraded": degraded,
        "strategy": strategy,
    }


def memory_get(uid: str) -> dict[str, Any]:
    row = _vault_call("memory_get", {"uid": str(uid)})
    around = _vault_call("memory_around", {"uid": row["uid"], "window": 1}).get("entries", [])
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

    related_items: list[dict[str, Any]] = []
    related_source = "empty"
    try:
        rel = _vault_call(
            "memory_related",
            {"uid": row["uid"], "limit": 5, "min_similarity": 0.35},
        )
        related_items = rel.get("related", [])
        related_source = rel.get("source", "empty")
    except Exception:
        pass

    return {
        "memory": {
            "uid": row["uid"],
            "ts": row["ts"],
            "scope": row["scope"],
            "is_private": bool(row.get("is_private", False)),
            "title": row["title"],
            "body": row["body"],
            "sha256": row.get("sha256", ""),
            "src": row.get("src", "mcp"),
            "created_at": row.get("created_at", ""),
            "prev": prev_item,
            "next": next_item,
            "related": related_items,
            "related_source": related_source,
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


def memory_graph(scope: str = "all") -> dict[str, Any]:
    now = time.time()
    with _VAULT_GRAPH_LOCK:
        cached_data = _VAULT_GRAPH_CACHE.get("data")
        cached_ts = float(_VAULT_GRAPH_CACHE.get("ts") or 0.0)
    if cached_data is not None and (now - cached_ts) < 120.0:
        return _filter_graph_payload(cached_data, scope)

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
        except Exception:
            return uid, []

    edge_map: dict[tuple[str, str], float] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        for src_uid, rels in pool.map(_fetch_rel, [n["uid"] for n in nodes]):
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
    tag: str = "",
    query: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    col_arg = collection if (collection and collection != "all") else None
    tag_arg = tag if (tag and tag != "all") else None
    req_limit = max(1, min(int(limit or 200), 250))

    degraded = None
    if query and query.strip():
        res = _vault_call(
            "asset_search",
            {"query": query.strip(), "collection": col_arg, "limit": min(req_limit, 30)},
        )
        degraded = res.get("degraded")
        raw_entries = res.get("results", [])
        entries = [
            {
                "uid": r["uid"],
                "collection": r["collection"],
                "is_private": bool(r.get("is_private", False)),
                "ts": r["ts"],
                "title": r["title"],
                "excerpt": _excerpt(r.get("description", ""), 130),
                "media_count": int(r.get("media_count", 1)),
                "matched_by": r.get("matched_by") or [],
                "vector_similarity": r.get("vector_similarity"),
            }
            for r in raw_entries
        ]
    else:
        raw_entries = _asset_list_all(collection=col_arg, tag=tag_arg, max_items=req_limit)
        entries = [
            {
                "uid": r["uid"],
                "collection": r["collection"],
                "is_private": bool(r.get("is_private", False)),
                "ts": r["ts"],
                "title": r["title"],
                "excerpt": "",
                "media_count": int(r.get("media_count", 1)),
                "matched_by": [],
                "vector_similarity": None,
            }
            for r in raw_entries
        ]

    # Compute available collections from unfiltered list if we fetched all
    collections: dict[str, int] = {}
    for e in entries:
        c = str(e.get("collection") or "default")
        collections[c] = collections.get(c, 0) + 1

    return {
        "entries": entries,
        "collections": [
            {"collection": k, "count": v}
            for k, v in sorted(collections.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "total": len(entries),
        "degraded": degraded,
    }


def asset_get(uid: str) -> dict[str, Any]:
    row = _asset_get_cached(str(uid))
    media = []
    for m in row.get("media", []):
        media.append(
            {
                "media_id": m["media_id"],
                "role": m.get("role", "image"),
                "label": m.get("label", ""),
                "rel_path": m["rel_path"],
                "sha256": m.get("sha256", ""),
                "descriptor": f"vault_media:{m['media_id']}:{m.get('sha256', '')}:{m['rel_path']}",
                "mime_type": m.get("mime_type", "application/octet-stream"),
            }
        )
    has_video = any(m["role"] == "video" for m in media)
    return {
        "entry": {
            "uid": row["uid"],
            "collection": row["collection"],
            "is_private": bool(row.get("is_private", False)),
            "ts": row["ts"],
            "title": row["title"],
            "description": row.get("description", ""),
            "media_type": "video" if has_video else "image",
            "file_sha256": (row.get("media") or [{}])[0].get("sha256", ""),
            "media": media,
            "tags": row.get("tags", []),
        }
    }


def asset_thumbs(uids: list[str]) -> dict[str, Any]:
    if not uids:
        return {"thumbs": {}}
    clean_uids = [str(u) for u in uids[:24]]

    def _thumb_for_uid(uid: str) -> tuple[str, str]:
        try:
            entry = _asset_get_cached(uid)
            media = entry.get("media") or []
            if not media:
                return uid, ""
            primary = media[0]
            local_path = _ensure_media_local(
                primary["media_id"], primary["rel_path"], primary.get("sha256", "")
            )
            return uid, _make_thumb_data_uri(str(local_path), max_w=384, max_h=240, quality=76)
        except Exception:
            return uid, ""

    thumbs: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        for uid, uri in pool.map(_thumb_for_uid, clean_uids):
            if uri:
                thumbs[uid] = uri
    return {"thumbs": thumbs}


def asset_media_data(
    descriptor: str,
    role: str = "image",
    media_origin: str = "",
    media_token: str = "",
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

    ext = resolved.suffix.lower()
    size = resolved.stat().st_size

    if role == "video" or ext in (".mp4", ".webm", ".mov", ".mkv"):
        stream_url = (
            f"{media_origin}/media?path={urllib.parse.quote(str(resolved))}"
            f"&token={urllib.parse.quote(media_token)}"
        )
        poster = _make_thumb_data_uri(str(resolved), max_w=960, max_h=600, quality=80)
        return {"kind": "video", "url": stream_url, "poster": poster}

    if role == "audio" or ext in (".wav", ".mp3", ".ogg", ".m4a", ".flac"):
        if size <= 680 * 1024:
            mime = mimetypes.guess_type(str(resolved))[0] or "audio/wav"
            b64 = base64.b64encode(resolved.read_bytes()).decode("ascii")
            return {"kind": "audio", "data_uri": f"data:{mime};base64,{b64}"}
        cache_key = hashlib.sha256(
            f"audio|{resolved}|{resolved.stat().st_mtime_ns}".encode()
        ).hexdigest()[:20]
        THUMB_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        mp3_cache = THUMB_CACHE_DIR / f"{cache_key}.mp3"
        if not mp3_cache.exists():
            subprocess.run(
                ["ffmpeg", "-y", "-i", str(resolved), "-b:a", "128k", str(mp3_cache)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False,
            )
        if mp3_cache.exists() and mp3_cache.stat().st_size <= 680 * 1024:
            b64 = base64.b64encode(mp3_cache.read_bytes()).decode("ascii")
            return {"kind": "audio", "data_uri": f"data:audio/mpeg;base64,{b64}"}
        stream_url = (
            f"{media_origin}/media?path={urllib.parse.quote(str(resolved))}"
            f"&token={urllib.parse.quote(media_token)}"
        )
        return {"kind": "audio", "url": stream_url}

    uri = _make_thumb_data_uri(str(resolved), max_w=1600, max_h=1200, quality=86)
    return {"kind": "image", "data_uri": uri}


# ============================================================================
# MCP Tools & Protocol Server (Token-Zero: 1 public tool + 8 app-only tools)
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
        "description": "App-only: loads overview counts, local media credentials, and initial lists.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tab": {"type": "string"},
                "collection": {"type": "string"},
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
                "exclude_private": {"type": "boolean"},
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
        "description": "App-only: lists and searches multimedia asset entries.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "collection": {"type": "string"},
                "tag": {"type": "string"},
                "query": {"type": "string"},
                "limit": {"type": "integer"},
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
        "description": "App-only: returns high-res image/audio data URI or Range streaming URL for video.",
        "inputSchema": {
            "type": "object",
            "required": ["descriptor"],
            "properties": {"descriptor": {"type": "string"}, "role": {"type": "string"}},
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
]


class AgentVaultMCPAppServer:
    def __init__(self) -> None:
        MEDIA_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        self.media_server = LocalMediaServer([MEDIA_CACHE_DIR])

    def _send(self, payload: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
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
        query: str = "",
        uid: str = "",
    ) -> dict[str, Any]:
        with _VAULT_GRAPH_LOCK:
            _VAULT_GRAPH_CACHE["ts"] = 0.0
            _VAULT_GRAPH_CACHE["data"] = None
        tab_clean = tab if tab in ("memory", "assets") else "memory"
        col_clean = collection.strip() if collection and collection.strip() else "all"

        configured, config_error = _get_vault_config_status()
        if not configured:
            return {
                "configured": False,
                "error": config_error,
                "tab": tab_clean,
                "collection": col_clean,
                "query": query or "",
                "uid": uid or "",
                "media_origin": self.media_server.origin,
                "media_token": self.media_server.token,
                "overview": {"memory": {"total": 0}, "assets": {"total": 0, "collections": {}}},
                "memory": {"memories": [], "scopes": [], "total": 0},
                "assets": {"entries": [], "collections": [], "total": 0},
            }

        ov = get_overview()
        mem_data: dict[str, Any] = {"memories": [], "scopes": [], "total": 0}
        asset_data: dict[str, Any] = {"entries": [], "collections": [], "total": 0}
        err_msg = ""
        try:
            mem_data = memory_list(query=query if tab_clean == "memory" else "")
        except Exception as exc:
            err_msg = str(exc)
        try:
            asset_data = asset_list(
                collection=col_clean,
                query=query if tab_clean == "assets" else "",
            )
        except Exception as exc:
            if not err_msg:
                err_msg = str(exc)

        return {
            "configured": True,
            "error": err_msg,
            "tab": tab_clean,
            "collection": col_clean,
            "query": query or "",
            "uid": uid or "",
            "media_origin": self.media_server.origin,
            "media_token": self.media_server.token,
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
                    query=args.get("query") or "",
                    uid=args.get("uid") or "",
                )
                return json.dumps({"ok": True, "configured": payload["configured"]}), False, payload

            if name == "agent_vault_memory_list":
                data = memory_list(
                    scope=args.get("scope") or "all",
                    query=args.get("query") or "",
                    limit=args.get("limit") or 200,
                    exclude_private=bool(args.get("exclude_private", False)),
                )
                return json.dumps({"ok": True, "total": data["total"]}), False, data

            if name == "agent_vault_memory_get":
                return json.dumps({"ok": True}), False, memory_get(args.get("uid") or "")

            if name == "agent_vault_memory_graph":
                data = memory_graph(scope=args.get("scope") or "all")
                return (
                    json.dumps({"ok": True, "nodes": len(data["nodes"]), "edges": len(data["edges"])}),
                    False,
                    data,
                )

            if name == "agent_vault_asset_list":
                data = asset_list(
                    collection=args.get("collection") or "all",
                    tag=args.get("tag") or "",
                    query=args.get("query") or "",
                    limit=args.get("limit") or 200,
                )
                return json.dumps({"ok": True, "total": data["total"]}), False, data

            if name == "agent_vault_asset_get":
                return json.dumps({"ok": True}), False, asset_get(args.get("uid") or "")

            if name == "agent_vault_asset_thumbs":
                return json.dumps({"ok": True}), False, asset_thumbs(args.get("uids") or [])

            if name == "agent_vault_asset_media":
                return (
                    json.dumps({"ok": True}),
                    False,
                    asset_media_data(
                        args.get("descriptor") or "",
                        role=args.get("role") or "image",
                        media_origin=self.media_server.origin,
                        media_token=self.media_server.token,
                    ),
                )

            return f"Unknown tool: {name}", True, None
        except Exception as err:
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
                        "serverInfo": {"name": "agent-vault-app", "version": "0.1.0"},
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
            text, is_err, structured = self.execute_tool(name, args)
            res: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": is_err}
            if structured is not None:
                res["structuredContent"] = structured
            self._send({"jsonrpc": "2.0", "id": req_id, "result": res})
        else:
            if req_id is not None:
                self._send_error(req_id, -32601, f"Method '{method}' not found")

    def run(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except Exception as err:
                self._send_error(None, -32700, f"Parse error: {err}")
                continue
            try:
                self.handle(req)
            except Exception as err:
                self._send_error(req.get("id") if isinstance(req, dict) else None, -32603, str(err))


if __name__ == "__main__":
    AgentVaultMCPAppServer().run()
