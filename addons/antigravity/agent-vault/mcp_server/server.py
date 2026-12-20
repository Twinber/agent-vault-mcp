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
     streaming for video, safe escaped text preview for code/documents, and
     bi-directional memory ↔ asset links.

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
APP_VERSION = "0.2.2"

ASSET_KINDS: tuple[str, ...] = (
    "image",
    "video",
    "audio",
    "document",
    "code",
    "archive",
    "other",
)

ACTIVE_DOWNLOAD_EXTENSIONS: frozenset[str] = frozenset(
    {".html", ".htm", ".svg", ".js", ".mjs", ".xml", ".xhtml"}
)

_RASTER_IMAGE_EXTENSIONS: frozenset[str] = frozenset(
    {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff", ".tif", ".avif", ".ico"}
)
_VIDEO_EXTENSIONS: frozenset[str] = frozenset(
    {".mp4", ".webm", ".mov", ".mkv", ".avi", ".m4v", ".ogv"}
)
_AUDIO_EXTENSIONS: frozenset[str] = frozenset(
    {".mp3", ".wav", ".flac", ".ogg", ".opus", ".m4a", ".aac", ".wma"}
)
_CODE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
        ".json", ".jsonl", ".yaml", ".yml", ".toml", ".sh", ".bash", ".zsh",
        ".sql", ".rs", ".go", ".java", ".kt", ".swift", ".c", ".cpp", ".cc",
        ".cxx", ".h", ".hpp", ".css", ".scss", ".less", ".html", ".htm",
        ".xml", ".xhtml", ".ini", ".cfg", ".conf", ".env", ".rb", ".php",
        ".lua", ".r", ".graphql", ".proto", ".svg",
    }
)
_DOCUMENT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pdf", ".md", ".markdown", ".txt", ".log", ".doc", ".docx", ".odt",
        ".rtf", ".csv", ".tsv", ".xls", ".xlsx", ".ods", ".ppt", ".pptx",
        ".odp", ".epub", ".rst", ".tex",
    }
)
_ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".7z", ".rar", ".zst", ".whl"}
)
_TEXT_PREVIEW_EXTENSIONS: frozenset[str] = _CODE_EXTENSIONS | frozenset(
    {".md", ".markdown", ".txt", ".csv", ".tsv", ".log", ".rst", ".tex"}
)
_EXT_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "jsx",
    ".ts": "typescript", ".tsx": "tsx",
    ".json": "json", ".jsonl": "json",
    ".yaml": "yaml", ".yml": "yaml",
    ".toml": "toml",
    ".sh": "bash", ".bash": "bash", ".zsh": "bash",
    ".sql": "sql",
    ".md": "markdown", ".markdown": "markdown",
    ".txt": "text", ".log": "log", ".rst": "rst", ".tex": "latex",
    ".csv": "csv", ".tsv": "tsv",
    ".html": "html", ".htm": "html", ".xhtml": "html",
    ".xml": "xml", ".svg": "svg",
    ".css": "css", ".scss": "scss", ".less": "less",
    ".ini": "ini", ".cfg": "ini", ".conf": "conf", ".env": "dotenv",
    ".rs": "rust", ".go": "go", ".java": "java", ".kt": "kotlin",
    ".swift": "swift", ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp",
    ".cxx": "cpp", ".hpp": "cpp", ".rb": "ruby", ".php": "php",
    ".lua": "lua", ".r": "r", ".graphql": "graphql", ".proto": "protobuf",
}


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
_VAULT_THUMB_URI_CACHE: dict[str, str] = {}
_VAULT_THUMB_LOCK = threading.Lock()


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
    """Call a remote tool, retrying without v0.4.0 optional args on v0.3.0 servers.

    Returns ``(result, fell_back)``.
    """
    present = [k for k in optional_keys if k in arguments]
    try:
        return _vault_call(tool_name, arguments), False
    except Exception as exc:
        if not present or not _is_unknown_param_error(exc):
            raise
        trimmed = {k: v for k, v in arguments.items() if k not in optional_keys}
        return _vault_call(tool_name, trimmed), True


def _normalize_tag_filter(raw: str | None) -> str | None:
    if not raw:
        return None
    clean = str(raw).strip().lstrip("#").lower()
    if not clean or clean == "all":
        return None
    return clean


def _normalize_kind_filter(raw: str | None) -> str | None:
    if not raw:
        return None
    clean = str(raw).strip().lower()
    if not clean or clean == "all":
        return None
    return clean if clean in ASSET_KINDS else None


def _classify_kind(mime_type: str = "", filename: str = "") -> str:
    base_mime = (mime_type or "").split(";", 1)[0].strip().lower()
    name = (filename or "").strip()
    lower_name = Path(name).name.lower() if name else ""
    suffix = Path(lower_name).suffix.lower() if lower_name else ""

    if not suffix and lower_name in ("dockerfile", "makefile"):
        return "code"
    if suffix in _ARCHIVE_EXTENSIONS:
        return "archive"
    if base_mime == "image/svg+xml" or suffix == ".svg":
        return "code"
    if base_mime.startswith("image/"):
        return "image"
    if base_mime.startswith("video/"):
        return "video"
    if base_mime.startswith("audio/"):
        return "audio"
    if suffix in _CODE_EXTENSIONS:
        return "code"
    if suffix in _DOCUMENT_EXTENSIONS:
        return "document"
    if suffix in _RASTER_IMAGE_EXTENSIONS:
        return "image"
    if suffix in _VIDEO_EXTENSIONS:
        return "video"
    if suffix in _AUDIO_EXTENSIONS:
        return "audio"
    if base_mime in {"application/pdf", "text/markdown", "text/plain", "text/csv", "application/rtf"}:
        return "document"
    if base_mime in {
        "application/json", "application/javascript", "text/javascript",
        "application/xml", "text/xml", "text/html", "application/xhtml+xml",
        "text/css", "application/x-yaml", "text/yaml", "application/toml",
    }:
        return "code"
    if base_mime in {"application/zip", "application/gzip", "application/x-tar", "application/x-7z-compressed"}:
        return "archive"
    return "other"


def _infer_entry_kind(entry: dict[str, Any]) -> str:
    raw = str(entry.get("kind") or "").strip().lower()
    if raw in ASSET_KINDS:
        return raw
    mime = str(entry.get("primary_mime_type") or entry.get("mime_type") or "")
    path = str(entry.get("primary_rel_path") or entry.get("rel_path") or "")
    if not mime and not path:
        media = entry.get("media") or []
        if media and isinstance(media[0], dict):
            mime = str(media[0].get("mime_type") or "")
            path = str(media[0].get("rel_path") or "")
    return _classify_kind(mime, path)


def _language_for_path(filename: str) -> str:
    lower_name = Path(filename or "").name.lower()
    if lower_name == "dockerfile":
        return "dockerfile"
    if lower_name == "makefile":
        return "makefile"
    return _EXT_LANGUAGE_MAP.get(Path(lower_name).suffix.lower(), "text")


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
    kind: str | None = None,
    max_items: int = 300,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    items: list[dict[str, Any]] = []
    meta: dict[str, Any] = {"total": None, "collections": None, "kinds": None, "fell_back": False}
    offset = 0
    fell_back = False
    while len(items) < max_items:
        page = min(100, max_items - len(items))
        args: dict[str, Any] = {"limit": page, "offset": offset}
        if collection:
            args["collection"] = collection
        if tag:
            args["tag"] = tag
        if kind and not fell_back:
            args["kind"] = kind
        res, used_fallback = _vault_call_compat("asset_list", args, ("kind",))
        if used_fallback:
            fell_back = True
            meta["fell_back"] = True
        if offset == 0:
            if res.get("total") is not None:
                try:
                    meta["total"] = int(res["total"])
                except (TypeError, ValueError):
                    pass
            if isinstance(res.get("collections"), dict):
                meta["collections"] = {str(k): int(v) for k, v in res["collections"].items()}
            if isinstance(res.get("kinds"), dict):
                meta["kinds"] = {str(k): int(v) for k, v in res["kinds"].items()}
        batch = res.get("entries", [])
        if not batch:
            break
        items.extend(batch)
        if len(batch) < page:
            break
        offset += len(batch)
    return items, meta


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
                self.send_header("X-Content-Type-Options", "nosniff")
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
                suffix = resolved.suffix.lower()
                force_download = (
                    (qs.get("download") or [""])[0] == "1"
                    or suffix in ACTIVE_DOWNLOAD_EXTENSIONS
                )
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
                        ".mov": "video/quicktime",
                        ".mkv": "video/x-matroska",
                        ".wav": "audio/wav",
                        ".mp3": "audio/mpeg",
                        ".ogg": "audio/ogg",
                        ".m4a": "audio/mp4",
                        ".flac": "audio/flac",
                        ".md": "text/markdown; charset=utf-8",
                        ".markdown": "text/markdown; charset=utf-8",
                        ".txt": "text/plain; charset=utf-8",
                        ".log": "text/plain; charset=utf-8",
                        ".py": "text/plain; charset=utf-8",
                        ".json": "application/json; charset=utf-8",
                        ".yaml": "application/x-yaml; charset=utf-8",
                        ".yml": "application/x-yaml; charset=utf-8",
                        ".toml": "application/toml; charset=utf-8",
                        ".sh": "text/plain; charset=utf-8",
                        ".sql": "text/plain; charset=utf-8",
                        ".csv": "text/csv; charset=utf-8",
                        ".tsv": "text/tab-separated-values; charset=utf-8",
                        ".pdf": "application/pdf",
                        ".zip": "application/zip",
                        ".tar": "application/x-tar",
                        ".gz": "application/gzip",
                        ".7z": "application/x-7z-compressed",
                    }.get(suffix, "application/octet-stream")
                if force_download and suffix in ACTIVE_DOWNLOAD_EXTENSIONS:
                    ctype = "application/octet-stream"

                range_hdr = self.headers.get("Range")
                start, end, status, extra = 0, size - 1, 200, {}
                if force_download:
                    safe_dl_name = re.sub(r'[^A-Za-z0-9._-]', "_", resolved.name) or "download"
                    extra["Content-Disposition"] = f'attachment; filename="{safe_dl_name}"'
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
        "assets": {"total": 0, "collections": {}, "kinds": {}},
    }
    if _get_vault_client() is None:
        return overview
    try:
        idx = _vault_call("memory_index", {"limit": 1, "offset": 0})
        overview["memory"]["total"] = int(idx.get("total", 0))
    except Exception:
        pass
    try:
        probe = _vault_call("asset_list", {"limit": 1, "offset": 0})
        if isinstance(probe.get("collections"), dict):
            overview["assets"]["collections"] = {
                str(k): int(v) for k, v in probe["collections"].items()
            }
            if isinstance(probe.get("kinds"), dict):
                overview["assets"]["kinds"] = {
                    str(k): int(v) for k, v in probe["kinds"].items()
                }
            if probe.get("total") is not None:
                overview["assets"]["total"] = int(probe["total"])
            else:
                overview["assets"]["total"] = sum(overview["assets"]["collections"].values())
        else:
            all_entries, _ = _asset_list_all(max_items=500)
            overview["assets"]["total"] = len(all_entries)
            cols: dict[str, int] = {}
            kinds: dict[str, int] = {}
            for item in all_entries:
                col = str(item.get("collection") or "default")
                cols[col] = cols.get(col, 0) + 1
                k = _infer_entry_kind(item)
                kinds[k] = kinds.get(k, 0) + 1
            overview["assets"]["collections"] = cols
            overview["assets"]["kinds"] = kinds
    except Exception:
        pass
    return overview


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


def memory_list(
    scope: str = "all",
    query: str = "",
    limit: int = 200,
    exclude_private: bool = False,
    include_superseded: bool = False,
    tag: str = "",
) -> dict[str, Any]:
    scope_arg = scope.strip() if (scope and scope != "all") else None
    tag_arg = _normalize_tag_filter(tag)
    req_limit = max(1, min(int(limit or 200), 300))

    idx_page1_args: dict[str, Any] = {
        "limit": min(100, req_limit),
        "offset": 0,
        "exclude_private": exclude_private,
    }
    if include_superseded:
        idx_page1_args["include_superseded"] = True
    idx_page1, idx_fell_back = _vault_call_compat(
        "memory_index", idx_page1_args, ("include_superseded", "tag")
    )
    scope_counts = idx_page1.get("scopes") or {}
    scopes = [
        {"scope": k, "count": int(v)}
        for k, v in sorted(scope_counts.items(), key=lambda kv: (-int(kv[1]), kv[0]))
    ]
    raw_top_tags = idx_page1.get("top_tags") or []

    degraded = None
    strategy = None
    total_available = int(idx_page1.get("total", 0))

    if query and query.strip():
        search_args: dict[str, Any] = {
            "query": query.strip(),
            "limit": min(req_limit, 25),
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
    else:
        if scope_arg or tag_arg:
            scoped_args: dict[str, Any] = {
                "limit": min(100, req_limit),
                "offset": 0,
                "exclude_private": exclude_private,
            }
            if scope_arg:
                scoped_args["scope"] = scope_arg
            if include_superseded and not idx_fell_back:
                scoped_args["include_superseded"] = True
            if tag_arg and not idx_fell_back:
                scoped_args["tag"] = tag_arg
            idx_scoped, scoped_fell_back = _vault_call_compat(
                "memory_index", scoped_args, ("include_superseded", "tag")
            )
            idx_fell_back = idx_fell_back or scoped_fell_back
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
            if include_superseded and not idx_fell_back:
                args["include_superseded"] = True
            if tag_arg and not idx_fell_back:
                args["tag"] = tag_arg
            idx_next, next_fell_back = _vault_call_compat(
                "memory_index", args, ("include_superseded", "tag")
            )
            idx_fell_back = idx_fell_back or next_fell_back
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
                "status": str(r.get("status") or "active"),
                "supersedes_uid": r.get("supersedes_uid") or None,
                "superseded_by_uid": r.get("superseded_by_uid") or None,
                "tags": [str(t) for t in (r.get("tags") or [])],
                "title": r["title"],
                "excerpt": "",
                "matched_by": [],
                "vector_similarity": None,
            }
            for r in entries[:req_limit]
        ]
        if idx_fell_back and tag_arg:
            memories = [m for m in memories if tag_arg in [t.lower() for t in m["tags"]]]
        if not include_superseded:
            memories = [m for m in memories if m["status"] != "superseded"]

    top_tags = _normalize_top_tags(raw_top_tags, memories)

    return {
        "memories": memories,
        "total": len(memories),
        "total_available": total_available,
        "scopes": scopes,
        "top_tags": top_tags,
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
                    "kind": _infer_entry_kind(a),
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


def memory_graph(scope: str = "all") -> dict[str, Any]:
    now = time.time()
    with _VAULT_GRAPH_LOCK:
        cached_data = _VAULT_GRAPH_CACHE.get("data")
        cached_ts = float(_VAULT_GRAPH_CACHE.get("ts") or 0.0)
    if cached_data is not None and (now - cached_ts) < 600.0:
        return _filter_graph_payload(cached_data, scope)

    # Fast path (server >= v0.6.1): single-query server-side memory_graph tool.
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
    except Exception:
        # Fall back to memory_index + memory_related fan-out on older servers (<= v0.6.0).
        pass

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
    kind: str = "all",
    tag: str = "",
    query: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    col_arg = collection.strip() if (collection and collection != "all") else None
    kind_arg = _normalize_kind_filter(kind)
    tag_arg = _normalize_tag_filter(tag)
    req_limit = max(1, min(int(limit or 200), 250))

    degraded = None
    remote_total: int | None = None
    remote_collections: dict[str, int] | None = None
    remote_kinds: dict[str, int] | None = None

    if query and query.strip():
        search_args: dict[str, Any] = {
            "query": query.strip(),
            "collection": col_arg,
            "limit": min(req_limit, 30),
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
                "kind": _infer_entry_kind(r),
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
        raw_entries, meta = _asset_list_all(
            collection=col_arg,
            tag=tag_arg,
            kind=kind_arg,
            max_items=req_limit,
        )
        remote_total = meta.get("total")
        remote_collections = meta.get("collections")
        remote_kinds = meta.get("kinds")
        entries = [
            {
                "uid": r["uid"],
                "collection": r["collection"],
                "kind": _infer_entry_kind(r),
                "is_private": bool(r.get("is_private", False)),
                "ts": r["ts"],
                "title": r["title"],
                "excerpt": "",
                "media_count": int(r.get("media_count", 1)),
                "tags": [str(t) for t in (r.get("tags") or [])],
                "matched_by": [],
                "vector_similarity": None,
            }
            for r in raw_entries
        ]
        if meta.get("fell_back") and kind_arg:
            entries = [e for e in entries if e["kind"] == kind_arg]
            remote_total = len(entries)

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
        "degraded": degraded,
    }


def asset_get(uid: str) -> dict[str, Any]:
    row = _vault_call("asset_get", {"uid": str(uid)})
    with _VAULT_ENTRY_LOCK:
        _VAULT_ENTRY_CACHE[str(uid)] = row
    media = []
    for m in row.get("media", []):
        rel_path = str(m["rel_path"])
        mime_type = str(m.get("mime_type") or "application/octet-stream")
        m_kind = _classify_kind(mime_type, rel_path)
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
                "previewable_text": Path(rel_path).suffix.lower() in _TEXT_PREVIEW_EXTENSIONS
                or Path(rel_path).name.lower() in ("dockerfile", "makefile"),
                "is_active_type": Path(rel_path).suffix.lower() in ACTIVE_DOWNLOAD_EXTENSIONS,
            }
        )
    entry_kind = _infer_entry_kind(row)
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
            "media_type": entry_kind if entry_kind in ("video", "audio", "image", "document", "code", "archive") else "other",
            "file_sha256": (row.get("media") or [{}])[0].get("sha256", ""),
            "media": media,
            "tags": [str(t) for t in (row.get("tags") or [])],
            "memories": linked_memories,
        }
    }


def asset_thumbs(uids: list[str]) -> dict[str, Any]:
    if not uids:
        return {"thumbs": {}}
    clean_uids = [str(u) for u in uids[:24]]

    def _thumb_for_uid(uid: str) -> tuple[str, str]:
        with _VAULT_THUMB_LOCK:
            cached_uri = _VAULT_THUMB_URI_CACHE.get(uid)
        if cached_uri is not None:
            return uid, cached_uri
        try:
            entry = _asset_get_cached(uid)
            media = entry.get("media") or []
            if not media:
                with _VAULT_THUMB_LOCK:
                    _VAULT_THUMB_URI_CACHE[uid] = ""
                return uid, ""
            primary = media[0]
            rel_path = str(primary.get("rel_path") or "")
            mime_type = str(primary.get("mime_type") or "")
            ext = Path(rel_path).suffix.lower()
            # Never attempt raster thumbnailing of active/non-visual files (e.g., SVG, HTML, code, archives).
            if ext in ACTIVE_DOWNLOAD_EXTENSIONS:
                with _VAULT_THUMB_LOCK:
                    _VAULT_THUMB_URI_CACHE[uid] = ""
                return uid, ""
            kind = _classify_kind(mime_type, rel_path)
            if kind not in ("image", "video"):
                with _VAULT_THUMB_LOCK:
                    _VAULT_THUMB_URI_CACHE[uid] = ""
                return uid, ""
            local_path = _ensure_media_local(
                primary["media_id"], rel_path, primary.get("sha256", "")
            )
            uri = _make_thumb_data_uri(str(local_path), max_w=384, max_h=240, quality=76)
            if uri:
                with _VAULT_THUMB_LOCK:
                    _VAULT_THUMB_URI_CACHE[uid] = uri
            return uid, uri
        except Exception:
            return uid, ""

    thumbs: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        for uid, uri in pool.map(_thumb_for_uid, clean_uids):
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
    ext = resolved.suffix.lower()
    is_active = ext in ACTIVE_DOWNLOAD_EXTENSIONS
    lang = _language_for_path(resolved.name)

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

    # Trim any incomplete trailing UTF-8 sequence when truncated cleanly.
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
    is_active = ext in ACTIVE_DOWNLOAD_EXTENSIONS
    mime = mimetypes.guess_type(str(resolved))[0] or "application/octet-stream"

    if role == "video" or ext in _VIDEO_EXTENSIONS:
        stream_url = (
            f"{media_origin}/media?path={urllib.parse.quote(str(resolved))}"
            f"&token={urllib.parse.quote(media_token)}"
        )
        poster = _make_thumb_data_uri(str(resolved), max_w=960, max_h=600, quality=80)
        return {"kind": "video", "url": stream_url, "poster": poster, "size_bytes": size, "mime_type": mime}

    if role == "audio" or ext in _AUDIO_EXTENSIONS:
        if size <= 680 * 1024:
            b64 = base64.b64encode(resolved.read_bytes()).decode("ascii")
            return {"kind": "audio", "data_uri": f"data:{mime};base64,{b64}", "size_bytes": size, "mime_type": mime}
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
            return {"kind": "audio", "data_uri": f"data:audio/mpeg;base64,{b64}", "size_bytes": size, "mime_type": "audio/mpeg"}
        stream_url = (
            f"{media_origin}/media?path={urllib.parse.quote(str(resolved))}"
            f"&token={urllib.parse.quote(media_token)}"
        )
        return {"kind": "audio", "url": stream_url, "size_bytes": size, "mime_type": mime}

    if not is_active and ext in _RASTER_IMAGE_EXTENSIONS:
        uri = _make_thumb_data_uri(str(resolved), max_w=1600, max_h=1200, quality=86)
        return {"kind": "image", "data_uri": uri, "size_bytes": size, "mime_type": mime}

    download_url = (
        f"{media_origin}/media?path={urllib.parse.quote(str(resolved))}"
        f"&token={urllib.parse.quote(media_token)}&download=1"
    )
    inferred_kind = _classify_kind(mime, resolved.name)
    return {
        "kind": inferred_kind,
        "url": download_url,
        "size_bytes": size,
        "mime_type": "application/octet-stream" if is_active else mime,
        "filename": resolved.name,
        "is_active_type": is_active,
    }


# ============================================================================
# MCP Tools & Protocol Server (Token-Zero: 1 public tool + 9 app-only tools)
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
        "description": "App-only: returns high-res image/audio data URI, Range streaming URL for video, or safe attachment download URL.",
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
]


class AgentVaultMCPAppServer:
    def __init__(self) -> None:
        MEDIA_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        self.media_server = LocalMediaServer([MEDIA_CACHE_DIR])
        self._write_lock = threading.Lock()
        self._rpc_pool = ThreadPoolExecutor(max_workers=8)

    def _send(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, ensure_ascii=False) + "\n"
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
        with _VAULT_GRAPH_LOCK:
            _VAULT_GRAPH_CACHE["ts"] = 0.0
            _VAULT_GRAPH_CACHE["data"] = None
        tab_clean = tab if tab in ("memory", "assets") else "memory"
        col_clean = collection.strip() if collection and collection.strip() else "all"
        kind_clean = _normalize_kind_filter(kind) or "all"
        tag_clean = _normalize_tag_filter(tag) or ""

        configured, config_error = _get_vault_config_status()
        if not configured:
            return {
                "configured": False,
                "error": config_error,
                "tab": tab_clean,
                "collection": col_clean,
                "kind": kind_clean,
                "tag": tag_clean,
                "query": query or "",
                "uid": uid or "",
                "media_origin": self.media_server.origin,
                "media_token": self.media_server.token,
                "overview": {"memory": {"total": 0}, "assets": {"total": 0, "collections": {}, "kinds": {}}},
                "memory": {"memories": [], "scopes": [], "top_tags": [], "total": 0},
                "assets": {"entries": [], "collections": [], "kinds": [], "total": 0},
            }

        ov: dict[str, Any] = {"memory": {"total": 0}, "assets": {"total": 0, "collections": {}, "kinds": {}}}
        mem_data: dict[str, Any] = {"memories": [], "scopes": [], "top_tags": [], "total": 0}
        asset_data: dict[str, Any] = {"entries": [], "collections": [], "kinds": [], "total": 0}
        err_msg = ""

        def _fetch_ov() -> dict[str, Any]:
            return get_overview()

        def _fetch_mem() -> dict[str, Any]:
            return memory_list(
                query=query if tab_clean == "memory" else "",
                tag=tag_clean if tab_clean == "memory" else "",
                limit=300,
                include_superseded=include_superseded,
            )

        def _fetch_ast() -> dict[str, Any]:
            return asset_list(
                collection=col_clean,
                kind=kind_clean,
                tag=tag_clean if tab_clean == "assets" else "",
                query=query if tab_clean == "assets" else "",
                limit=250,
            )

        with ThreadPoolExecutor(max_workers=3) as pool:
            f_ov = pool.submit(_fetch_ov)
            f_mem = pool.submit(_fetch_mem)
            f_ast = pool.submit(_fetch_ast)
            try:
                ov = f_ov.result()
            except Exception as exc:
                err_msg = str(exc)
            try:
                mem_data = f_mem.result()
            except Exception as exc:
                if not err_msg:
                    err_msg = str(exc)
            try:
                asset_data = f_ast.result()
            except Exception as exc:
                if not err_msg:
                    err_msg = str(exc)

        return {
            "configured": True,
            "error": err_msg,
            "tab": tab_clean,
            "collection": col_clean,
            "kind": kind_clean,
            "tag": tag_clean,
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
                    limit=args.get("limit") or 200,
                    exclude_private=bool(args.get("exclude_private", False)),
                    include_superseded=bool(args.get("include_superseded", False)),
                    tag=args.get("tag") or "",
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
                    kind=args.get("kind") or "all",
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
