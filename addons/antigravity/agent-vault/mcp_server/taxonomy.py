#!/usr/bin/env python3
"""Asset kind classification & active-content helpers aligned with server taxonomy.py."""

from __future__ import annotations

import mimetypes
from pathlib import Path
from typing import Any

ASSET_KINDS: tuple[str, ...] = (
    "image",
    "video",
    "audio",
    "document",
    "code",
    "archive",
    "other",
)

# Extensions that may execute scripts or active content if served inline.
ACTIVE_DOWNLOAD_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".html",
        ".htm",
        ".shtml",
        ".xhtml",
        ".xht",
        ".mhtml",
        ".mht",
        ".svg",
        ".svgz",
        ".js",
        ".mjs",
        ".cjs",
        ".xml",
        ".xsl",
        ".xslt",
        ".pdf",
        ".mathml",
        ".rdf",
        ".atom",
        ".rss",
    }
)

ACTIVE_DOWNLOAD_MIMES: frozenset[str] = frozenset(
    {
        "text/html",
        "text/xsl",
        "text/xml",
        "application/xml",
        "application/xhtml+xml",
        "application/xslt+xml",
        "application/mathml+xml",
        "application/rdf+xml",
        "application/atom+xml",
        "application/rss+xml",
        "image/svg+xml",
        "application/javascript",
        "text/javascript",
        "application/pdf",
    }
)

_IMAGE_EXTENSIONS: frozenset[str] = frozenset(
    {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff", ".tif", ".avif", ".svg", ".svgz", ".ico"}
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
        ".shtml", ".xml", ".xhtml", ".xsl", ".xslt", ".ini", ".cfg", ".conf",
        ".env", ".dockerfile", ".makefile", ".rb", ".php", ".lua", ".r",
        ".graphql", ".proto",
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
_TEXT_PREVIEW_EXTENSIONS: frozenset[str] = (
    _CODE_EXTENSIONS
    | frozenset({".md", ".markdown", ".txt", ".csv", ".tsv", ".log", ".rst", ".tex", ".svg"})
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
    ".html": "html", ".htm": "html", ".shtml": "html", ".xhtml": "html",
    ".xml": "xml", ".xsl": "xml", ".xslt": "xml", ".svg": "svg",
    ".css": "css", ".scss": "scss", ".less": "less",
    ".ini": "ini", ".cfg": "ini", ".conf": "conf", ".env": "dotenv",
    ".rs": "rust", ".go": "go", ".java": "java", ".kt": "kotlin",
    ".swift": "swift", ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp",
    ".cxx": "cpp", ".hpp": "cpp", ".rb": "ruby", ".php": "php",
    ".lua": "lua", ".r": "r", ".graphql": "graphql", ".proto": "protobuf",
}


def normalize_tag_filter(raw: str | None) -> str | None:
    if not raw:
        return None
    clean = str(raw).strip().lstrip("#").lower()
    if not clean or clean == "all":
        return None
    return clean


def normalize_kind_filter(raw: str | None) -> str | None:
    if not raw:
        return None
    clean = str(raw).strip().lower()
    if not clean or clean == "all":
        return None
    return clean if clean in ASSET_KINDS else None


def classify_kind(mime_type: str = "", filename: str = "") -> str:
    """Classify an asset kind in parity with ``agent_vault_mcp.taxonomy.classify_asset_kind``."""
    base_mime = (mime_type or "").split(";", 1)[0].strip().lower()
    name = (filename or "").strip()
    lower_name = Path(name).name.lower() if name else ""
    suffix = Path(lower_name).suffix.lower() if lower_name else ""

    if not suffix and lower_name in ("dockerfile", "makefile"):
        return "code"
    if suffix in _ARCHIVE_EXTENSIONS:
        return "archive"

    # Prefer explicit MIME categories for multimedia first (including image/svg+xml -> 'image').
    if base_mime.startswith("image/"):
        return "image"
    if base_mime.startswith("video/"):
        return "video"
    if base_mime.startswith("audio/"):
        return "audio"

    # Extension-based classification (matching server taxonomy.py).
    if suffix in _CODE_EXTENSIONS:
        return "code"
    if suffix in _DOCUMENT_EXTENSIONS:
        return "document"
    if suffix in _IMAGE_EXTENSIONS:
        return "image"
    if suffix in _VIDEO_EXTENSIONS:
        return "video"
    if suffix in _AUDIO_EXTENSIONS:
        return "audio"

    if base_mime in {
        "application/pdf", "text/markdown", "text/plain", "text/csv", "application/rtf",
        "application/epub+zip", "application/msword",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    }:
        return "document"
    if base_mime in {
        "application/json", "application/javascript", "text/javascript",
        "application/xml", "text/xml", "text/html", "application/xhtml+xml",
        "text/css", "application/x-yaml", "text/yaml", "application/toml",
        "application/sql", "text/x-python", "application/x-sh",
    }:
        return "code"
    if base_mime in {
        "application/zip", "application/gzip", "application/x-tar",
        "application/x-7z-compressed", "application/x-rar-compressed",
        "application/x-bzip2", "application/x-xz", "application/zstd",
    }:
        return "archive"

    if not base_mime and lower_name:
        guessed = mimetypes.guess_type(lower_name)[0]
        if guessed:
            return classify_kind(guessed, "")

    return "other"


def infer_entry_kind(entry: dict[str, Any]) -> str:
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
    return classify_kind(mime, path)


def is_active_type(mime_type: str = "", filename: str = "") -> bool:
    base_mime = (mime_type or "").split(";", 1)[0].strip().lower()
    suffix = Path(filename or "").suffix.lower()
    return suffix in ACTIVE_DOWNLOAD_EXTENSIONS or base_mime in ACTIVE_DOWNLOAD_MIMES


def is_raster_image_ext(filename: str) -> bool:
    return Path(filename or "").suffix.lower() in _RASTER_IMAGE_EXTENSIONS


def is_video_ext(filename: str) -> bool:
    return Path(filename or "").suffix.lower() in _VIDEO_EXTENSIONS


def is_audio_ext(filename: str) -> bool:
    return Path(filename or "").suffix.lower() in _AUDIO_EXTENSIONS


def is_previewable_text(filename: str) -> bool:
    p = Path(filename or "")
    return p.suffix.lower() in _TEXT_PREVIEW_EXTENSIONS or p.name.lower() in ("dockerfile", "makefile")


def language_for_path(filename: str) -> str:
    lower_name = Path(filename or "").name.lower()
    if lower_name == "dockerfile":
        return "dockerfile"
    if lower_name == "makefile":
        return "makefile"
    return _EXT_LANGUAGE_MAP.get(Path(lower_name).suffix.lower(), "text")
