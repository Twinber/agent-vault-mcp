"""Controlled taxonomy, asset kind classification, and safe-download helpers."""

from __future__ import annotations

import difflib
import mimetypes
import re
import unicodedata
from pathlib import Path

DEFAULT_ALLOWED_SCOPES: tuple[str, ...] = (
    "note",
    "decision",
    "milestone",
    "project",
    "technical",
    "journal",
    "identity",
    "asset",
)
SCOPE_POLICIES: tuple[str, ...] = ("guided", "strict")
TAG_POLICIES: tuple[str, ...] = ("guided", "strict")
ASSET_KINDS: tuple[str, ...] = (
    "image",
    "video",
    "audio",
    "document",
    "code",
    "archive",
    "other",
)
MEMORY_ASSET_ROLES: tuple[str, ...] = ("origin", "attachment", "reference")
MEMORY_STATUSES: tuple[str, ...] = ("active", "superseded")

ACTIVE_DOWNLOAD_EXTENSIONS: frozenset[str] = frozenset(
    {".html", ".htm", ".svg", ".js", ".mjs", ".xml", ".xhtml"}
)
ACTIVE_DOWNLOAD_MIMES: frozenset[str] = frozenset(
    {
        "text/html",
        "image/svg+xml",
        "application/javascript",
        "text/javascript",
        "application/xml",
        "text/xml",
        "application/xhtml+xml",
    }
)

_DOCUMENT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pdf",
        ".md",
        ".markdown",
        ".txt",
        ".doc",
        ".docx",
        ".odt",
        ".rtf",
        ".csv",
        ".tsv",
        ".xls",
        ".xlsx",
        ".ods",
        ".ppt",
        ".pptx",
        ".odp",
        ".epub",
    }
)
_CODE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".json",
        ".jsonl",
        ".yaml",
        ".yml",
        ".toml",
        ".sh",
        ".bash",
        ".zsh",
        ".sql",
        ".rs",
        ".go",
        ".java",
        ".kt",
        ".swift",
        ".c",
        ".cpp",
        ".cc",
        ".cxx",
        ".h",
        ".hpp",
        ".css",
        ".scss",
        ".less",
        ".html",
        ".htm",
        ".xml",
        ".xhtml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".dockerfile",
        ".makefile",
        ".rb",
        ".php",
        ".lua",
        ".r",
        ".graphql",
        ".proto",
    }
)
_ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".tbz2",
        ".xz",
        ".txz",
        ".7z",
        ".rar",
        ".zst",
        ".whl",
    }
)
_IMAGE_EXTENSIONS: frozenset[str] = frozenset(
    {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff", ".tif", ".avif", ".svg", ".ico"}
)
_VIDEO_EXTENSIONS: frozenset[str] = frozenset(
    {".mp4", ".webm", ".mov", ".mkv", ".avi", ".m4v", ".ogv"}
)
_AUDIO_EXTENSIONS: frozenset[str] = frozenset(
    {".mp3", ".wav", ".flac", ".ogg", ".opus", ".m4a", ".aac", ".wma"}
)


def normalize_scope(
    raw: str | None,
    allowed_scopes: set[str],
    policy: str = "guided",
    aliases: dict[str, str] | None = None,
) -> tuple[str, str | None]:
    """Normalize a memory scope and validate it against allowed_scopes according to policy.

    Returns ``(normalized_scope, warning_message_or_none)``.
    In ``strict`` policy, unknown scopes raise ``ValueError``.
    In ``guided`` policy, unknown scopes are preserved with a warning message so existing
    clients keep working seamlessly.
    """
    clean_policy = (policy or "guided").strip().lower()
    if clean_policy not in SCOPE_POLICIES:
        clean_policy = "guided"

    allowed = {s.strip().lower() for s in allowed_scopes if s and s.strip()}
    if not allowed:
        allowed = set(DEFAULT_ALLOWED_SCOPES)

    clean = (raw or "").strip().lower()
    if not clean:
        clean = "note" if "note" in allowed else sorted(allowed)[0]

    if aliases:
        alias_map = {k.strip().lower(): v.strip().lower() for k, v in aliases.items()}
        if clean in alias_map:
            clean = alias_map[clean]

    if clean in allowed:
        return clean, None

    allowed_csv = ", ".join(sorted(allowed))
    if clean_policy == "strict":
        raise ValueError(f"Invalid scope '{clean}'. Allowed scopes: {allowed_csv}")
    return clean, f"Scope '{clean}' is not in configured allowed scopes ({allowed_csv})."


def normalize_tag(raw: str) -> str:
    """Normalize a single tag to lowercase kebab-case without leading hashes."""
    text = (raw or "").strip()
    if not text:
        return ""
    while text.startswith("#"):
        text = text[1:]
    text = text.strip().lower()
    if not text:
        return ""
    # Fold accented Latin characters cleanly while keeping letters/digits.
    decomposed = unicodedata.normalize("NFKD", text)
    ascii_folded = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    candidate = ascii_folded if re.search(r"[a-z0-9]", ascii_folded) else text
    slug = re.sub(r"[^\w]+", "-", candidate, flags=re.UNICODE).replace("_", "-")
    slug = re.sub(r"-{2,}", "-", slug).strip("-")
    return slug


def normalize_tags(
    raw_tags: list[str] | None,
    max_tags: int = 8,
) -> tuple[list[str], bool]:
    """Normalize, deduplicate (preserving order), and cap a list of tags.

    Returns ``(normalized_tags, truncated)``.
    """
    if not raw_tags:
        return [], False
    cap = max(1, int(max_tags))
    seen: set[str] = set()
    out: list[str] = []
    truncated = False
    for raw in raw_tags:
        if not isinstance(raw, str):
            continue
        tag = normalize_tag(raw)
        if not tag or tag in seen:
            continue
        if len(out) >= cap:
            truncated = True
            break
        seen.add(tag)
        out.append(tag)
    return out, truncated


def suggest_similar_tags(
    tag: str,
    existing_tags: list[str],
    limit: int = 3,
) -> list[str]:
    """Suggest close existing tags using difflib similarity and prefix/substring matching."""
    target = normalize_tag(tag)
    if not target or not existing_tags:
        return []
    candidates = sorted({t for t in existing_tags if t and t != target})
    if not candidates:
        return []

    matches: list[str] = list(difflib.get_close_matches(target, candidates, n=limit, cutoff=0.72))
    seen = set(matches)

    if len(matches) < limit and len(target) >= 3:
        for cand in candidates:
            if cand in seen:
                continue
            if cand.startswith(target) or target.startswith(cand) or target in cand:
                matches.append(cand)
                seen.add(cand)
                if len(matches) >= limit:
                    break
    return matches[:limit]


def classify_asset_kind(
    mime_type: str | None = None,
    filename: str | None = None,
) -> str:
    """Classify an asset into a normalized kind based on MIME type and filename extension."""
    base_mime = (mime_type or "").split(";", 1)[0].strip().lower()
    name = (filename or "").strip()
    lower_name = Path(name).name.lower() if name else ""
    suffix = Path(lower_name).suffix.lower() if lower_name else ""

    if not suffix and lower_name in ("dockerfile", "makefile"):
        return "code"
    if suffix in (".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zip", ".7z", ".rar", ".zst", ".whl"):
        return "archive"

    # Prefer explicit MIME categories for multimedia first.
    if base_mime.startswith("image/"):
        return "image"
    if base_mime.startswith("video/"):
        return "video"
    if base_mime.startswith("audio/"):
        return "audio"

    # Extension-based classification for documents, code, and archives.
    if suffix in _CODE_EXTENSIONS:
        return "code"
    if suffix in _DOCUMENT_EXTENSIONS:
        return "document"
    if suffix in _ARCHIVE_EXTENSIONS:
        return "archive"
    if suffix in _IMAGE_EXTENSIONS:
        return "image"
    if suffix in _VIDEO_EXTENSIONS:
        return "video"
    if suffix in _AUDIO_EXTENSIONS:
        return "audio"

    # Fallback MIME checks for generic/unknown extensions.
    if base_mime in {
        "application/pdf",
        "text/markdown",
        "text/plain",
        "text/csv",
        "application/rtf",
        "application/epub+zip",
        "application/msword",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    }:
        return "document"
    if base_mime in {
        "application/json",
        "application/javascript",
        "text/javascript",
        "application/xml",
        "text/xml",
        "text/html",
        "application/xhtml+xml",
        "text/css",
        "application/x-yaml",
        "text/yaml",
        "application/toml",
        "application/sql",
        "text/x-python",
        "application/x-sh",
    }:
        return "code"
    if base_mime in {
        "application/zip",
        "application/gzip",
        "application/x-tar",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/x-bzip2",
        "application/x-xz",
        "application/zstd",
    }:
        return "archive"

    # Try guessing MIME from filename if none provided.
    if not base_mime and lower_name:
        guessed = mimetypes.guess_type(lower_name)[0]
        if guessed:
            return classify_asset_kind(guessed, "")

    return "other"


def is_active_download(mime_type: str | None, filename: str | None) -> bool:
    """Return True when serving this file inline could execute active content (XSS risk)."""
    base_mime = (mime_type or "").split(";", 1)[0].strip().lower()
    suffix = Path(filename or "").suffix.lower()
    return suffix in ACTIVE_DOWNLOAD_EXTENSIONS or base_mime in ACTIVE_DOWNLOAD_MIMES
