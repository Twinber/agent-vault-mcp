"""Controlled taxonomy, asset kind classification, and safe-download helpers."""

from __future__ import annotations

import difflib
import mimetypes
import re
import unicodedata
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_USER_SCOPES: dict[str, str] = {
    "journal": "Daily logs, session wrap-ups, events, and chronological notes.",
    "technical": "Reusable technical knowledge: guides, runbooks, configs, bug fixes, and architectural decisions.",
    "project": "Progress, ideas, milestones, and creative works across personal projects.",
    "personal": "Personal reflections, identity, family, and long-term life context.",
}
MAX_SCOPE_NAME_LENGTH = 48
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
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
    {
        ".html",
        ".htm",
        ".xhtml",
        ".xht",
        ".shtml",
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
        ".rdf",
        ".atom",
        ".rss",
        ".mathml",
        ".pdf",
    }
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
        "application/mathml+xml",
        "application/rdf+xml",
        "application/atom+xml",
        "application/rss+xml",
        "text/xsl",
        "application/xslt+xml",
        "application/pdf",
    }
)
SAFE_INLINE_RASTER_MIMES: frozenset[str] = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "image/avif",
    }
)
_UNSAFE_INLINE_TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".html",
        ".htm",
        ".xhtml",
        ".xht",
        ".shtml",
        ".mhtml",
        ".mht",
        ".svg",
        ".svgz",
        ".xml",
        ".xsl",
        ".xslt",
        ".rdf",
        ".atom",
        ".rss",
        ".mathml",
        ".js",
        ".mjs",
        ".cjs",
        ".pdf",
    }
)
_MEDIA_SUBTYPE_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]*$")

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


def normalize_scope_name(raw: str) -> str:
    """Normalize a user scope name to lowercase ASCII kebab-case slug."""
    text = (raw or "").strip().lower()
    if not text:
        raise ValueError("Scope name must not be empty")
    decomposed = unicodedata.normalize("NFKD", text)
    ascii_folded = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    slug = re.sub(r"[^\w]+", "-", ascii_folded, flags=re.UNICODE).replace("_", "-")
    slug = re.sub(r"-{2,}", "-", slug).strip("-")
    if not slug:
        raise ValueError(f"Scope name '{raw}' must contain alphanumeric characters")
    if len(slug) > MAX_SCOPE_NAME_LENGTH:
        raise ValueError(f"Scope name '{slug}' exceeds {MAX_SCOPE_NAME_LENGTH} characters")
    return slug


def normalize_ts_utc(ts: str | None) -> str:
    """Normalize an optional ISO-8601 date or timestamp string to UTC YYYY-MM-DDTHH:MM:SSZ."""
    raw = (ts or "").strip()
    if not raw:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if _DATE_ONLY_RE.match(raw):
        try:
            dt = datetime.strptime(raw, "%Y-%m-%d").replace(tzinfo=UTC)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 timestamp: '{raw}'") from exc
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    parse_val = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        dt = datetime.fromisoformat(parse_val)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 timestamp: '{raw}'") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def _matches_raster_magic(mime_type: str, head_bytes: bytes) -> bool:
    """Verify leading file bytes match the declared raster image MIME type."""
    if mime_type == "image/png":
        return head_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    if mime_type == "image/jpeg":
        return head_bytes.startswith(b"\xff\xd8\xff")
    if mime_type == "image/gif":
        return head_bytes.startswith((b"GIF87a", b"GIF89a"))
    if mime_type == "image/webp":
        return len(head_bytes) >= 12 and head_bytes[:4] == b"RIFF" and head_bytes[8:12] == b"WEBP"
    if mime_type == "image/avif":
        return (
            len(head_bytes) >= 12
            and head_bytes[4:8] == b"ftyp"
            and head_bytes[8:12] in {b"avif", b"avis", b"mif1", b"msf1"}
        )
    return False


def is_safe_inline_mime(
    mime_type: str | None,
    filename: str | None = None,
    head_bytes: bytes = b"",
) -> bool:
    """Return True strictly when a file is safe to serve with Content-Disposition: inline.

    Allowlist policy:
    - Raster images: image/png, image/jpeg, image/gif, image/webp, image/avif
      (verified against magic bytes whenever ``head_bytes`` is non-empty).
    - Standard non-XML audio/* and video/* types.
    - text/plain (excluding active/markup extensions such as .html, .svg, .xml, .xsl, .shtml).
    Everything else (including .svg, .svgz, .pdf, HTML, XHTML, MathML, RSS/Atom, XSL, JS)
    must be served as attachment with application/octet-stream.
    """
    base_mime = (mime_type or "").split(";", 1)[0].strip().lower()
    if not base_mime or "/" not in base_mime:
        return False

    suffix = Path(filename or "").suffix.lower()
    if suffix in _UNSAFE_INLINE_TEXT_EXTENSIONS:
        return False

    if base_mime in SAFE_INLINE_RASTER_MIMES:
        if head_bytes:
            return _matches_raster_magic(base_mime, head_bytes)
        return True

    if base_mime == "text/plain":
        return True

    top, subtype = base_mime.split("/", 1)
    if top in {"audio", "video"} and _MEDIA_SUBTYPE_RE.match(subtype):
        if any(tok in subtype for tok in ("xml", "svg", "html", "script")):
            return False
        return True

    return False


def is_active_download(
    mime_type: str | None,
    filename: str | None,
    head_bytes: bytes = b"",
) -> bool:
    """Return True when serving this file inline is unsafe (must be forced to attachment)."""
    return not is_safe_inline_mime(mime_type, filename, head_bytes)
