"""Shared, backend-agnostic asset storage and signed URL helpers."""

from __future__ import annotations

import hashlib
import hmac
import mimetypes
import os
import re
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .crypto import b64u_decode, b64u_encode
from .multiuser import DEFAULT_OWNER_ID, can_read

DEFAULT_MAX_SIGNED_URL_TTL = 3600
GENERIC_ASSET_PATH_ERROR = "Asset path is invalid or inaccessible"


def sanitize_segment(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw.strip()).strip("._")
    return cleaned or fallback


def escape_like_prefix(prefix: str) -> str:
    escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"{escaped}%"


def is_within_owner_dir(
    abs_path: Path,
    assets_root: Path,
    safe_owner: str,
) -> bool:
    expected_dir = (assets_root / safe_owner).resolve()
    return abs_path != expected_dir and abs_path.is_relative_to(expected_dir)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_save_upload(
    assets_root: Path,
    filename: str,
    data: bytes,
    mime_type: str | None = None,
    *,
    owner_id: str = DEFAULT_OWNER_ID,
) -> dict[str, Any]:
    """Atomically persist uploaded bytes under assets_root/<owner_id>/<filename>."""
    safe_owner = sanitize_segment(owner_id, DEFAULT_OWNER_ID)
    safe_name = sanitize_segment(Path(filename).name, "upload.bin")
    dest_dir = assets_root / safe_owner
    dest_dir.mkdir(parents=True, exist_ok=True)

    digest = hashlib.sha256(data).hexdigest()
    stem = Path(safe_name).stem
    suffix = Path(safe_name).suffix

    fd, raw_tmp = tempfile.mkstemp(dir=dest_dir, prefix=".upload-", suffix=".tmp")
    tmp_path = Path(raw_tmp)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()

        deduplicated = False
        created = False
        dest = dest_dir / safe_name

        candidates: list[Path] = [
            dest_dir / safe_name,
            dest_dir / f"{stem}_{digest[:8]}{suffix}",
            dest_dir / f"{stem}_{digest[:16]}{suffix}",
        ]
        attempt = 0
        while True:
            if attempt < len(candidates):
                candidate = candidates[attempt]
            else:
                candidate = dest_dir / f"{stem}_{digest[:16]}_{attempt - len(candidates) + 1}{suffix}"
            attempt += 1

            if candidate.exists():
                try:
                    if candidate.is_file() and sha256_file(candidate) == digest:
                        dest = candidate
                        deduplicated = True
                        created = False
                        break
                except OSError:
                    pass
                continue

            try:
                os.link(tmp_path, candidate)
                dest = candidate
                created = True
                deduplicated = False
                break
            except FileExistsError:
                continue
            except OSError:
                try:
                    fd = os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                except FileExistsError:
                    continue
                with os.fdopen(fd, "wb") as out_fh:
                    out_fh.write(data)
                    out_fh.flush()
                    os.fsync(out_fh.fileno())
                tmp_path.unlink(missing_ok=True)
                dest = candidate
                created = True
                deduplicated = False
                break
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass

    rel_path = dest.relative_to(assets_root).as_posix()
    guessed_mime = mime_type or mimetypes.guess_type(dest.name)[0] or "application/octet-stream"
    return {
        "owner_id": safe_owner,
        "rel_path": rel_path,
        "mime_type": guessed_mime,
        "sha256": digest,
        "size_bytes": len(data),
        "deduplicated": deduplicated,
        "created": created,
    }


def dedupe_media_items(items: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Deduplicate validated media items by canonical rel_path."""
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    deduped = 0
    for item in items:
        rp = str(item["rel_path"])
        if rp in seen:
            deduped += 1
            continue
        seen.add(rp)
        out.append(item)
    return out, deduped


def sign_media_token(
    signing_key: bytes,
    media_id: int,
    expires_at: int,
    *,
    scope: str | None = None,
) -> str:
    """Issue an HMAC-SHA256 signed download token for a cataloged media_id."""
    if scope:
        scope_b64 = b64u_encode(scope.encode("utf-8"))
        payload = f"{media_id}.{expires_at}.{scope_b64}"
    else:
        payload = f"{media_id}.{expires_at}"
    sig = hmac.new(signing_key, payload.encode("utf-8"), hashlib.sha256).digest()
    return f"{payload}.{b64u_encode(sig)}"


def parse_signed_token(signing_key: bytes, token: str) -> tuple[int, int, str | None]:
    """Verify HMAC signature first, then expiration, and return (media_id, expires_at, scope)."""
    parts = token.strip().split(".")
    if len(parts) == 3:
        media_str, exp_str, sig_str = parts
        scope_b64: str | None = None
    elif len(parts) == 4:
        media_str, exp_str, scope_b64, sig_str = parts
    else:
        raise ValueError("Malformed signed token")
    try:
        media_id = int(media_str)
        expires_at = int(exp_str)
    except ValueError as exc:
        raise ValueError("Malformed token numbers") from exc

    payload = (
        f"{media_id}.{expires_at}.{scope_b64}"
        if scope_b64 is not None
        else f"{media_id}.{expires_at}"
    )
    expected_sig = hmac.new(signing_key, payload.encode("utf-8"), hashlib.sha256).digest()
    if not hmac.compare_digest(sig_str, b64u_encode(expected_sig)):
        raise ValueError("Invalid token signature")

    if time.time() > expires_at:
        raise ValueError("Signed token has expired")

    scope: str | None = None
    if scope_b64 is not None:
        try:
            scope = b64u_decode(scope_b64).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("Malformed token scope") from exc
    return media_id, expires_at, scope


def compute_token_scope(
    *,
    visibility: str,
    principal_id: str | None,
    is_admin: bool,
) -> str | None:
    if visibility == "public":
        return "pub"
    if principal_id and not is_admin:
        return f"p:{principal_id}"
    return None


def check_token_scope_access(
    *,
    scope: str | None,
    owner_id: str,
    visibility: str,
    grants: dict[str, str],
) -> None:
    if scope == "pub":
        if visibility != "public":
            raise ValueError("Signed URL access has been revoked")
        return
    if scope is not None and scope.startswith("p:"):
        bound_principal = scope[2:]
        if not can_read(owner_id, visibility, bound_principal, grants, is_admin=False):
            raise ValueError("Signed URL access has been revoked")
        return
    if scope is not None:
        raise ValueError("Malformed token scope")
