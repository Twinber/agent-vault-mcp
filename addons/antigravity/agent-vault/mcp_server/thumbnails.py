#!/usr/bin/env python3
"""Thumbnail generation and lightweight audio preview helpers."""

from __future__ import annotations

import base64
import hashlib
import io
import logging
import mimetypes
import subprocess
import tempfile
from pathlib import Path

from cache import enforce_dir_quota, ensure_private_dir, resolve_within, write_private_file

try:
    from PIL import Image
except ImportError:
    Image = None  # type: ignore[assignment]
else:
    # Pre-initialize Pillow plugins on the main thread before worker pools call
    # Image.open() / im.save() concurrently.
    try:
        Image.preinit()
        Image.init()
    except Exception:
        pass

logger = logging.getLogger("agent_vault_app.thumbnails")


def make_thumb_data_uri(
    file_path: str | Path,
    *,
    media_root: Path,
    thumb_cache_dir: Path,
    max_cache_bytes: int = 32 * 1024 * 1024,
    max_w: int = 384,
    max_h: int = 240,
    quality: int = 76,
) -> str:
    """Create (or read from cache) a JPEG thumbnail data URI for a cached media file."""
    if not file_path:
        return ""
    resolved = resolve_within(media_root, Path(file_path))
    if resolved is None or not resolved.is_file():
        return ""

    stat = resolved.stat()
    cache_key = hashlib.sha256(
        f"{resolved}|{stat.st_mtime_ns}|{max_w}x{max_h}q{quality}".encode()
    ).hexdigest()[:20]
    ensure_private_dir(thumb_cache_dir)
    cache_file = thumb_cache_dir / f"{cache_key}.jpg"

    if cache_file.exists():
        try:
            raw = cache_file.read_bytes()
            return "data:image/jpeg;base64," + base64.b64encode(raw).decode("ascii")
        except OSError as exc:
            logger.debug("Failed reading cached thumb %s: %s", cache_file, exc)

    ext = resolved.suffix.lower()
    jpg_bytes: bytes | None = None
    if ext in (".mp4", ".webm", ".mov", ".mkv", ".m4v", ".ogv"):
        jpg_bytes = _extract_video_frame(resolved, thumb_cache_dir, max_w)
    elif Image is not None:
        try:
            with Image.open(resolved) as im:
                if im.mode != "RGB":
                    im = im.convert("RGB")
                im.thumbnail((max_w, max_h), Image.Resampling.LANCZOS)
                buf = io.BytesIO()
                im.save(buf, format="JPEG", quality=quality, optimize=True)
                jpg_bytes = buf.getvalue()
        except Exception as exc:
            logger.warning("Pillow thumbnail failed for %s: %s", resolved.name, exc)
    elif ext in (".jpg", ".jpeg", ".png", ".webp", ".gif") and stat.st_size <= 512 * 1024:
        try:
            mime = mimetypes.guess_type(str(resolved))[0] or "image/jpeg"
            b64 = base64.b64encode(resolved.read_bytes()).decode("ascii")
            return f"data:{mime};base64,{b64}"
        except OSError as exc:
            logger.warning("Fallback image read failed for %s: %s", resolved.name, exc)

    if jpg_bytes:
        try:
            write_private_file(cache_file, jpg_bytes)
            enforce_dir_quota(thumb_cache_dir, max_cache_bytes, exclude=cache_file)
        except OSError as exc:
            logger.warning("Failed persisting thumbnail %s: %s", cache_file, exc)
        return "data:image/jpeg;base64," + base64.b64encode(jpg_bytes).decode("ascii")
    return ""


def _extract_video_frame(resolved: Path, thumb_cache_dir: Path, max_w: int) -> bytes | None:
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=thumb_cache_dir, prefix=".tmp_", suffix=".jpg", delete=False
        ) as fh:
            tmp_path = Path(fh.name)
        for ss_args in (["-ss", "00:00:01"], []):
            subprocess.run(
                [
                    "ffmpeg", "-y", *ss_args, "-i", str(resolved),
                    "-frames:v", "1", "-vf", f"scale='min({max_w},iw)':-2",
                    "-q:v", "5", str(tmp_path),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=8,
                check=False,
            )
            if tmp_path.exists() and tmp_path.stat().st_size > 0:
                return tmp_path.read_bytes()
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("ffmpeg frame extraction failed for %s: %s", resolved.name, exc)
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return None


def transcode_audio_preview(
    resolved: Path,
    thumb_cache_dir: Path,
    max_cache_bytes: int = 32 * 1024 * 1024,
    max_bytes: int = 680 * 1024,
) -> str | None:
    """Transcode a large audio file to compact MP3 data URI, or return None."""
    try:
        stat = resolved.stat()
    except OSError:
        return None
    cache_key = hashlib.sha256(f"audio|{resolved}|{stat.st_mtime_ns}".encode()).hexdigest()[:20]
    ensure_private_dir(thumb_cache_dir)
    mp3_cache = thumb_cache_dir / f"{cache_key}.mp3"

    if not mp3_cache.exists():
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=thumb_cache_dir, prefix=".tmp_", suffix=".mp3", delete=False
            ) as fh:
                tmp_path = Path(fh.name)
            subprocess.run(
                ["ffmpeg", "-y", "-i", str(resolved), "-b:a", "128k", str(tmp_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
            if tmp_path.exists() and tmp_path.stat().st_size > 0:
                write_private_file(mp3_cache, tmp_path.read_bytes())
                enforce_dir_quota(thumb_cache_dir, max_cache_bytes, exclude=mp3_cache)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("ffmpeg audio preview failed for %s: %s", resolved.name, exc)
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    if mp3_cache.exists():
        try:
            if mp3_cache.stat().st_size <= max_bytes:
                b64 = base64.b64encode(mp3_cache.read_bytes()).decode("ascii")
                return f"data:audio/mpeg;base64,{b64}"
        except OSError as exc:
            logger.debug("Failed reading audio preview %s: %s", mp3_cache, exc)
    return None
