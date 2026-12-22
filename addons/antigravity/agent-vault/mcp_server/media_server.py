#!/usr/bin/env python3
"""Hardened loopback HTTP server with per-file HMAC URLs and RFC 7233 Range support."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cache import resolve_within
from taxonomy import is_active_type

logger = logging.getLogger("agent_vault_app.media_server")

_INLINE_AUDIO_MIMES: dict[str, str] = {
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".flac": "audio/flac",
    ".ogg": "audio/ogg",
    ".opus": "audio/opus",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
}

_INLINE_VIDEO_MIMES: dict[str, str] = {
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".mkv": "video/x-matroska",
    ".m4v": "video/mp4",
    ".ogv": "video/ogg",
}

_INLINE_TEXT_MIMES: dict[str, str] = {
    ".txt": "text/plain; charset=utf-8",
    ".log": "text/plain; charset=utf-8",
    ".md": "text/plain; charset=utf-8",
    ".markdown": "text/plain; charset=utf-8",
    ".csv": "text/plain; charset=utf-8",
    ".tsv": "text/plain; charset=utf-8",
}

_CSP_HEADER = "default-src 'none'; sandbox"


def sniff_raster_mime(path: Path) -> str | None:
    """Verify raster image MIME type by file magic bytes (returns None if unrecognized)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(32)
    except OSError as exc:
        logger.debug("Failed sniffing magic bytes for %s: %s", path, exc)
        return None
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith(b"BM"):
        return "image/bmp"
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return "image/tiff"
    if head.startswith(b"\x00\x00\x01\x00"):
        return "image/x-icon"
    if len(head) >= 12 and head[4:8] == b"ftyp" and head[8:12] in (b"avif", b"avis"):
        return "image/avif"
    return None


def resolve_serve_policy(resolved: Path, force_dl_param: bool = False) -> tuple[str, bool]:
    """Return ``(content_type, as_attachment)`` using a strict inline allowlist.

    Only magic-byte verified raster images, audio, video, and plain text are allowed inline.
    Active/executable types (``.svg``, ``.svgz``, ``.pdf``, HTML, XML, JS, etc.) and unknown
    types are forced to ``application/octet-stream`` with ``Content-Disposition: attachment``.
    """
    suffix = resolved.suffix.lower()
    if force_dl_param or is_active_type(filename=resolved.name):
        return "application/octet-stream", True

    if suffix in (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff", ".tif", ".avif", ".ico"):
        sniffed = sniff_raster_mime(resolved)
        if sniffed:
            return sniffed, False
        return "application/octet-stream", True

    if suffix in _INLINE_VIDEO_MIMES:
        return _INLINE_VIDEO_MIMES[suffix], False

    if suffix in _INLINE_AUDIO_MIMES:
        return _INLINE_AUDIO_MIMES[suffix], False

    if suffix in _INLINE_TEXT_MIMES:
        return _INLINE_TEXT_MIMES[suffix], False

    return "application/octet-stream", True


class LocalMediaServer:
    """Thread-safe loopback HTTP server with per-file short-TTL HMAC signed URLs."""

    def __init__(self, allowed_roots: list[Path], default_ttl_seconds: int = 300) -> None:
        self._secret = secrets.token_bytes(32)
        self.default_ttl_seconds = max(30, min(int(default_ttl_seconds), 900))
        self.allowed_roots = [Path(r).resolve() for r in allowed_roots]
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.port = 0
        self.origin = ""
        self._start()

    def _resolve_allowed(self, target: Path) -> Path | None:
        for root in self.allowed_roots:
            resolved = resolve_within(root, target)
            if resolved is not None and resolved.is_file():
                return resolved
        return None

    def _sign_payload(self, resolved: Path, exp: int, dl_flag: str) -> str:
        msg = f"{resolved}|{exp}|{dl_flag}".encode()
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def sign_url(
        self,
        file_path: Path | str,
        *,
        download: bool = False,
        ttl_seconds: int | None = None,
    ) -> str:
        """Issue a short-TTL HMAC-signed loopback URL scoped strictly to *file_path*."""
        resolved = self._resolve_allowed(Path(file_path))
        if resolved is None:
            raise FileNotFoundError("File is outside allowed media roots")
        ttl = self.default_ttl_seconds if ttl_seconds is None else max(30, min(int(ttl_seconds), 900))
        exp = int(time.time()) + ttl
        dl_flag = "1" if download else "0"
        sig = self._sign_payload(resolved, exp, dl_flag)
        query = urllib.parse.urlencode(
            {"path": str(resolved), "exp": str(exp), "dl": dl_flag, "sig": sig}
        )
        return f"{self.origin}/media?{query}"

    def _verify_request(
        self,
        raw_path: str,
        exp_str: str,
        dl_str: str,
        sig: str,
    ) -> tuple[Path | None, bool, int]:
        """Return ``(resolved_path, force_download, http_error_code)``."""
        if not raw_path or "\x00" in raw_path or not exp_str or not sig:
            return None, False, 403
        try:
            exp = int(exp_str)
        except ValueError:
            return None, False, 403
        if exp < int(time.time()):
            return None, False, 403
        dl_flag = "1" if dl_str == "1" else "0"
        resolved = self._resolve_allowed(Path(raw_path))
        if resolved is None:
            # Verify signature against raw target doesn't matter; reject without leaking existence.
            return None, False, 403
        expected = self._sign_payload(resolved, exp, dl_flag)
        if not hmac.compare_digest(sig, expected):
            return None, False, 403
        return resolved, dl_flag == "1", 200

    def _start(self) -> None:
        srv = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                logger.debug("LocalMediaServer: " + format, *args)

            def _common(self, ctype: str, length: int, extra: dict[str, str] | None = None) -> None:
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(length))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Security-Policy", _CSP_HEADER)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "private, max-age=60")
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)

            def do_OPTIONS(self) -> None:
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.send_header("Allow", "GET, HEAD")
                self.send_header("Content-Security-Policy", _CSP_HEADER)
                self.send_header("X-Content-Type-Options", "nosniff")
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
                raw_path = (qs.get("path") or [""])[0]
                exp_str = (qs.get("exp") or [""])[0]
                dl_str = (qs.get("dl") or qs.get("download") or ["0"])[0]
                sig = (qs.get("sig") or [""])[0]

                resolved, force_dl_param, err_code = srv._verify_request(
                    raw_path, exp_str, dl_str, sig
                )
                if resolved is None:
                    self.send_error(err_code, "Forbidden" if err_code == 403 else "Not found")
                    return

                try:
                    size = resolved.stat().st_size
                except OSError:
                    self.send_error(404, "Not found")
                    return

                ctype, as_attachment = resolve_serve_policy(resolved, force_dl_param=force_dl_param)

                start, end, status, extra = 0, max(0, size - 1), 200, {}
                if as_attachment:
                    safe_dl_name = re.sub(r"[^A-Za-z0-9._-]", "_", resolved.name) or "download"
                    extra["Content-Disposition"] = f'attachment; filename="{safe_dl_name}"'

                range_hdr = self.headers.get("Range")
                if range_hdr and range_hdr.startswith("bytes=") and size > 0:
                    try:
                        spec = range_hdr.replace("bytes=", "", 1).split(",")[0].strip()
                        rs, re_ = spec.split("-", 1)
                        if rs == "":
                            suffix_len = int(re_)
                            if suffix_len <= 0:
                                raise ValueError("Empty suffix range")
                            start = max(0, size - suffix_len)
                            end = size - 1
                        else:
                            start = int(rs)
                            end = int(re_) if re_ else size - 1
                        if start < 0 or start >= size or start > end:
                            self.send_response(416)
                            self.send_header("Content-Range", f"bytes */{size}")
                            self.send_header("Content-Length", "0")
                            self.send_header("Content-Security-Policy", _CSP_HEADER)
                            self.send_header("X-Content-Type-Options", "nosniff")
                            self.end_headers()
                            return
                        end = min(end, size - 1)
                        status = 206
                        extra["Content-Range"] = f"bytes {start}-{end}/{size}"
                    except ValueError:
                        start, end, status, extra = 0, size - 1, 200, (
                            {"Content-Disposition": extra["Content-Disposition"]}
                            if "Content-Disposition" in extra
                            else {}
                        )

                length = 0 if size == 0 else max(0, end - start + 1)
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
                    return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        """Stop the HTTP server and release its listening socket cleanly."""
        srv = self.server
        self.server = None
        if srv is not None:
            try:
                srv.shutdown()
            except OSError as exc:
                logger.debug("LocalMediaServer shutdown error: %s", exc)
            try:
                srv.server_close()
            except OSError as exc:
                logger.debug("LocalMediaServer server_close error: %s", exc)
        if self.thread is not None:
            self.thread.join(timeout=2.0)
            self.thread = None
