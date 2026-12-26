#!/usr/bin/env python3
"""Bounded LRU+TTL caches, disk quota eviction, and private file helpers."""

from __future__ import annotations

import logging
import os
import re
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Generic, TypeVar

logger = logging.getLogger("agent_vault_app.cache")

T = TypeVar("T")

_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: OrderedDict[str, threading.Lock] = OrderedDict()
_MAX_PATH_LOCKS = 512


def ensure_private_dir(path: Path) -> Path:
    """Create directory with owner-only permissions (0o700)."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError as exc:
        logger.debug("Could not chmod 0o700 on %s: %s", path, exc)
    return path


def chmod_private_fd(fd: int, mode: int = 0o600) -> None:
    """Apply owner-only permissions to an open file descriptor when supported (POSIX)."""
    fchmod = getattr(os, "fchmod", None)
    if not callable(fchmod):
        return
    try:
        fchmod(fd, mode)
    except OSError as exc:
        logger.debug("Could not fchmod %o on fd %s: %s", mode, fd, exc)


def write_private_file(path: Path, data: bytes) -> Path:
    """Atomically write bytes to *path* with owner-only permissions (0o600)."""
    ensure_private_dir(path.parent)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent,
            prefix=".tmp_",
            suffix=path.suffix,
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            chmod_private_fd(fh.fileno(), 0o600)
            fh.write(data)
            fh.flush()
        os.replace(tmp_path, path)
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            logger.debug("Could not chmod 0o600 on %s: %s", path, exc)
        return path
    except BaseException:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError as exc:
                logger.debug("Failed removing temp file %s: %s", tmp_path, exc)
        raise


def sanitize_sha256_prefix(sha256: str, fallback: str, length: int = 12) -> str:
    """Return a strictly alphanumeric prefix safe for local cache filenames."""
    clean_hex = re.sub(r"[^a-fA-F0-9]", "", sha256 or "")
    if clean_hex:
        return clean_hex[:length].lower()
    clean_fb = re.sub(r"[^A-Za-z0-9]", "", str(fallback or ""))
    return clean_fb[:length] or "item"


def resolve_within(root: Path, target: Path) -> Path | None:
    """Resolve *target* and return it only if strictly contained within *root*."""
    if "\x00" in str(target):
        return None
    try:
        resolved_root = root.resolve()
        resolved_target = target.resolve()
    except (OSError, ValueError):
        return None
    if not resolved_target.is_relative_to(resolved_root):
        return None
    return resolved_target


def get_path_lock(key: str) -> threading.Lock:
    """Return a per-key threading lock from a bounded registry."""
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is not None:
            _PATH_LOCKS.move_to_end(key)
            return lock
        lock = threading.Lock()
        _PATH_LOCKS[key] = lock
        while len(_PATH_LOCKS) > _MAX_PATH_LOCKS:
            for old_key, old_lock in list(_PATH_LOCKS.items()):
                if not old_lock.locked():
                    _PATH_LOCKS.pop(old_key, None)
                    break
            else:
                break
        return lock


class LRUTTLCache(Generic[T]):
    """Thread-safe bounded LRU cache with per-entry TTL expiration."""

    def __init__(self, max_size: int = 256, ttl_seconds: float = 300.0) -> None:
        self.max_size = max(1, int(max_size))
        self.ttl_seconds = max(0.0, float(ttl_seconds))
        self._lock = threading.Lock()
        self._items: OrderedDict[str, tuple[float, T]] = OrderedDict()

    def get(self, key: str) -> T | None:
        now = time.monotonic()
        with self._lock:
            entry = self._items.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if self.ttl_seconds > 0 and now >= expires_at:
                self._items.pop(key, None)
                return None
            self._items.move_to_end(key)
            return value

    def set(self, key: str, value: T) -> None:
        expires_at = time.monotonic() + self.ttl_seconds if self.ttl_seconds > 0 else float("inf")
        with self._lock:
            if key in self._items:
                self._items.move_to_end(key)
            self._items[key] = (expires_at, value)
            while len(self._items) > self.max_size:
                self._items.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


def enforce_dir_quota(directory: Path, max_bytes: int, exclude: Path | None = None) -> int:
    """Evict least-recently-used regular files until directory size <= *max_bytes*."""
    if max_bytes <= 0 or not directory.is_dir():
        return 0
    resolved_exclude = exclude.resolve() if exclude is not None else None
    entries: list[tuple[float, int, Path]] = []
    total = 0
    try:
        for child in directory.iterdir():
            if not child.is_file() or child.is_symlink():
                continue
            if child.name.startswith((".tmp_", ".dl_")):
                continue
            try:
                st = child.stat()
            except OSError:
                continue
            atime = max(st.st_atime, st.st_mtime)
            entries.append((atime, st.st_size, child))
            total += st.st_size
    except OSError as exc:
        logger.debug("Could not scan cache dir %s: %s", directory, exc)
        return 0

    if total <= max_bytes:
        return 0

    entries.sort(key=lambda item: item[0])
    removed = 0
    for _, size, path in entries:
        if total <= max_bytes:
            break
        if resolved_exclude is not None:
            try:
                if path.resolve() == resolved_exclude:
                    continue
            except OSError:
                continue
        try:
            path.unlink(missing_ok=True)
            total -= size
            removed += 1
        except OSError as exc:
            logger.debug("Could not evict cache file %s: %s", path, exc)
    if removed:
        logger.info("Evicted %d file(s) from %s (remaining=%d bytes)", removed, directory, total)
    return removed
