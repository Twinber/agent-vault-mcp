"""Thread-safe in-memory sliding-window rate limiter with bounded memory cleanup."""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict, deque


class RateLimiter:
    """Sliding-window per-key rate limiter safe for concurrent threads."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        *,
        cleanup_interval: float = 60.0,
        max_keys: int = 10_000,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self.max_requests = int(max_requests)
        self.window_seconds = float(window_seconds)
        self.cleanup_interval = max(1.0, float(cleanup_interval))
        self.max_keys = max(64, int(max_keys))
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._last_cleanup = time.monotonic()

    def _prune_stale(self, now: float) -> None:
        cutoff = now - self.window_seconds
        expired_keys = [
            key
            for key, dq in self._buckets.items()
            if not dq or dq[-1] <= cutoff
        ]
        for key in expired_keys:
            self._buckets.pop(key, None)
        self._last_cleanup = now

    def allow(self, key: str) -> tuple[bool, int]:
        """Return ``(allowed, retry_after_seconds)`` for ``key``."""
        raw_key = key or "unknown"
        bucket_key = raw_key if len(raw_key) <= 128 else raw_key[:128]
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            if (now - self._last_cleanup) >= self.cleanup_interval:
                self._prune_stale(now)

            dq = self._buckets.get(bucket_key)
            if dq is None:
                while len(self._buckets) >= self.max_keys:
                    self._buckets.popitem(last=False)
                dq = deque()
                self._buckets[bucket_key] = dq
            else:
                self._buckets.move_to_end(bucket_key)

            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= self.max_requests:
                retry_after = max(1, math.ceil((dq[0] + self.window_seconds) - now))
                return False, retry_after

            dq.append(now)
            return True, 0

    def reset(self, key: str | None = None) -> None:
        """Clear rate-limit history for one key or all keys."""
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)
