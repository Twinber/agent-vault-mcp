"""Structured logging, request correlation IDs, and security audit trail."""

from __future__ import annotations

import json
import logging
import sys
from contextvars import ContextVar, Token
from datetime import UTC, datetime
from typing import Any

_REQUEST_ID: ContextVar[str | None] = ContextVar("agent_vault_request_id", default=None)

_AUDIT_LOGGER = logging.getLogger("agent_vault_mcp.audit")
_REDACTED_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "client_secret",
        "password",
        "password_hash",
        "secret",
        "signing_secret",
        "id_token",
        "code",
        "code_verifier",
        "device_code",
        "authorization",
        "cookie",
    }
)


def set_request_id(request_id: str) -> Token[str | None]:
    """Bind a correlation request_id to the current async/thread context."""
    return _REQUEST_ID.set((request_id or "").strip() or None)


def get_request_id() -> str | None:
    """Return the active correlation request_id, or None if unset."""
    return _REQUEST_ID.get()


def reset_request_id(token: Token[str | None]) -> None:
    """Restore the previous correlation request_id."""
    _REQUEST_ID.reset(token)


def _sanitize_detail(detail: dict[str, Any] | None) -> dict[str, Any] | None:
    if not detail:
        return None
    out: dict[str, Any] = {}
    for k, v in detail.items():
        if str(k).lower() in _REDACTED_KEYS:
            out[k] = "[redacted]"
        elif isinstance(v, dict):
            out[k] = _sanitize_detail(v)
        else:
            out[k] = v
    return out


def audit_event(
    event: str,
    *,
    outcome: str = "ok",
    actor: str | None = None,
    ip: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    """Emit a structured security audit event via ``agent_vault_mcp.audit``."""
    payload: dict[str, Any] = {
        "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event": event,
        "outcome": outcome,
    }
    rid = get_request_id()
    if rid:
        payload["request_id"] = rid
    if actor is not None:
        payload["actor"] = actor
    if ip is not None:
        payload["ip"] = ip
    clean_detail = _sanitize_detail(detail)
    if clean_detail is not None:
        payload["detail"] = clean_detail

    norm_outcome = (outcome or "ok").lower()
    level = logging.INFO
    if norm_outcome in ("denied", "error", "failure", "failed", "invalid", "rate_limited", "conflict"):
        level = logging.WARNING
    elif norm_outcome in ("reuse_detected", "critical", "breach"):
        level = logging.ERROR

    _AUDIT_LOGGER.log(
        level,
        json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str),
        extra={"audit": payload},
    )


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        base: dict[str, Any] = {
            "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        rid = get_request_id()
        if rid:
            base["request_id"] = rid
        audit_payload = getattr(record, "audit", None)
        if isinstance(audit_payload, dict):
            base["audit"] = audit_payload
        if record.exc_info:
            base["exc"] = self.formatException(record.exc_info)
        return json.dumps(base, separators=(",", ":"), sort_keys=True, default=str)


def configure_logging(level: str = "INFO", json_format: bool = False) -> None:
    """Configure root/package logging level and optional JSON output format."""
    lvl = getattr(logging, (level or "INFO").strip().upper(), logging.INFO)
    root = logging.getLogger()
    root.setLevel(lvl)
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        root.addHandler(handler)
    formatter: logging.Formatter
    if json_format:
        formatter = _JsonFormatter()
    else:
        formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    for h in root.handlers:
        h.setFormatter(formatter)
    logging.getLogger("agent_vault_mcp").setLevel(lvl)
