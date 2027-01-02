"""Shared, storage-agnostic multi-user visibility, grant, and active-caller primitives."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from contextvars import ContextVar, Token
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .auth import AuthContext

VISIBILITIES: tuple[str, ...] = ("private", "shared", "public")
VISIBILITY_SET: frozenset[str] = frozenset(VISIBILITIES)

GRANT_PERMISSIONS: tuple[str, ...] = ("read", "write")
GRANT_PERMISSION_SET: frozenset[str] = frozenset(GRANT_PERMISSIONS)

RESOURCE_TYPES: tuple[str, ...] = ("memory", "asset")
RESOURCE_TYPE_SET: frozenset[str] = frozenset(RESOURCE_TYPES)

DEFAULT_OWNER_ID: str = "default"

_ACTIVE_AUTH: ContextVar[AuthContext | None] = ContextVar("agent_vault_active_auth", default=None)


def normalize_visibility(value: str | None, *, default: str = "private") -> str:
    """Validate and normalize a resource visibility level."""
    if value is None or not str(value).strip():
        return default
    norm = str(value).strip().lower()
    if norm not in VISIBILITY_SET:
        raise ValueError(
            f"Invalid visibility {value!r}. Allowed values: {', '.join(VISIBILITIES)}"
        )
    return norm


def normalize_permission(value: str | None, *, default: str = "read") -> str:
    """Validate and normalize a resource grant permission."""
    if value is None or not str(value).strip():
        return default
    norm = str(value).strip().lower()
    if norm not in GRANT_PERMISSION_SET:
        raise ValueError(
            f"Invalid permission {value!r}. Allowed values: {', '.join(GRANT_PERMISSIONS)}"
        )
    return norm


def normalize_resource_type(value: str) -> str:
    """Validate and normalize a grantable resource type."""
    norm = (value or "").strip().lower()
    if norm not in RESOURCE_TYPE_SET:
        raise ValueError(
            f"Invalid resource_type {value!r}. Allowed values: {', '.join(RESOURCE_TYPES)}"
        )
    return norm


def _has_grant_permission(
    caller_id: str,
    grants: Iterable[Any] | Mapping[str, str] | None,
    *,
    require_write: bool,
) -> bool:
    if not grants:
        return False
    allowed = {"write"} if require_write else {"read", "write"}

    if isinstance(grants, Mapping):
        perm = str(grants.get(caller_id, "")).strip().lower()
        return perm in allowed

    for item in grants:
        if isinstance(item, Mapping):
            grantee = str(item.get("grantee_principal_id", "")).strip()
            perm = str(item.get("permission", "")).strip().lower()
            if grantee == caller_id and perm in allowed:
                return True
        elif isinstance(item, str):
            norm = item.strip().lower()
            if norm in allowed:
                return True
            if not require_write and item == caller_id:
                return True
    return False


def can_read(
    owner_id: str,
    visibility: str,
    caller_id: str | None,
    grants: Iterable[Any] | Mapping[str, str] | None = None,
    is_admin: bool = False,
) -> bool:
    """Return True if caller_id is allowed to read a resource with the given owner and visibility.

    ``grants`` may be:
    - a mapping ``{grantee_principal_id: permission}``,
    - an iterable of grant dicts containing ``grantee_principal_id`` and ``permission``,
    - an iterable of permission strings granted to ``caller_id`` (e.g. ``["read"]``), or
    - an iterable of grantee principal IDs (read implied).
    """
    if is_admin:
        return True
    if caller_id is None or not str(caller_id).strip():
        return (visibility or "private").strip().lower() == "public"
    if owner_id == caller_id:
        return True
    vis = (visibility or "private").strip().lower()
    if vis == "public":
        return True
    if vis == "shared":
        return _has_grant_permission(caller_id, grants, require_write=False)
    return False


def can_write(
    owner_id: str,
    visibility: str,
    caller_id: str | None,
    grants: Iterable[Any] | Mapping[str, str] | None = None,
    is_admin: bool = False,
) -> bool:
    """Return True if caller_id is allowed to modify/supersede a resource."""
    if is_admin:
        return True
    if caller_id is None or not str(caller_id).strip():
        return False
    if owner_id == caller_id:
        return True
    vis = (visibility or "private").strip().lower()
    if vis == "shared":
        return _has_grant_permission(caller_id, grants, require_write=True)
    return False


def is_admin_context(auth_ctx: AuthContext | None) -> bool:
    """Return True only when auth_ctx is present and holds BOTH role='admin' and 'admin' scope.

    Fail-closed by design: unauthenticated / missing AuthContext returns False.
    Local CLI paths that operate outside HTTP auth must pass ``is_admin=True`` explicitly.
    """
    if auth_ctx is None:
        return False
    return auth_ctx.role == "admin" and "admin" in auth_ctx.scopes


def get_active_auth() -> AuthContext | None:
    """Return the active AuthContext for the current async/thread request scope."""
    return _ACTIVE_AUTH.get()


def set_active_auth(auth_ctx: AuthContext | None) -> Token[AuthContext | None]:
    """Bind auth_ctx to the current async/thread request scope and return the reset token."""
    return _ACTIVE_AUTH.set(auth_ctx)


def reset_active_auth(token: Token[AuthContext | None]) -> None:
    """Restore the previous active AuthContext."""
    _ACTIVE_AUTH.reset(token)
