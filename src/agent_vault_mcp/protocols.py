"""Structural typing protocols for memory, asset, and auth storage backends."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .auth import AuthContext
from .multiuser import DEFAULT_OWNER_ID


@runtime_checkable
class MemoryStoreProtocol(Protocol):
    """Contract satisfied by MemoryStore (SQLite) and PostgresMemoryStore."""

    def append(
        self,
        title: str,
        body: str,
        scope: str = "journal",
        ts: str | None = None,
        idempotency_key: str | None = None,
        src: str = "mcp",
        dedup_threshold: float | None = None,
        on_duplicate: str = "warn",
        tags: list[str] | None = None,
        owner_id: str = DEFAULT_OWNER_ID,
        visibility: str = "private",
    ) -> dict[str, Any]: ...
    def supersede(
        self,
        target_uid: str,
        title: str | None = None,
        body: str | None = None,
        scope: str | None = None,
        ts: str | None = None,
        tags: list[str] | None = None,
        attach_asset_uids: list[str] | None = None,
        detach_asset_uids: list[str] | None = None,
        replace_assets: bool = False,
        src: str = "mcp",
        visibility: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def search(
        self,
        query: str,
        limit: int = 8,
        mode: str = "relevant",
        scope: str | None = None,
        include_superseded: bool = False,
        tag: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def get(
        self,
        uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def index(
        self,
        limit: int = 30,
        offset: int = 0,
        scope: str | None = None,
        include_superseded: bool = False,
        tag: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
        include_facets: bool = True,
    ) -> dict[str, Any]: ...
    def around(
        self,
        uid: str,
        window: int = 2,
        include_superseded: bool = False,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def digest(
        self,
        budget: int = 400,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def related(
        self,
        uid: str,
        limit: int = 5,
        min_similarity: float = 0.35,
        include_superseded: bool = False,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def graph(
        self,
        *,
        scope: str | None = None,
        limit: int = 300,
        min_similarity: float = 0.45,
        max_edges_per_node: int = 4,
        include_superseded: bool = False,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def link_asset(
        self,
        memory_uid: str,
        asset_uid: str,
        role: str = "attachment",
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def unlink_asset(
        self,
        memory_uid: str,
        asset_uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def get_asset_links(
        self,
        memory_uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> list[dict[str, Any]]: ...
    def get_memory_links_for_asset(
        self,
        asset_uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> list[dict[str, Any]]: ...
    def get_linked_asset_uids(self) -> set[str]: ...
    def grant_access(
        self,
        resource_type: str,
        resource_uid: str,
        grantee_principal_id: str,
        permission: str = "read",
    ) -> dict[str, Any]: ...
    def revoke_access(
        self,
        resource_type: str,
        resource_uid: str,
        grantee_principal_id: str,
    ) -> dict[str, Any]: ...
    def list_grants(self, resource_type: str, resource_uid: str) -> list[dict[str, Any]]: ...
    def list_scopes(self, owner_id: str = DEFAULT_OWNER_ID) -> dict[str, Any]: ...
    def create_scope(self, owner_id: str, name: str, description: str = "") -> dict[str, Any]: ...
    def update_scope(self, owner_id: str, name: str, description: str) -> dict[str, Any]: ...
    def merge_scope(self, owner_id: str, source_name: str, target_name: str) -> dict[str, Any]: ...
    def delete_scope(self, owner_id: str, name: str) -> dict[str, Any]: ...
    def list_tags(
        self,
        limit: int = 50,
        *,
        owner_id: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
        extra_tag_counts: dict[str, int] | None = None,
    ) -> dict[str, Any]: ...
    def create_tag(self, owner_id: str, tag: str, description: str = "") -> dict[str, Any]: ...
    def update_tag(self, owner_id: str, tag: str, description: str) -> dict[str, Any]: ...
    def merge_tag(self, owner_id: str, old_tag: str, new_tag: str) -> dict[str, Any]: ...
    def delete_tag(self, owner_id: str, tag: str) -> dict[str, Any]: ...
    def validate_tags(
        self,
        raw_tags: list[str] | None,
        *,
        owner_id: str = DEFAULT_OWNER_ID,
    ) -> list[str]: ...
    def normalize_timestamps(self, *, dry_run: bool = False) -> dict[str, int]: ...
    def purge_asset_origin_memories(self, *, dry_run: bool = False) -> dict[str, int]: ...
    def stats(self) -> dict[str, Any]: ...
    def pending_embeddings(self) -> int: ...
    def reindex(
        self,
        batch_size: int = 32,
        limit: int | None = None,
        force: bool = False,
    ) -> dict[str, Any]: ...
    def weave(self, top_k: int = 5, min_similarity: float = 0.45) -> dict[str, Any]: ...
    def reassign_owner(
        self,
        from_owner_id: str,
        to_owner_id: str,
        *,
        dry_run: bool = False,
    ) -> dict[str, int]: ...
    def health_ping(self) -> bool: ...
    def integrity_check(self) -> bool: ...


@runtime_checkable
class AssetStoreProtocol(Protocol):
    """Contract satisfied by AssetStore (SQLite) and PostgresAssetStore."""

    assets_root: Path

    def resolve_safe_path(self, rel_path: str) -> Path: ...
    def delete_file_if_unreferenced(self, rel_path: str) -> bool: ...
    def save_upload(
        self,
        filename: str,
        data: bytes,
        mime_type: str | None = None,
        *,
        owner_id: str = DEFAULT_OWNER_ID,
    ) -> dict[str, Any]: ...
    def register(
        self,
        title: str,
        media_items: list[dict[str, Any]],
        description: str = "",
        tags: list[str] | None = None,
        ts: str | None = None,
        kind: str | None = None,
        owner_id: str = DEFAULT_OWNER_ID,
        visibility: str = "private",
        *,
        is_admin: bool = False,
        cleanup_on_error: bool = False,
    ) -> dict[str, Any]: ...
    def list_entries(
        self,
        tag: str | None = None,
        kind: str | None = None,
        limit: int = 20,
        offset: int = 0,
        principal_id: str | None = None,
        is_admin: bool = False,
        *,
        include_facets: bool = True,
    ) -> dict[str, Any]: ...
    def search(
        self,
        query: str,
        kind: str | None = None,
        tag: str | None = None,
        limit: int = 10,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def get(
        self,
        uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def get_summaries_by_uids(
        self,
        uids: list[str],
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, dict[str, Any]]: ...
    def list_all_minimal(self) -> list[dict[str, Any]]: ...
    def tag_counts(
        self,
        *,
        owner_id: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, int]: ...
    def rename_tag(self, old_tag: str, new_tag: str, *, owner_id: str | None = None) -> int: ...
    def delete_tag(self, tag: str, *, owner_id: str | None = None) -> int: ...
    def normalize_timestamps(self, *, dry_run: bool = False) -> dict[str, int]: ...
    def grant_access(
        self,
        resource_type: str,
        resource_uid: str,
        grantee_principal_id: str,
        permission: str = "read",
    ) -> dict[str, Any]: ...
    def revoke_access(
        self,
        resource_type: str,
        resource_uid: str,
        grantee_principal_id: str,
    ) -> dict[str, Any]: ...
    def list_grants(self, resource_type: str, resource_uid: str) -> list[dict[str, Any]]: ...
    def create_signed_token(
        self,
        media_id: int,
        public_only: bool = False,
        ttl: int | None = None,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]: ...
    def verify_signed_token(self, token: str) -> tuple[Path, str]: ...
    def verify_files(self) -> dict[str, Any]: ...
    def reassign_owner(
        self,
        from_owner_id: str,
        to_owner_id: str,
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]: ...
    def health_ping(self) -> bool: ...
    def integrity_check(self) -> bool: ...


@runtime_checkable
class AuthStoreProtocol(Protocol):
    """Contract satisfied by AuthStore (SQLite) and PostgresAuthStore."""

    def health_ping(self) -> bool: ...
    def integrity_check(self) -> bool: ...
    def create_principal(self, slug: str, display_name: str = "", role: str = "agent") -> dict[str, Any]: ...
    def get_principal_by_slug(self, slug: str) -> dict[str, Any] | None: ...
    def get_principal_by_id(self, principal_id: str) -> dict[str, Any] | None: ...
    def list_principals(self, *, include_disabled: bool = True) -> list[dict[str, Any]]: ...
    def disable_principal(self, slug_or_id: str) -> dict[str, Any]: ...
    def bump_session_version(self, principal_id: str) -> int: ...
    def set_principal_password(self, principal_slug_or_id: str, password_hash: str) -> dict[str, Any]: ...
    def authenticate_password(self, slug: str, password: str) -> dict[str, Any] | None: ...
    def upsert_oidc_principal(
        self,
        provider: str,
        subject: str,
        email: str,
        display_name: str,
        *,
        auto_provision: bool = True,
        default_role: str = "agent",
        sync_admin_role: bool = False,
    ) -> dict[str, Any]: ...
    def create_token(
        self,
        principal_slug_or_id: str,
        label: str,
        scopes: Iterable[str] = ("read", "write"),
        *,
        expires_at: str | None = None,
        ttl_seconds: int | None = None,
        family_id: str | None = None,
    ) -> dict[str, Any]: ...
    def list_tokens(
        self,
        principal_slug_or_id: str | None = None,
        *,
        include_revoked: bool = True,
        include_expired: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...
    def revoke_token(self, token_id: str, *, principal_id: str | None = None) -> dict[str, Any]: ...
    def revoke_token_by_plaintext(self, plaintext: str) -> bool: ...
    def authenticate_token(self, plaintext: str) -> AuthContext | None: ...
    def create_pairing_code(
        self,
        principal_slug_or_id: str,
        label: str,
        scopes: Iterable[str] = ("read", "write"),
        *,
        ttl_seconds: int = 600,
    ) -> dict[str, Any]: ...
    def redeem_pairing_code(self, code: str, *, label: str | None = None) -> dict[str, Any]: ...
    def register_oauth_client(
        self,
        client_name: str,
        redirect_uris: list[str],
        grant_types: list[str] | None = None,
        token_endpoint_auth_method: str = "none",
    ) -> dict[str, Any]: ...
    def get_oauth_client(self, client_id: str) -> dict[str, Any] | None: ...
    def verify_oauth_client_secret(self, client_id: str, client_secret: str | None) -> bool: ...
    def create_authorization_code(
        self,
        client_id: str,
        principal_id: str,
        redirect_uri: str,
        scopes: Iterable[str],
        code_challenge: str,
        *,
        resource: str | None = None,
        ttl_seconds: int = 120,
    ) -> str: ...
    def exchange_authorization_code(
        self,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
        *,
        access_ttl_seconds: int = 3600,
        refresh_ttl_seconds: int = 30 * 24 * 3600,
        label: str | None = None,
    ) -> dict[str, Any]: ...
    def create_refresh_token(
        self,
        client_id: str,
        principal_id: str,
        label: str,
        scopes: Iterable[str],
        *,
        ttl_seconds: int = 30 * 24 * 3600,
        family_id: str | None = None,
    ) -> dict[str, Any]: ...
    def rotate_refresh_token(
        self,
        refresh_token: str,
        client_id: str | None = None,
        *,
        ttl_seconds: int = 30 * 24 * 3600,
    ) -> dict[str, Any]: ...
    def rotate_refresh_and_issue_access(
        self,
        refresh_token: str,
        client_id: str,
        *,
        access_ttl_seconds: int = 3600,
        refresh_ttl_seconds: int = 30 * 24 * 3600,
    ) -> dict[str, Any]: ...
    def list_refresh_tokens(
        self,
        principal_slug_or_id: str | None = None,
        *,
        include_revoked: bool = True,
        include_expired: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...
    def revoke_refresh_token(self, token_id: str, *, principal_id: str | None = None) -> bool: ...
    def create_device_code(
        self,
        client_id: str,
        client_name: str,
        scopes: Iterable[str] = ("read", "write"),
        *,
        ttl_seconds: int = 600,
        interval_seconds: int = 5,
    ) -> dict[str, Any]: ...
    def get_device_code_by_user_code(self, user_code: str) -> dict[str, Any] | None: ...
    def decide_device_code(self, user_code: str, principal_id: str, *, approve: bool) -> dict[str, Any]: ...
    def poll_device_code(self, device_code: str, client_id: str | None = None) -> dict[str, Any]: ...
    def exchange_device_code(
        self,
        device_code: str,
        client_id: str,
        *,
        access_ttl_seconds: int = 3600,
        refresh_ttl_seconds: int = 30 * 24 * 3600,
    ) -> dict[str, Any]: ...
    def prune_expired(
        self,
        now: float | None = None,
        refresh_retention_seconds: int = 86400 * 7,
    ) -> dict[str, int]: ...
