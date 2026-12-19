"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field
from pathlib import Path

from .taxonomy import DEFAULT_ALLOWED_SCOPES, SCOPE_POLICIES, TAG_POLICIES


@dataclass(frozen=True)
class Settings:
    """Immutable configuration for an Agent Vault MCP server instance."""

    token: str
    data_dir: Path = Path("./data")
    public_url: str = "http://127.0.0.1:8765"
    allowed_hosts: list[str] = field(default_factory=lambda: ["127.0.0.1:*", "localhost:*"])
    signing_secret: str = ""
    signed_url_ttl: int = 300
    private_collections: set[str] = field(default_factory=lambda: {"private"})
    host: str = "0.0.0.0"
    port: int = 8765

    # Storage & vector embedding backend
    database_url: str = ""
    embedding_provider: str = "none"
    embedding_model: str = "minishlab/potion-multilingual-128M"
    embedding_dim: int = 256
    embedding_base_url: str = ""
    embedding_api_key: str = ""
    embedding_timeout: float = 30.0
    model_cache_dir: Path | None = None
    private_memory_scopes: set[str] = field(default_factory=lambda: {"private"})
    dedup_threshold: float = 0.85

    # Controlled taxonomy & upload limits (v0.4.0)
    allowed_scopes: set[str] = field(default_factory=lambda: set(DEFAULT_ALLOWED_SCOPES))
    scope_policy: str = "guided"
    tag_policy: str = "guided"
    max_tags: int = 8
    max_upload_bytes: int = 50 * 1024 * 1024
    max_mcp_upload_bytes: int = 10 * 1024 * 1024

    # Device-scoped auth & legacy token transition (v0.5.0)
    allow_legacy_token: bool = True

    def __post_init__(self) -> None:
        if not self.token:
            raise ValueError("AGENT_VAULT_TOKEN must not be empty")
        if not self.signing_secret:
            derived = hmac.new(
                self.token.encode("utf-8"),
                b"agent-vault-signing-key-v1",
                hashlib.sha256,
            ).hexdigest()
            object.__setattr__(self, "signing_secret", derived)
        resolved_data = Path(self.data_dir).resolve()
        object.__setattr__(self, "data_dir", resolved_data)
        object.__setattr__(self, "public_url", self.public_url.rstrip("/"))
        if self.model_cache_dir is None:
            object.__setattr__(self, "model_cache_dir", resolved_data / "models")
        else:
            object.__setattr__(self, "model_cache_dir", Path(self.model_cache_dir).resolve())
        norm_scopes = {s.strip().lower() for s in self.allowed_scopes if s and s.strip()}
        object.__setattr__(self, "allowed_scopes", norm_scopes or set(DEFAULT_ALLOWED_SCOPES))
        sp = (self.scope_policy or "guided").strip().lower()
        object.__setattr__(self, "scope_policy", sp if sp in SCOPE_POLICIES else "guided")
        tp = (self.tag_policy or "guided").strip().lower()
        object.__setattr__(self, "tag_policy", tp if tp in TAG_POLICIES else "guided")
        object.__setattr__(self, "max_tags", max(1, min(int(self.max_tags), 32)))
        object.__setattr__(self, "max_upload_bytes", max(1024, int(self.max_upload_bytes)))
        object.__setattr__(self, "max_mcp_upload_bytes", max(1024, int(self.max_mcp_upload_bytes)))

    @property
    def db_dir(self) -> Path:
        return self.data_dir / "db"

    @property
    def memory_db_path(self) -> Path:
        return self.db_dir / "memory.db"

    @property
    def assets_db_path(self) -> Path:
        return self.db_dir / "assets.db"

    @property
    def auth_db_path(self) -> Path:
        return self.db_dir / "auth.db"

    @property
    def assets_root(self) -> Path:
        return self.data_dir / "assets"

    @classmethod
    def from_env(cls, *, require_token: bool = True) -> Settings:
        """Load configuration from AGENT_VAULT_* environment variables."""
        token = os.environ.get("AGENT_VAULT_TOKEN", "").strip()
        if not token:
            if require_token:
                raise RuntimeError("AGENT_VAULT_TOKEN environment variable is required")
            token = "local-cli-placeholder"

        data_dir = Path(os.environ.get("AGENT_VAULT_DATA_DIR", "./data"))
        public_url = os.environ.get("AGENT_VAULT_PUBLIC_URL", "http://127.0.0.1:8765").strip()
        hosts_raw = os.environ.get("AGENT_VAULT_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*")
        allowed_hosts = [h.strip() for h in hosts_raw.split(",") if h.strip()]

        signing_secret = os.environ.get("AGENT_VAULT_SIGNING_SECRET", "").strip()
        signed_url_ttl = int(os.environ.get("AGENT_VAULT_SIGNED_URL_TTL", "300"))
        private_raw = os.environ.get("AGENT_VAULT_PRIVATE_COLLECTIONS", "private")
        private_collections = {c.strip().lower() for c in private_raw.split(",") if c.strip()}

        host = os.environ.get("AGENT_VAULT_HOST", "0.0.0.0").strip()
        port = int(os.environ.get("AGENT_VAULT_PORT", "8765"))

        database_url = os.environ.get("AGENT_VAULT_DATABASE_URL", "").strip()
        embedding_base_url = (
            os.environ.get("AGENT_VAULT_EMBEDDING_BASE_URL", "").strip()
            or os.environ.get("AGENT_VAULT_EMBEDDINGS_URL", "").strip()
        )
        raw_provider = os.environ.get("AGENT_VAULT_EMBEDDING_PROVIDER", "").strip().lower()
        if raw_provider:
            embedding_provider = raw_provider
        elif database_url:
            embedding_provider = "model2vec"
        elif embedding_base_url:
            embedding_provider = "openai"
        else:
            embedding_provider = "none"

        default_model = "" if (embedding_provider == "openai" and not database_url) else "minishlab/potion-multilingual-128M"
        embedding_model = (
            os.environ.get("AGENT_VAULT_EMBEDDING_MODEL", "").strip()
            or os.environ.get("AGENT_VAULT_EMBEDDINGS_MODEL", "").strip()
            or default_model
        )
        embedding_dim = int(os.environ.get("AGENT_VAULT_EMBEDDING_DIM", "256"))
        embedding_api_key = (
            os.environ.get("AGENT_VAULT_EMBEDDING_API_KEY", "").strip()
            or os.environ.get("AGENT_VAULT_EMBEDDINGS_API_KEY", "").strip()
        )
        timeout_raw = (
            os.environ.get("AGENT_VAULT_EMBEDDING_TIMEOUT", "").strip()
            or os.environ.get("AGENT_VAULT_EMBEDDINGS_TIMEOUT", "").strip()
            or "30"
        )
        embedding_timeout = float(timeout_raw)
        cache_env = os.environ.get("AGENT_VAULT_MODEL_CACHE_DIR", "").strip()
        model_cache_dir = Path(cache_env) if cache_env else None
        private_mem_raw = os.environ.get("AGENT_VAULT_PRIVATE_MEMORY_SCOPES", "private")
        private_memory_scopes = {s.strip().lower() for s in private_mem_raw.split(",") if s.strip()}
        dedup_threshold = float(os.environ.get("AGENT_VAULT_DEDUP_THRESHOLD", "0.85"))

        scopes_raw = os.environ.get("AGENT_VAULT_ALLOWED_SCOPES", "")
        if scopes_raw.strip():
            allowed_scopes = {s.strip().lower() for s in scopes_raw.split(",") if s.strip()}
        else:
            allowed_scopes = set(DEFAULT_ALLOWED_SCOPES)
        scope_policy = os.environ.get("AGENT_VAULT_SCOPE_POLICY", "guided").strip().lower()
        tag_policy = os.environ.get("AGENT_VAULT_TAG_POLICY", "guided").strip().lower()
        max_tags = int(os.environ.get("AGENT_VAULT_MAX_TAGS", "8"))
        max_upload_bytes = int(os.environ.get("AGENT_VAULT_MAX_UPLOAD_BYTES", str(50 * 1024 * 1024)))
        max_mcp_upload_bytes = int(
            os.environ.get("AGENT_VAULT_MAX_MCP_UPLOAD_BYTES", str(10 * 1024 * 1024))
        )
        legacy_raw = os.environ.get("AGENT_VAULT_ALLOW_LEGACY_TOKEN", "true").strip().lower()
        allow_legacy_token = legacy_raw not in ("0", "false", "no", "off")

        return cls(
            token=token,
            data_dir=data_dir,
            public_url=public_url,
            allowed_hosts=allowed_hosts,
            signing_secret=signing_secret,
            signed_url_ttl=signed_url_ttl,
            private_collections=private_collections,
            host=host,
            port=port,
            database_url=database_url,
            embedding_provider=embedding_provider,
            embedding_model=embedding_model,
            embedding_dim=embedding_dim,
            embedding_base_url=embedding_base_url,
            embedding_api_key=embedding_api_key,
            embedding_timeout=embedding_timeout,
            model_cache_dir=model_cache_dir,
            private_memory_scopes=private_memory_scopes,
            dedup_threshold=dedup_threshold,
            allowed_scopes=allowed_scopes,
            scope_policy=scope_policy,
            tag_policy=tag_policy,
            max_tags=max_tags,
            max_upload_bytes=max_upload_bytes,
            max_mcp_upload_bytes=max_mcp_upload_bytes,
            allow_legacy_token=allow_legacy_token,
        )
