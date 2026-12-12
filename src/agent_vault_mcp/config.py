"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field
from pathlib import Path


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
        object.__setattr__(self, "data_dir", Path(self.data_dir).resolve())
        object.__setattr__(self, "public_url", self.public_url.rstrip("/"))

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
        )
