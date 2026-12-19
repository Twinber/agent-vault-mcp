# Changelog

All notable changes to **Agent Vault MCP** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Antigravity Marketplace MCP App addon (`addons/antigravity/agent-vault/`):**
  - Client-agnostic interactive IDE viewer (`agent-vault` v0.1.0) packaged with strict Marketplace-ready `plugin.json` and root `mcp_config.json` declaring `AGENT_VAULT_URL` and `AGENT_VAULT_TOKEN` configuration variables.
  - **Token-Zero MCP architecture:** exposes only `agent_vault_open` to the model while keeping all 8 browsing, search, graph, and media tools `app`-only (`_meta.ui.visibility = ["app"]`).
  - Autonomous stdlib Streamable HTTP MCP client (`mcp_server/vault_client.py`) with zero local database coupling and graceful unconfigured state handling.
  - Prebuilt self-contained single-file UI bundle (`ui/dist/agent-vault.html`, ~571 KiB) with two tabs: **Memory** (hybrid search badges, scope filter, discreet private toggle, temporal navigation, semantic links, and pure Canvas 2D 3D Semantic Constellation) and **Assets** (dynamic collections discovered from the server, discreet blur toggle, lazy batched thumbnails, high-res image viewer, inline audio, and loopback HTTP `Range 206` video streaming).
  - Setup, Marketplace packaging, and build guide in `addons/antigravity/agent-vault/README.md`, plus cross-link from root `README.md`.
- Updated `.gitignore` to ignore `node_modules/` while tracking the prebuilt addon bundle (`!addons/antigravity/agent-vault/ui/dist/`).
- Added `plan/ROADMAP.md` documenting the agreed `v0.4.0`–`v0.6.0` architecture and roadmap (memory supersede chains, unified `assets`, N:M `memory_asset` relations, pure-MCP `asset_upload`, closed `scope` enum + shared guided `tags` vocabulary, variable-driven agnostic CI/CD with pre-deploy backup, security & contributor hygiene, device-scoped auth, and multi-user isolation).
- Added `plan/DEPLOYMENT.md` outlining the deployment architecture and variable-driven CD contract across `k3s` (VPS), `GKE` (Google Cloud, future managed option), `Docker Compose`, and `webhook` targets, plus rollback and sizing guidelines.
- Added `plan/EXECUTION_PLAN.md` defining the autonomous multi-agent swarm execution plan, pre-flight requirements, risk mitigations, verification gates, and safe `k3s` rollout/rollback protocol.
- Added `AGENTS.md` with repository engineering rules, agnostic open-source guidelines, dual-backend invariants, Antigravity Marketplace addon standards, and verification checklist.

### Fixed
- Paginated `asset_list` fetches in the Antigravity addon to respect the server's 50-item page cap (`min(50, ...)`) so vaults with more than 50 assets load completely.

## [0.3.0] - 2026-12-12

### Added
- **Resilient hybrid search on both PostgreSQL (`pgvector`) and SQLite (`memory_vec`):**
  - Optional Reciprocal Rank Fusion (RRF, `k = 60`) over lexical ranking + cosine vector similarity on standalone SQLite deployments as well as PostgreSQL.
  - Non-blocking writes: memories and assets commit before embedding generation (`"embedded": false` if embeddings fail) so writes are never lost.
  - Graceful lexical fallback with `"degraded"` notices when embedding providers are unavailable.
- **Model-aware `reindex` CLI** (`agent-vault reindex [--batch-size N] [--limit N] [--force]`): tracks `embedding_model` per vector and only re-embeds stale entries after model changes.
- **Semantic duplicate detection on `memory_append`:** checks nearest neighbors against `AGENT_VAULT_DEDUP_THRESHOLD` (default `0.85`), returning `similar_memories` warnings or skipping duplicates with `on_duplicate="skip"`.
- **Semantic memory graph (`memory_link`):** kNN link weaving (`agent-vault weave` and auto-weaving on append) and traversal via `memory_related(uid, limit, min_similarity, exclude_private)`.
- **Private memory scopes:** scopes configured in `AGENT_VAULT_PRIVATE_MEMORY_SCOPES` carry `is_private=true` and are excluded when `exclude_private=true`.
- Added hybrid search and resilience test suite (`tests/test_hybrid_search.py`) and updated Kubernetes manifests (`deploy/k3s/deployment.yaml`), `.env.example`, and `README.md`.

### Changed
- Updated project version to `0.3.0` (`pyproject.toml`, `src/agent_vault_mcp/__init__.py`).

## [0.2.0] - 2026-12-12

### Added
- **PostgreSQL 17 + `pgvector` backend** (`pg_memory_store.py`, `pg_asset_store.py`) with HNSW cosine indexes and hybrid RRF fusion (`hybrid.py`) combining `tsvector` full-text search and vector similarity.
- **Ultra-lightweight `Model2VecProvider`** (`minishlab/potion-multilingual-128M`, 256 dimensions, ~38 MiB RSS) as the default embedder (`e898f5e`), alongside optional `FastEmbed` (`agent-vault-mcp[fastembed]`) and OpenAI-compatible `/v1/embeddings` endpoints.
- Docker Compose setup with `pgvector` (`docker-compose.yml`), updated k3s manifests, and SQLite-to-PostgreSQL migration CLI (`agent-vault migrate-sqlite-to-pg`).

## [0.1.0] - 2026-12-12

### Added
- Initial open-source release of **Agent Vault MCP** (`Streamable HTTP MCP` server, Bearer / `X-API-Key` auth, MIT license).
- **SQLite WAL + FTS5 episodic memory store** (`memory_store.py`): `memory_index` (`d4d88f4`), `memory_digest`, `memory_search`, `memory_get`, `memory_around`, and idempotent `memory_append` (`SHA-256` / `idempotency_key`).
- **Multimedia asset vault** (`asset_store.py`): `asset_list`, `asset_search`, `asset_get`, `asset_register`, hard privacy boundary on `AGENT_VAULT_PRIVATE_COLLECTIONS`, authenticated `POST /assets/upload`, and expiring HMAC-SHA256 `GET /assets/signed/{token}` URLs.
- Health probe endpoint (`GET /healthz`), CLI operations (`serve`, `backup`, `verify`), `Dockerfile`, Kubernetes k3s deployment template (`deploy/k3s/deployment.yaml`), and core test suite (`tests/test_vault.py`).

[Unreleased]: https://github.com/Twinber/agent-vault-mcp/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/Twinber/agent-vault-mcp/compare/de99f31...v0.3.0
[0.2.0]: https://github.com/Twinber/agent-vault-mcp/compare/fd25078...de99f31
[0.1.0]: https://github.com/Twinber/agent-vault-mcp/releases/tag/v0.1.0
