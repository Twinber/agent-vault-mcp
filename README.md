# Agent Vault MCP

A self-hosted, client-agnostic **Streamable HTTP MCP server** giving any AI agent persistent **hybrid episodic memory**, a **semantic memory graph**, **multi-user isolation with OAuth 2.1**, and a **privacy-aware multimedia asset vault**.

Supports two storage backends out of the box:
- **PostgreSQL + `pgvector` (recommended for production):** pooled connections (`psycopg_pool`), hybrid search combining PostgreSQL `tsvector` full-text ranking + `pgvector` HNSW cosine similarity fused via **Reciprocal Rank Fusion (RRF)** across both memories and assets, powered by an ultra-lightweight **Model2Vec** provider (`minishlab/potion-multilingual-128M`, 256d, ~35–50 MiB RAM), optional **FastEmbed** (`agent-vault-mcp[fastembed]`), or any OpenAI-compatible `/v1/embeddings` endpoint (Ollama, llama.cpp, vLLM, hosted APIs).
- **SQLite WAL + FTS5 + `memory_vec` (zero-dependency single-node):** works standalone out of the box and supports optional hybrid RRF semantic search (`memory_vec` + NumPy/cosine + kNN graph) whenever an embedding provider is enabled.

Designed so your agent's identity files (`IDENTITY.md`, `SOUL.md`, `MEMORY.md`) stay native to each client, while all long-term memories and media assets live in one central vault accessible from desktop, mobile, or cloud agents.

---

## Key Features (v0.6.6)

- **Streamable HTTP MCP (`2025-06-18` / `2025-03-26`)**: Works out of the box with remote MCP clients, desktop IDEs, and CLI agents over HTTPS `/mcp` with `Authorization: Bearer <token>` or `X-API-Key`.
- **Multi-User Isolation & OAuth 2.1**:
  - Every memory and asset carries an `owner_id` and `visibility` (`private` | `shared` | `public`), with explicit UID-keyed `resource_grant` (`read` | `write`) sharing via `resource_grant`, `resource_revoke`, and `resource_grants`.
  - Admin privileges are fail-closed and require **both** `role == "admin"` **and** the `"admin"` token scope.
  - Built-in **OAuth 2.1 Authorization Code + PKCE (`S256`)**, optional **Google OIDC** (`id_token`/JWKS/`nonce`/`hd` verification), **RFC 8628 Device Flow** (with `slow_down` backoff), one-time **pairing codes** (`/auth/pair`), and **device/session management** (`/devices`) with rate limiting and refresh-token family revocation.
  - Companion **`agent-vault remote`** stdlib-only CLI for profile management, Device Flow login, pairing, memory queries/writes, and asset uploads.
- **Living Episodic Memory (Immutable Supersede Chains + Hybrid RRF + Graph)**:
  - Combines exact keyword matching (`tsvector` / FTS5 BM25) + semantic meaning (`pgvector` HNSW or `memory_vec` cosine) via RRF (`k = 60`).
  - **Immutable versioning (`memory_supersede`)**: creates a new `active` version pointing to `supersedes_uid`, marks the previous row `superseded` (`superseded_by_uid`), inherits tags, grants, and `memory_asset` links, and keeps default reads/search/graph focused on `active` entries (`include_superseded=true` opt-in).
  - **Single-query semantic graph (`memory_graph`)**: returns visible nodes and deduplicated undirected semantic edges in one SQL query.
  - **Non-blocking writes & graceful degradation**: memories are committed before vector generation (`"embedded": false` if the endpoint is down, never losing a write), and hybrid search falls back cleanly to lexical search with a `"degraded"` notice if embeddings fail.
  - **Model-aware `reindex`**: tracks `embedding_model` per vector (`agent-vault reindex [--batch-size N] [--limit N] [--force]`) and filters vector search by active model.
  - **Owner-scoped duplicate detection & kNN graph**: `memory_append` checks nearest active neighbors against `AGENT_VAULT_DEDUP_THRESHOLD` (`0.85` default); `agent-vault weave` and `memory_related` traverse semantic links.
  - **UTC ISO-8601 timestamps**: `ts` is normalized to `YYYY-MM-DDTHH:MM:SSZ` on write across both memories and assets, with `agent-vault normalize-ts` to clean legacy records.
- **Unified Asset Vault & N:M `memory_asset` Links**:
  - Physically isolates uploads under `assets_root/<owner_id>/` (legacy nested paths remain readable).
  - Classifies every file by normalized `kind` (`image`, `video`, `audio`, `document`, `code`, `archive`, `other`) with resilient hybrid search, pagination (`total`, `kinds`, `top_tags`, up to 100 items per page), and unified `visibility` (`private` | `shared` | `public`).
  - **Explicit N:M memory links**: standalone `asset_register` and `asset_upload` do **not** create synthetic `scope="asset"` origin memories. Pass `memory_uid` on register/upload or use `memory_link_asset` / `memory_unlink_asset` to connect assets to real memories; `memory_get` returns linked `assets` and `asset_get` returns linked `memories`.
  - **Pure-MCP upload (`asset_upload`)**: accepts UTF-8 `content_text` or `content_base64` (bounded by `AGENT_VAULT_MAX_MCP_UPLOAD_BYTES`, default `10 MiB`), alongside streaming HTTP `POST /assets/upload` (bounded by `AGENT_VAULT_MAX_UPLOAD_BYTES`, default `50 MiB`, returning HTTP `413` if exceeded).
  - **Safe signed asset delivery**: `GET /assets/signed/{token}` enforces a TTL cap (`<= 3600s`), access revalidation for non-public assets, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and a strict inline allowlist (forcing SVG/SVGZ/HTML/XML/MathML/XSL/PDF/JS and unknown types to `Content-Disposition: attachment` + `application/octet-stream`).
  - **Single privacy model (`visibility`)**: `visibility` (`private` | `shared` | `public`) is the sole privacy gate for both memories and assets. Export links generated with `public_only=True` require `visibility == "public"`.
- **Per-User Controlled Taxonomy (`user_scope` & `user_tag`)**:
  - Each principal manages its own strictly enforced `user_scope` table (seeded lazily with `journal`, `technical`, `project`, and `personal`, carrying `name` + `description` only). Unknown scopes are rejected on write with the account's allowed scopes and descriptions.
  - Each principal manages its own strictly enforced normalized kebab-case `user_tag` vocabulary (`tag` + optional `description`, bounded by `AGENT_VAULT_MAX_TAGS`, default `8`) shared across memories and assets. Unknown tags are rejected with close-match suggestions and existing tags; `vault_tags` reports combined `memory_count` and `asset_count`.
  - Both scopes and tags are manageable via MCP (`vault_scope_manage`, `vault_tag_manage`) **only after explicit human confirmation**, and via CLI (`agent-vault scopes ...`, `agent-vault tags ...`).

---

## Quickstart (Docker Compose with `pgvector`)

```bash
cp .env.example .env
# Edit .env and set AGENT_VAULT_TOKEN, AGENT_VAULT_SIGNING_SECRET, and POSTGRES_PASSWORD

docker compose up -d --build
curl -s http://127.0.0.1:8765/healthz
```

Note: PostgreSQL data is stored in `./pgdata` (separate from `./data`) so asset backups of `/data` never mix with live database files.

For Kustomize-based Kubernetes deployments (`k3s` on VPS or future `GKE`), see `deploy/k8s/` and [plan/DEPLOYMENT.md](plan/DEPLOYMENT.md).

## Quickstart (Local SQLite + Optional Ollama `bge-m3` or Model2Vec)

```bash
cp .env.example .env
uv sync --extra dev          # add --extra fastembed for FastEmbed support
set -a; source .env; set +a

# Configure at least one authentication mechanism before starting:
export AGENT_VAULT_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

# Example with Ollama + bge-m3 on SQLite:
export AGENT_VAULT_EMBEDDING_PROVIDER=openai
export AGENT_VAULT_EMBEDDING_BASE_URL=http://127.0.0.1:11434/v1/embeddings
export AGENT_VAULT_EMBEDDING_MODEL=bge-m3
uv run agent-vault reindex
uv run agent-vault weave
uv run agent-vault serve
```

## Deployment Options (Public HTTPS vs VPN Mesh)

1. **Public HTTPS reverse proxy** (required for mobile/SaaS clients): expose `/mcp` behind TLS (`https://mcp.example.com/mcp`) via Traefik, Caddy, or Nginx with valid certificates and no redirects on authenticated requests.
2. **VPN-only mesh** (recommended when every client lives inside Tailscale/WireGuard): set `AGENT_VAULT_HOST=<your-tailscale-or-wireguard-ip>` so the server binds exclusively to the private mesh interface instead of `0.0.0.0`.

---

## MCP Tool Reference (24 Tools)

### Memory, Graph, Taxonomy & Relation Tools

| Tool | Mode | Description |
|---|---|---|
| `memory_index(limit=30, offset=0, scope=None, include_superseded=False, tag=None)` | Read | Fast low-token index: total count, scope counts, `top_tags`, and `uid \| ts \| scope \| status \| tags \| title` list without bodies. |
| `memory_digest(budget=400)` | Read | Compact startup pulse: 1 older active entry + up to 3 recent active entries. |
| `memory_search(query, limit=8, mode="relevant", scope=None, include_superseded=False, tag=None)` | Read | Hybrid search (`relevant` uses RRF when an embedder is configured and lexical otherwise; explicit `hybrid`, `semantic`, `lexical`, or `recent`) with graceful lexical fallback. |
| `memory_get(uid)` | Read | Retrieve full entry content, version chain (`status`, `supersedes_uid`, `superseded_by_uid`), `tags`, and linked `assets`. |
| `memory_around(uid, window=2, include_superseded=False)` | Read | Retrieve chronological entries surrounding a target memory via keyset pagination. |
| `memory_related(uid, limit=5, min_similarity=0.35, include_superseded=False)` | Read | Retrieve semantically linked memories from `memory_link` (or live kNN fallback). |
| `memory_graph(scope=None, limit=300, min_similarity=0.45, max_edges_per_node=4, include_superseded=False)` | Read | Return visible memory nodes and deduplicated semantic edges in a single SQL query. |
| `memory_append(title, body, scope, ts=None, idempotency_key=None, on_duplicate="warn", dedup_threshold=None, tags=None, visibility="private")` | Write | Append a memory idempotently (owner-scoped) using one of the user's configured scopes and tags, with UTC timestamp normalization, dedup check, non-blocking embedding, and auto-weaving. |
| `memory_supersede(target_uid, title=None, body=None, scope=None, ts=None, tags=None, attach_asset_uids=None, detach_asset_uids=None, replace_assets=False, visibility=None)` | Write | Create a new `active` version superseding `target_uid` while preserving history, tags, grants, and `memory_asset` links. |
| `memory_link_asset(memory_uid, asset_uid, role="attachment")` | Write | Link an existing memory and asset (`origin` \| `attachment` \| `reference`). |
| `memory_unlink_asset(memory_uid, asset_uid)` | Write | Remove a `memory_asset` relation. |
| `vault_scopes()` | Read | List allowed scopes and descriptions for the authenticated user. |
| `vault_scope_manage(action, name, description="", target_name=None)` | Write | Manage the authenticated user's scopes (`create` \| `update` \| `merge` \| `delete`). **Requires explicit human confirmation before calling.** |
| `vault_tags(limit=50)` | Read | List the authenticated user's allowed tags with combined `memory_count` and `asset_count`. |
| `vault_tag_manage(action, tag, description="", target_tag=None)` | Write | Manage the authenticated user's allowed tags across memories and assets (`create` \| `update` \| `merge` \| `delete`). **Requires explicit human confirmation before calling.** |

### Multi-User Grant Tools

| Tool | Mode | Description |
|---|---|---|
| `resource_grant(resource_type, resource_uid, principal_slug, permission="read")` | Write (Owner/Admin) | Grant `read` or `write` access on a `memory` or `asset` to another principal by slug. |
| `resource_revoke(resource_type, resource_uid, principal_slug)` | Write (Owner/Admin) | Revoke a principal's grant on a `memory` or `asset`. |
| `resource_grants(resource_type, resource_uid)` | Read (Owner/Admin) | List active grants for a `memory` or `asset`. |

### Asset Tools & HTTP Endpoints

| Tool / Endpoint | Mode | Description |
|---|---|---|
| `asset_list(tag=None, kind=None, limit=20, offset=0)` | Read | Paginated asset list (`limit<=100`) returning filtered `total`, `kinds`, `top_tags`, and entries. |
| `asset_search(query, kind=None, tag=None, limit=10)` | Read | Hybrid FTS + vector RRF search on PostgreSQL, or FTS5 lexical search on SQLite, with optional `kind` and `tag` filters. |
| `asset_get(uid)` | Read | Full entry metadata, `kind`, `tags`, `media_id` descriptors, and linked `memories`. |
| `asset_signed_url(media_id, public_only=False, ttl_seconds=None)` | Read | Generate an expiring HMAC-SHA256 download URL (capped at `<= 3600s`; `public_only=True` requires `visibility == "public"`). |
| `asset_register(title, media_items, description="", tags=None, ts=None, kind=None, memory_uid=None, visibility="private")` | Write | Register files inside the caller's `assets/<owner_id>/` directory (recomputing `sha256`/`size_bytes` from disk, validating strict per-user tags), with optional explicit `memory_uid` link. |
| `asset_upload(filename, title=None, description="", tags=None, kind=None, memory_uid=None, content_text=None, content_base64=None, mime_type=None, ts=None, visibility="private")` | Write | Pure-MCP upload for text/code or small base64 payloads (capped by `AGENT_VAULT_MAX_MCP_UPLOAD_BYTES`), validating strict per-user tags, with optional explicit `memory_uid` link. |
| `POST /assets/upload` | Write (HTTP) | Streaming multipart upload (`file`) protected by Bearer token and `AGENT_VAULT_MAX_UPLOAD_BYTES` (`413` if exceeded). |
| `GET /assets/signed/{token}` | Read (HTTP) | Serves file bytes with `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and strict inline allowlist. |
| `GET /.well-known/oauth-protected-resource`, `GET /.well-known/oauth-authorization-server` | Auth (HTTP) | RFC 9728 Protected Resource Metadata (also under `/mcp`) and RFC 8414 Authorization Server Metadata. |
| `GET /login`, `POST /login`, `POST /logout` | Auth (HTTP) | Local/admin sign-in (CSRF-protected) and server-side session revocation (`session_version` bump). |
| `GET/POST /oauth/authorize`, `POST /oauth/token`, `POST /oauth/register`, `POST /oauth/revoke` | Auth (HTTP) | OAuth 2.1 Authorization Code + PKCE (`S256`), DCR, refresh rotation, and revocation. |
| `GET /oauth/google/start`, `GET /oauth/google/callback` | Auth (HTTP) | Google OIDC login with `id_token`/JWKS/`nonce`/`hd` verification. |
| `POST /oauth/device/code`, `GET/POST /device`, `POST /auth/pair` | Auth (HTTP) | RFC 8628 Device Flow (with `slow_down` backoff) and single-use pairing code redemption. |
| `GET /devices`, `POST /devices/token`, `POST /devices/revoke` | Auth (HTTP) | Self-service device/token console (list active tokens/sessions, create API token, revoke device). |
| `GET /livez` | Read (HTTP) | Lightweight unauthenticated process liveness probe (`{"status": "ok"}`, no DB check). |
| `GET /healthz` | Read (HTTP) | Lightweight unauthenticated DB + auth-store readiness probe (`{"status": "ok"}` or `503`). |

---

## CLI Operations

### Server & Maintenance

```bash
uv run agent-vault serve
uv run agent-vault reindex --batch-size 32
uv run agent-vault backfill-embeddings
uv run agent-vault weave --top-k 5 --min-similarity 0.45
uv run agent-vault scopes list
uv run agent-vault scopes create <name> --description "..."
uv run agent-vault scopes update <name> --description "..."
uv run agent-vault scopes merge <old-scope> <target-scope>
uv run agent-vault scopes delete <name>
uv run agent-vault tags list
uv run agent-vault tags create <tag> --description "..."
uv run agent-vault tags update <tag> --description "..."
uv run agent-vault tags merge <old-tag> <target-tag>
uv run agent-vault tags delete <tag>
uv run agent-vault normalize-ts --dry-run
uv run agent-vault purge-asset-origins --dry-run
uv run agent-vault principal create <slug> --display-name "Alice" --role agent
uv run agent-vault principal list
uv run agent-vault principal set-password <slug>
uv run agent-vault token create --principal <slug> --label laptop --scopes read,write
uv run agent-vault token list
uv run agent-vault token revoke <token-id-or-prefix>
uv run agent-vault token pair --principal <slug> --label phone --scopes read,write
uv run agent-vault auth prune
uv run agent-vault transfer-owner --to <principal-slug> --from default --dry-run
uv run agent-vault migrate-sqlite-to-pg --sqlite-dir ./data/db
uv run agent-vault backup --out ./backups --include-assets
uv run agent-vault restore --from ./backups/<timestamp> --restore-assets
uv run agent-vault verify
```

### Backup & Restore Notes

- **Stop `agent-vault serve` before running `restore`.** On SQLite, `restore` validates the backup with `PRAGMA integrity_check` before removing `-wal`/`-shm` sidecars and atomically replacing the database file. On PostgreSQL, `pg_restore` runs with `--clean --if-exists`.
- **Pass `--restore-assets`** whenever you want to restore `assets.tar.gz`; omitting it skips restoring asset binaries (`"assets_archive_skipped": true`).
- **JSON fallback restores on PostgreSQL** omit vector embeddings (`embedding`, `embedding_model`) and insert with `ON CONFLICT DO NOTHING`. Run `uv run agent-vault reindex` afterward to rebuild vectors.
- **Retention & isolation:** Avoid keeping long-term backups on the same small PVC as live assets; prefer external object storage or pruned off-cluster snapshots. See [UPGRADING.md](UPGRADING.md) before upgrading from `<= v0.6.3`.

### Environment Variables

See [`.env.example`](.env.example) for a ready-to-edit template. Key variables:

| Group | Variables |
|---|---|
| Core & Storage | `AGENT_VAULT_DATA_DIR`, `AGENT_VAULT_DATABASE_URL`, `AGENT_VAULT_HOST`, `AGENT_VAULT_PORT`, `AGENT_VAULT_PUBLIC_URL`, `AGENT_VAULT_ALLOWED_HOSTS` |
| Embeddings | `AGENT_VAULT_EMBEDDING_PROVIDER` (`model2vec` \| `fastembed` \| `openai` \| `none`), `AGENT_VAULT_EMBEDDING_MODEL`, `AGENT_VAULT_EMBEDDING_DIM`, `AGENT_VAULT_MODEL_CACHE_DIR`, `AGENT_VAULT_EMBEDDING_BASE_URL`, `AGENT_VAULT_EMBEDDING_API_KEY`, `AGENT_VAULT_EMBEDDING_TIMEOUT`, `AGENT_VAULT_DEDUP_THRESHOLD` |
| Taxonomy | `AGENT_VAULT_MAX_TAGS` |
| Uploads & Signed URLs | `AGENT_VAULT_SIGNING_SECRET`, `AGENT_VAULT_SIGNED_URL_TTL`, `AGENT_VAULT_MAX_SIGNED_URL_TTL` (cap `<= 3600`), `AGENT_VAULT_MAX_UPLOAD_BYTES` (`50 MiB`), `AGENT_VAULT_MAX_MCP_UPLOAD_BYTES` (`10 MiB`) |
| Auth, OAuth 2.1 & Google OIDC | `AGENT_VAULT_TOKEN` *(optional)*, `AGENT_VAULT_OAUTH_ENABLED`, `AGENT_VAULT_OAUTH_ACCESS_TTL`, `AGENT_VAULT_OAUTH_REFRESH_TTL`, `AGENT_VAULT_OAUTH_DEVICE_TTL`, `AGENT_VAULT_ADMIN_USERNAME`, `AGENT_VAULT_ADMIN_PASSWORD`, `AGENT_VAULT_GOOGLE_CLIENT_ID`, `AGENT_VAULT_GOOGLE_CLIENT_SECRET`, `AGENT_VAULT_GOOGLE_ALLOWED_EMAILS`, `AGENT_VAULT_GOOGLE_ALLOWED_DOMAINS`, `AGENT_VAULT_GOOGLE_ADMIN_EMAILS`, `AGENT_VAULT_GOOGLE_AUTO_PROVISION`, `AGENT_VAULT_GOOGLE_JWKS_URL` |
| Logging & Runtime | `AGENT_VAULT_LOG_LEVEL` (`INFO`), `AGENT_VAULT_LOG_FORMAT` (`text` \| `json`), `AGENT_VAULT_UVICORN_LIMIT_CONCURRENCY`, `AGENT_VAULT_UVICORN_TIMEOUT_KEEP_ALIVE` |

### Remote Client CLI (`agent-vault remote`)

Optional environment variables: `AGENT_VAULT_URL` (default server URL) and `AGENT_VAULT_PROFILES_FILE` (override profiles path).

```bash
uv run agent-vault remote profile set prod --url https://mcp.example.com --token <api-token>
uv run agent-vault remote login --url https://mcp.example.com --profile prod   # RFC 8628 Device Flow
uv run agent-vault remote pair --url https://mcp.example.com --code XXXX-XXXX --profile prod
uv run agent-vault remote health
uv run agent-vault remote scopes
uv run agent-vault remote tags
uv run agent-vault remote memory digest
uv run agent-vault remote memory search "architecture"
uv run agent-vault remote asset list --kind image
uv run agent-vault remote asset upload ./diagram.png
```

## CI/CD Workflows

- **CI (`.github/workflows/ci.yml`)**: Python `3.11`/`3.12`/`3.13` SQLite matrix, PostgreSQL 17 (`pgvector/pgvector:pg17`) test suite, `ruff`, `mypy`, `pip-audit`, `kubectl kustomize` validation, Antigravity addon validation/tests/version consistency & UI drift check, pinned `gitleaks` secret scan & agnosticism hygiene checks, Docker build verification, and `trivy` container vulnerability scan. All GitHub Actions are pinned to verified Node 24 commit SHAs.
- **Release (`.github/workflows/release.yml`)**: Requires CI test gate before building/pushing multi-arch (`linux/amd64`, `linux/arm64`) GHCR images with provenance & SBOM attestations (`vX.Y.Z`, `X.Y.Z`, `vX.Y`, `sha-<short>`, and `latest` for non-prereleases), plus GitHub Release creation from `CHANGELOG.md` attaching the prebuilt Antigravity addon `.zip` + `.sha256`.
- **Release Addon (`.github/workflows/release-addon.yml`)**: Independent `addon-v*` tag workflow that runs addon lint/UI/Python tests, packages the deterministic `agent-vault-antigravity-v<version>.zip` + `.sha256` via `addons/antigravity/package_addon.py`, smoke-tests the extracted archive, and publishes a GitHub Release without triggering server deploys.
- **Opt-in CD (`.github/workflows/deploy.yml`)**: Disabled by default (`DEPLOY_ENABLED == 'true'` in GitHub Environment `production`). Variable-driven targets: `k3s` (SSH or kubeconfig), `gke`, `compose`, and `webhook`, requiring pinned `DEPLOY_SSH_KNOWN_HOSTS`, Python-computed HMAC webhook signatures, pre-rollout backup, `/healthz` retry check, and automatic rollback on failure (`kubectl rollout undo` / previous Compose image tag).

## Running Tests

```bash
uv run pytest -v
uv run ruff check src tests addons/antigravity/agent-vault/mcp_server addons/antigravity/package_addon.py
uv run mypy src
```

## Addons

- **Antigravity All-in-One Plugin (`addons/antigravity/agent-vault/` v0.4.3):** client-agnostic IDE plugin bundling the interactive viewer (zero-env multi-profile switcher with optional per-call `profile` routing, episodic memory with history/supersede chains & linked assets, 3D semantic constellation graph, unified asset gallery with kind filters & clickable tag ribbon, and visual **Taxonomy Manager** modal), 26 model-visible MCP agent tools (including local `asset_upload(file_path=...)` and SHA-256 verified `asset_download`), and the official `skills/agent-vault/SKILL.md` skill. See [addons/antigravity/agent-vault/README.md](addons/antigravity/agent-vault/README.md) for installation and usage.

## Security

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and the hardened security model.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release notes and unreleased changes.

## License

MIT — see [LICENSE](LICENSE).
