# Agent Vault MCP

A self-hosted, client-agnostic **Streamable HTTP MCP server** giving any AI agent persistent **hybrid episodic memory**, a **semantic memory graph**, and a **privacy-aware multimedia asset vault**.

Supports two storage backends out of the box:
- **PostgreSQL + `pgvector` (recommended for production):** hybrid search combining PostgreSQL `tsvector` full-text ranking + `pgvector` HNSW cosine similarity fused via **Reciprocal Rank Fusion (RRF)** across both memories and assets, powered by an ultra-lightweight **Model2Vec** provider (`minishlab/potion-multilingual-128M`, 256d, ~35–50 MiB RAM), optional **FastEmbed** (`agent-vault-mcp[fastembed]`), or any OpenAI-compatible `/v1/embeddings` endpoint (Ollama, llama.cpp, vLLM, hosted APIs).
- **SQLite WAL + FTS5 + `memory_vec` (zero-dependency single-node):** works standalone out of the box and supports optional hybrid RRF semantic search (`memory_vec` + pure-Python cosine + kNN graph) whenever an embedding provider is enabled.

Designed so your agent's identity files (`IDENTITY.md`, `SOUL.md`, `MEMORY.md`) stay native to each client, while all long-term memories and media assets live in one central vault accessible from desktop, mobile, or cloud agents.

---

## Key Features (v0.4.0)

- **Streamable HTTP MCP (`2025-06-18` / `2025-03-26`)**: Works out of the box with remote MCP clients, desktop IDEs, and CLI agents over HTTPS `/mcp` with `Authorization: Bearer <token>` or `X-API-Key`.
- **Living Episodic Memory (Immutable Supersede Chains + Hybrid RRF)**:
  - Combines exact keyword matching (`tsvector` / FTS5 BM25) + semantic meaning (`pgvector` HNSW or `memory_vec` cosine) via RRF (`k = 60`).
  - **Immutable versioning (`memory_supersede`)**: creates a new `active` version pointing to `supersedes_uid`, marks the previous row `superseded` (`superseded_by_uid`), inherits tags and `memory_asset` links, and keeps default reads/search/graph focused on `active` entries (`include_superseded=true` opt-in).
  - **Non-blocking writes & graceful degradation**: memories are committed before vector generation (`"embedded": false` if the endpoint is down, never losing a write), and hybrid search falls back cleanly to lexical search with a `"degraded"` notice if embeddings fail.
  - **Model-aware `reindex`**: tracks `embedding_model` per vector (`agent-vault reindex [--batch-size N] [--limit N] [--force]`) so switching models only re-embeds stale vectors.
  - **Semantic duplicate detection & kNN graph**: `memory_append` checks nearest active neighbors against `AGENT_VAULT_DEDUP_THRESHOLD` (`0.85` default); `agent-vault weave` and `memory_related` traverse semantic links.
  - **Private memory scopes**: scopes listed in `AGENT_VAULT_PRIVATE_MEMORY_SCOPES` carry `is_private=true` and are excluded whenever `exclude_private=true` is passed.
- **Unified Asset Vault & N:M `memory_asset` Links**:
  - Classifies every file by normalized `kind` (`image`, `video`, `audio`, `document`, `code`, `archive`, `other`) across collections with resilient hybrid search and pagination (`total`, `collections`, `kinds`, up to 100 items per page).
  - **Origin-memory guarantee**: standalone `asset_register` and `asset_upload` automatically create and link a lightweight `scope="asset"` origin memory (`role="origin"`). Use `memory_link_asset` / `memory_unlink_asset` for additional N:M links; `memory_get` returns linked `assets` and `asset_get` returns linked `memories`.
  - **Pure-MCP upload (`asset_upload`)**: accepts UTF-8 `content_text` or `content_base64` (bounded by `AGENT_VAULT_MAX_MCP_UPLOAD_BYTES`, default `10 MiB`), alongside HTTP `POST /assets/upload` (bounded by `AGENT_VAULT_MAX_UPLOAD_BYTES`, default `50 MiB`, returning HTTP `413` if exceeded).
  - **Safe signed asset delivery**: `GET /assets/signed/{token}` enforces `X-Content-Type-Options: nosniff` and forces `Content-Disposition: attachment` for active types (`.html`, `.htm`, `.svg`, `.js`, `.mjs`, `.xml`, `.xhtml`).
  - **Hard privacy boundary**: collections listed in `AGENT_VAULT_PRIVATE_COLLECTIONS` are blocked when generating `public_only=True` export links.
- **Controlled Taxonomy (`scope` & Shared Guided `tags`)**:
  - Configurable `AGENT_VAULT_ALLOWED_SCOPES` and `AGENT_VAULT_SCOPE_POLICY` (`guided` default for backward compatibility, `strict` injects JSON Schema `enum` and rejects unknown scopes).
  - Shared normalized kebab-case tag vocabulary (`tag_vocab` + `memory_tag` + `asset_tag`) governed by `AGENT_VAULT_TAG_POLICY` (`guided` | `strict`) and `AGENT_VAULT_MAX_TAGS` (default `8`), with alias rewriting and similarity suggestions.

---

## Quickstart (Docker Compose with `pgvector`)

```bash
cp .env.example .env
# Edit .env and set AGENT_VAULT_TOKEN and POSTGRES_PASSWORD

docker compose up -d --build
curl -s http://127.0.0.1:8765/healthz
```

For Kustomize-based Kubernetes deployments (`k3s` on VPS or future `GKE`), see `deploy/k8s/` and [plan/DEPLOYMENT.md](plan/DEPLOYMENT.md).

## Quickstart (Local SQLite + Optional Ollama `bge-m3` or Model2Vec)

```bash
cp .env.example .env
uv sync --extra dev
set -a; source .env; set +a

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

## MCP Tool Reference (17 Tools)

### Memory & Relation Tools

| Tool | Mode | Description |
|---|---|---|
| `memory_index(limit=30, offset=0, scope=None, exclude_private=False, include_superseded=False, tag=None)` | Read | Fast low-token index: total count, scope counts, `top_tags`, and `uid \| ts \| scope \| status \| tags \| title` list without bodies. |
| `memory_digest(budget=400, exclude_private=False)` | Read | Compact startup pulse: 1 random older active entry + up to 3 recent active entries. |
| `memory_search(query, limit=8, mode="relevant", scope=None, exclude_private=False, include_superseded=False, tag=None)` | Read | Hybrid search (`relevant`/`hybrid` via RRF, `semantic`, `lexical`, or `recent`) with graceful lexical fallback. |
| `memory_get(uid)` | Read | Retrieve full entry content, version chain (`status`, `supersedes_uid`, `superseded_by_uid`), `tags`, and linked `assets`. |
| `memory_around(uid, window=2, include_superseded=False)` | Read | Retrieve chronological entries surrounding a target memory. |
| `memory_related(uid, limit=5, min_similarity=0.35, exclude_private=False, include_superseded=False)` | Read | Retrieve semantically linked memories from `memory_link` (or live kNN fallback). |
| `memory_append(title, body, scope="note", ts=None, idempotency_key=None, on_duplicate="warn", dedup_threshold=None, tags=None)` | Write | Append a memory idempotently with scope/tag normalization, semantic dedup check, non-blocking embedding, and auto-weaving. |
| `memory_supersede(target_uid, title=None, body=None, scope=None, ts=None, tags=None, attach_asset_uids=None, detach_asset_uids=None, replace_assets=False)` | Write | Create a new `active` version superseding `target_uid` while preserving history, tags, and `memory_asset` links. |
| `memory_link_asset(memory_uid, asset_uid, role="attachment")` | Write | Link an existing memory and asset (`origin` \| `attachment` \| `reference`). |
| `memory_unlink_asset(memory_uid, asset_uid)` | Write | Remove a `memory_asset` relation. |
| `vault_tags(status=None, limit=50)` | Read | List governed shared tags (`canonical`, `alias`, `proposed`) and usage counts. |

### Asset Tools & HTTP Endpoints

| Tool / Endpoint | Mode | Description |
|---|---|---|
| `asset_list(collection=None, tag=None, kind=None, limit=20, offset=0)` | Read | Paginated asset list (`limit<=100`) returning filtered `total`, `collections`, `kinds`, and entries. |
| `asset_search(query, collection=None, kind=None, tag=None, limit=10)` | Read | Hybrid FTS + vector RRF search over assets with optional `collection`, `kind`, and `tag` filters. |
| `asset_get(uid)` | Read | Full entry metadata, `kind`, `tags`, `media_id` descriptors, and linked `memories`. |
| `asset_signed_url(media_id, public_only=False, ttl_seconds=None)` | Read | Generate an expiring HMAC-SHA256 download URL. |
| `asset_register(title, collection, media_items, description="", tags=None, ts=None, kind=None, memory_uid=None)` | Write | Register files present in `assets/` and link/auto-create an origin memory. |
| `asset_upload(filename, collection="public", title=None, description="", tags=None, kind=None, memory_uid=None, content_text=None, content_base64=None, mime_type=None, ts=None)` | Write | Pure-MCP upload for text/code or small base64 payloads (capped by `AGENT_VAULT_MAX_MCP_UPLOAD_BYTES`). |
| `POST /assets/upload` | Write (HTTP) | Multipart upload (`file`, `collection`) protected by Bearer token and `AGENT_VAULT_MAX_UPLOAD_BYTES` (`413` if exceeded). |
| `GET /assets/signed/{token}` | Read (HTTP) | Serves file bytes with `X-Content-Type-Options: nosniff` and `Content-Disposition: attachment` for active types. |
| `GET /healthz` | Read (HTTP) | Unauthenticated DB, embedding, and taxonomy policy probe for load balancers / Kubernetes. |

---

## CLI Operations

```bash
uv run agent-vault reindex --batch-size 32
uv run agent-vault weave --top-k 5 --min-similarity 0.45
uv run agent-vault backfill-asset-origins --dry-run
uv run agent-vault backfill-asset-origins
uv run agent-vault tags audit
uv run agent-vault tags merge <old-tag> <new-tag>
uv run agent-vault tags alias <old-tag> <canonical-tag>
uv run agent-vault migrate-sqlite-to-pg --sqlite-dir ./data/db
uv run agent-vault backup --out ./backups --include-assets
uv run agent-vault verify
```

## CI/CD Workflows

- **CI (`.github/workflows/ci.yml`)**: SQLite & PostgreSQL (`pgvector/pgvector:pg17`) test suites, Antigravity addon validation & stdio smoke test, `gitleaks` secret scan & agnosticism hygiene checks, and Docker build verification.
- **Release (`.github/workflows/release.yml`)**: Multi-tag GHCR image publishing (`ghcr.io/${{ github.repository }}`) and GitHub Release creation from `CHANGELOG.md` on `v*` tags.
- **Opt-in CD (`.github/workflows/deploy.yml`)**: Disabled by default (`DEPLOY_ENABLED == 'true'` in GitHub Environment `production`). Variable-driven targets: `k3s` (SSH or kubeconfig), `gke`, `compose`, and `webhook`, with pre-rollout backup, `/healthz` retry check, and automatic `kubectl rollout undo` on failure.

## Running Tests

```bash
uv run pytest -v
```

## Addons

- **Antigravity MCP App (`addons/antigravity/agent-vault/` v0.2.0):** client-agnostic interactive IDE viewer (episodic memory with history/supersede chains & linked assets, 3D semantic constellation graph, unified asset gallery with `kind` filters, safe text/code previews & linked memories), packaged for the Antigravity Marketplace. See [addons/antigravity/agent-vault/README.md](addons/antigravity/agent-vault/README.md) for installation and configuration.

## Security

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and hardening defaults.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release notes and unreleased changes.

## License

MIT — see [LICENSE](LICENSE).
