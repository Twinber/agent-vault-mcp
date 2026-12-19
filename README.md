# Agent Vault MCP

A self-hosted, client-agnostic **Streamable HTTP MCP server** giving any AI agent persistent **hybrid episodic memory**, a **semantic memory graph**, and a **privacy-aware multimedia asset vault**.

Supports two storage backends out of the box:
- **PostgreSQL + `pgvector` (recommended for production):** hybrid search combining PostgreSQL `tsvector` full-text ranking + `pgvector` HNSW cosine similarity fused via **Reciprocal Rank Fusion (RRF)** across both memories and assets, powered by an ultra-lightweight **Model2Vec** provider (`minishlab/potion-multilingual-128M`, 256d, ~35–50 MiB RAM), optional **FastEmbed** (`agent-vault-mcp[fastembed]`), or any OpenAI-compatible `/v1/embeddings` endpoint (Ollama, llama.cpp, vLLM, hosted APIs).
- **SQLite WAL + FTS5 + `memory_vec` (zero-dependency single-node):** works standalone out of the box and supports optional hybrid RRF semantic search (`memory_vec` + pure-Python cosine + kNN graph) whenever an embedding provider is enabled.

Designed so your agent's identity files (`IDENTITY.md`, `SOUL.md`, `MEMORY.md`) stay native to each client, while all long-term memories and media assets live in one central vault accessible from desktop, mobile, or cloud agents.

---

## Key Features (v0.3.0)

- **Streamable HTTP MCP (`2025-06-18` / `2025-03-26`)**: Works out of the box with remote MCP clients (Meta Muse custom connectors, desktop IDEs, CLI agents) over HTTPS `/mcp` with `Authorization: Bearer <token>` or `X-API-Key`.
- **Resilient Hybrid Episodic Memory (`memory` + `memory_vec`)**:
  - Combines exact keyword matching (`tsvector` / FTS5 BM25) + semantic meaning (`pgvector` HNSW or `memory_vec` cosine) via RRF (`k = 60`).
  - **Non-blocking writes & graceful degradation**: memories are committed before vector generation (`"embedded": false` if the endpoint is down, never losing a write), and hybrid search falls back cleanly to lexical search with a `"degraded"` notice if embeddings fail.
  - **Model-aware `reindex`**: tracks `embedding_model` per vector (`agent-vault reindex [--batch-size N] [--limit N] [--force]`) so switching models only re-embeds stale vectors.
  - **Semantic duplicate detection**: `memory_append` checks nearest neighbors against `AGENT_VAULT_DEDUP_THRESHOLD` (`0.85` default), warning with `similar_memories` (or skipping with `on_duplicate="skip"`).
  - **Semantic memory graph (`memory_link`)**: `agent-vault weave` and auto-weaving link related memories via kNN cosine similarity; `memory_related` traverses linked neighbors (or falls back to live kNN).
  - **Private memory scopes**: scopes listed in `AGENT_VAULT_PRIVATE_MEMORY_SCOPES` carry `is_private=true` and are excluded whenever `exclude_private=true` is passed to reads or snapshots.
- **Multimedia Asset Vault (`asset_entry` + `assets/`)**:
  - Organizes images, videos, audio, and documents into named collections (`public`, `private`, `canonical`, etc.) with resilient hybrid search and model-aware `reindex`.
  - **Hard privacy boundary**: collections listed in `AGENT_VAULT_PRIVATE_COLLECTIONS` are blocked when generating `public_only=True` export links.
  - **Expiring HMAC-SHA256 signed URLs** (`GET /assets/signed/{token}`) and authenticated multipart uploads (`POST /assets/upload`).

---

## Quickstart (Docker Compose with `pgvector`)

```bash
cp .env.example .env
# Edit .env and set AGENT_VAULT_TOKEN and POSTGRES_PASSWORD

docker compose up -d --build
curl -s http://127.0.0.1:8765/healthz
```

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

1. **Public HTTPS reverse proxy** (required for mobile/SaaS clients like Meta Muse): expose `/mcp` behind TLS (`https://mcp.example.com/mcp`) via Traefik, Caddy, or Nginx with valid certificates and no redirects on authenticated requests.
2. **VPN-only mesh** (recommended when every client lives inside Tailscale/WireGuard): set `AGENT_VAULT_HOST=<your-tailscale-or-wireguard-ip>` so the server binds exclusively to the private mesh interface instead of `0.0.0.0`.

---

## MCP Tool Reference (12 Tools)

### Memory Tools (Read vs Write)

| Tool | Mode | Description |
|---|---|---|
| `memory_index(limit=30, offset=0, scope=None, exclude_private=False)` | Read | Fast low-token index: total count, scope counts, and `uid \| ts \| scope \| title` list without bodies. |
| `memory_digest(budget=400, exclude_private=False)` | Read | Compact startup pulse: 1 random older entry + up to 3 recent entries. |
| `memory_search(query, limit=8, mode="relevant", scope=None, exclude_private=False)` | Read | Hybrid search (`relevant`/`hybrid` via RRF, `semantic`, `lexical`, or `recent`) with graceful lexical fallback. |
| `memory_get(uid)` | Read | Retrieve full entry content by `uid` or unique prefix. |
| `memory_around(uid, window=2)` | Read | Retrieve chronological entries surrounding a target memory. |
| `memory_related(uid, limit=5, min_similarity=0.35, exclude_private=False)` | Read | Retrieve semantically linked memories from `memory_link` (or live kNN fallback). |
| `memory_append(title, body, scope="note", ts=None, idempotency_key=None, on_duplicate="warn", dedup_threshold=None)` | Write | Append a memory idempotently (`SHA-256`, `idempotency_key`, and semantic dedup check), commit safely before embedding, and auto-weave kNN links. |

### Asset Tools & HTTP Endpoints

| Tool / Endpoint | Mode | Description |
|---|---|---|
| `asset_list(collection=None, tag=None, limit=20, offset=0)` | Read | List cataloged asset entries. |
| `asset_search(query, collection=None, limit=10)` | Read | Hybrid FTS + vector RRF search over asset titles, tags, and descriptions. |
| `asset_get(uid)` | Read | Full entry metadata, tags, and `media_id` descriptors. |
| `asset_signed_url(media_id, public_only=False, ttl_seconds=None)` | Read | Generate an expiring HMAC-SHA256 download URL. |
| `asset_register(title, collection, media_items, description="", tags=None, ts=None)` | Write | Register files already uploaded/present in `assets/` with non-blocking embedding. |
| `POST /assets/upload` | Write (HTTP) | Multipart upload (`file`, `collection`) protected by Bearer token. |
| `GET /assets/signed/{token}` | Read (HTTP) | Serves file bytes after verifying HMAC signature and expiration. |
| `GET /healthz` | Read (HTTP) | Unauthenticated DB & embedding status probe for load balancers / Kubernetes. |

---

## CLI Operations

```bash
uv run agent-vault reindex --batch-size 32
uv run agent-vault weave --top-k 5 --min-similarity 0.45
uv run agent-vault migrate-sqlite-to-pg --sqlite-dir ./data/db
uv run agent-vault backup --out ./backups --include-assets
uv run agent-vault verify
```

## Running Tests

```bash
uv run pytest -v
```

## Addons

- **Antigravity MCP App (`addons/antigravity/agent-vault/`):** client-agnostic interactive IDE viewer (episodic memory, 3D semantic constellation graph, and multimedia asset gallery), packaged for the Antigravity Marketplace. See [addons/antigravity/agent-vault/README.md](addons/antigravity/agent-vault/README.md) for installation and configuration.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release notes and unreleased changes.

## License

MIT — see [LICENSE](LICENSE).
