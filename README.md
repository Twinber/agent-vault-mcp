# Agent Vault MCP

A self-hosted, client-agnostic **Streamable HTTP MCP server** giving any AI agent persistent **hybrid episodic memory** and a **privacy-aware multimedia asset vault**.

Supports two storage backends out of the box:
- **PostgreSQL + `pgvector` (recommended for production):** hybrid search combining PostgreSQL `tsvector` full-text ranking + `pgvector` HNSW cosine similarity fused via **Reciprocal Rank Fusion (RRF)**, powered by an ultra-lightweight **Model2Vec** provider (`minishlab/potion-multilingual-128M`, 256d, ~35–50 MiB RAM), optional **FastEmbed** (`agent-vault-mcp[fastembed]`), or any OpenAI-compatible embeddings endpoint.
- **SQLite WAL + FTS5 (zero-dependency fallback):** single-node file storage when `AGENT_VAULT_DATABASE_URL` is unset.

Designed so your agent's identity files (`IDENTITY.md`, `SOUL.md`, `MEMORY.md`) stay native to each client, while all long-term memories and media assets live in one central vault accessible from desktop, mobile, or cloud agents.

---

## Key Features

- **Streamable HTTP MCP (`2025-06-18` / `2025-03-26`)**: Works out of the box with remote MCP clients (Meta Muse custom connectors, desktop IDEs, CLI agents) over HTTPS `/mcp` with `Authorization: Bearer <token>` or `X-API-Key`.
- **Hybrid Episodic Memory (`memory`)**:
  - Combines exact keyword matching (`tsvector` GIN) + semantic meaning (`pgvector` HNSW cosine) via RRF (`k = 60`).
  - Free, ultra-fast local multilingual embeddings (`minishlab/potion-multilingual-128M`, 256d via SQLite vocabulary + `pread` safetensors, ~35–50 MiB RSS, <3 ms/text) cached in `AGENT_VAULT_MODEL_CACHE_DIR` — zero external API cost, plus optional `fastembed` (`agent-vault-mcp[fastembed]`) or `openai` providers.
  - Low-token discovery (`memory_index` + `memory_digest`) and idempotent writes (`memory_append` deduplicated by `idempotency_key` and `SHA-256`).
- **Multimedia Asset Vault (`asset_entry` + `assets/`)**:
  - Organizes images, videos, audio, and documents into named collections (`public`, `private`, `canonical`, etc.) with hybrid search over titles, tags, and descriptions.
  - **Hard privacy boundary**: collections listed in `AGENT_VAULT_PRIVATE_COLLECTIONS` are blocked when generating `public_only=True` export links.
  - **Expiring HMAC-SHA256 signed URLs** (`GET /assets/signed/{token}`) and authenticated multipart uploads (`POST /assets/upload`).
- **Backups & SQLite → PostgreSQL Migration**:
  - `agent-vault migrate-sqlite-to-pg --sqlite-dir ./data/db` migrates existing SQLite databases into PostgreSQL idempotently and backfills embeddings.
  - `agent-vault backup --out ./backups [--include-assets]` exports consistent `REPEATABLE READ` PostgreSQL snapshots (or SQLite WAL `.backup()`).

---

## Quickstart (Docker Compose with `pgvector`)

```bash
cp .env.example .env
# Edit .env and set AGENT_VAULT_TOKEN and POSTGRES_PASSWORD

docker compose up -d --build
curl -s http://127.0.0.1:8765/healthz
```

## Quickstart (Local with `uv`, SQLite or PostgreSQL)

```bash
cp .env.example .env
uv sync --extra dev
set -a; source .env; set +a
uv run agent-vault serve
```

---

## MCP Tool Reference (11 Tools)

### Memory Tools (Read vs Write)

| Tool | Mode | Description |
|---|---|---|
| `memory_index(limit=30, offset=0, scope=None)` | Read | Fast low-token index: total count, scope counts, and `uid \| ts \| scope \| title` list without bodies. |
| `memory_digest(budget=400)` | Read | Compact startup pulse: 1 random older entry + up to 3 recent entries. |
| `memory_search(query, limit=8, mode="relevant", scope=None)` | Read | Hybrid search (`hybrid`/`relevant` via RRF, `semantic`, `lexical`, or `recent`). |
| `memory_get(uid)` | Read | Retrieve full entry content by `uid` or unique prefix. |
| `memory_around(uid, window=2)` | Read | Retrieve chronological entries surrounding a target memory. |
| `memory_append(title, body, scope="note", ts=None, idempotency_key=None)` | Write | Append a new memory entry safely with hash + key deduplication and automatic embedding. |

### Asset Tools & HTTP Endpoints

| Tool / Endpoint | Mode | Description |
|---|---|---|
| `asset_list(collection=None, tag=None, limit=20, offset=0)` | Read | List cataloged asset entries. |
| `asset_search(query, collection=None, limit=10)` | Read | Hybrid FTS + vector RRF search over asset titles, tags, and descriptions. |
| `asset_get(uid)` | Read | Full entry metadata, tags, and `media_id` descriptors. |
| `asset_signed_url(media_id, public_only=False, ttl_seconds=None)` | Read | Generate an expiring HMAC-SHA256 download URL. |
| `asset_register(title, collection, media_items, description="", tags=None, ts=None)` | Write | Register files already uploaded/present in `assets/` with automatic embedding. |
| `POST /assets/upload` | Write (HTTP) | Multipart upload (`file`, `collection`) protected by Bearer token. |
| `GET /assets/signed/{token}` | Read (HTTP) | Serves file bytes after verifying HMAC signature and expiration. |
| `GET /healthz` | Read (HTTP) | Unauthenticated DB & embedding status probe for load balancers / Kubernetes. |

---

## Running Tests

```bash
uv run pytest -v
```

## License

MIT — see [LICENSE](LICENSE).
