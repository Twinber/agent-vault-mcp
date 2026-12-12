# Agent Vault MCP

A self-hosted, client-agnostic **Streamable HTTP MCP server** giving any AI agent persistent **episodic memory** and a **privacy-aware multimedia asset vault** over SQLite WAL + FTS5.

Designed so your agent's identity files (`IDENTITY.md`, `SOUL.md`, `MEMORY.md`) stay native to each client, while all long-term memories and media assets live in one central vault accessible from desktop, mobile, or cloud agents.

---

## Key Features

- **Streamable HTTP MCP (`2025-06-18` / `2025-03-26`)**: Works out of the box with remote MCP clients (Meta Muse custom connectors, desktop IDEs, CLI agents) over HTTPS `/mcp` with `Authorization: Bearer <token>` or `X-API-Key`.
- **Episodic Memory (`memory.db`)**:
  - SQLite FTS5 (`unicode61`) with WAL mode for concurrent reads/writes.
  - Token-budgeted startup digest (`memory_digest`: 1 serendipity + 3 recent memories) — *pointers, not full dumps*.
  - Idempotent writes (`memory_append`) deduplicated by both `idempotency_key` and content `SHA-256`.
  - **Optional hybrid search**: BM25 + embeddings from any OpenAI-compatible endpoint (e.g. Ollama + `bge-m3`), fused with Reciprocal Rank Fusion. Off by default, no extra dependencies.
- **Multimedia Asset Vault (`assets.db` + `assets/`)**:
  - Organizes images, videos, audio, and documents into named collections (e.g. `public`, `private`, `canonical`).
  - **Hard privacy boundary**: collections listed in `AGENT_VAULT_PRIVATE_COLLECTIONS` are blocked when generating `public_only=True` export links.
  - **Expiring HMAC-SHA256 signed URLs** (`GET /assets/signed/{token}`) and authenticated multipart uploads (`POST /assets/upload`) with path-traversal protection and SHA-256 verification.
- **WAL-Safe Hot Backups**: Built-in `agent-vault backup` CLI using `sqlite3.Connection.backup()` so live databases are never copied raw while open.

---

## Quickstart (Local with `uv`)

```bash
cp .env.example .env
# Edit .env and set a strong AGENT_VAULT_TOKEN

uv sync --extra dev
set -a; source .env; set +a
uv run agent-vault serve
```

Verify health:

```bash
curl -s http://127.0.0.1:8765/healthz
```

## Quickstart (Docker Compose)

```bash
cp .env.example .env
docker compose up -d --build
```

---

## MCP Tool Reference

### Memory Tools (Read vs Write)

| Tool | Mode | Description |
|---|---|---|
| `memory_index(limit=30, offset=0, scope=None)` | Read | Fast low-token index: total count, scope counts, and `uid \| ts \| scope \| title` list without bodies. |
| `memory_digest(budget=400)` | Read | Compact startup pulse: 1 random older entry + up to 3 recent entries. |
| `memory_search(query, limit=8, mode="relevant", scope=None)` | Read | FTS5 search (`relevant` via BM25 or `recent` chronological). With embeddings enabled, `relevant` becomes hybrid and `lexical`, `semantic` and `hybrid` are also available. |
| `memory_get(uid)` | Read | Retrieve full entry content by `uid` or unique prefix. |
| `memory_around(uid, window=2)` | Read | Retrieve chronological entries surrounding a target memory. |
| `memory_append(title, body, scope="note", ts=None, idempotency_key=None)` | Write | Append a new memory entry safely with hash + key deduplication. |

### Asset Tools & HTTP Endpoints

| Tool / Endpoint | Mode | Description |
|---|---|---|
| `asset_list(collection=None, tag=None, limit=20, offset=0)` | Read | List cataloged asset entries. |
| `asset_search(query, collection=None, limit=10)` | Read | FTS5 search over asset titles, descriptions, and collections. |
| `asset_get(uid)` | Read | Full entry metadata, tags, and `media_id` descriptors. |
| `asset_signed_url(media_id, public_only=False, ttl_seconds=None)` | Read | Generate an expiring HMAC-SHA256 download URL. |
| `asset_register(title, collection, media_items, description="", tags=None, ts=None)` | Write | Register files already uploaded/present in `assets/`. |
| `POST /assets/upload` | Write (HTTP) | Multipart upload (`file`, `collection`) protected by Bearer token. |
| `GET /assets/signed/{token}` | Read (HTTP) | Serves file bytes after verifying HMAC signature and expiration. |
| `GET /healthz` | Read (HTTP) | Unauthenticated DB integrity probe for load balancers / Kubernetes. |

---

## Semantic / Hybrid Search (optional)

Plain FTS5 only matches words: searching for `deployment` will not find a memory that says `rollout`, and `the server went down` will not find `production outage`. Enabling embeddings adds a meaning-based branch next to BM25.

It is **disabled by default**: if `AGENT_VAULT_EMBEDDINGS_URL` is not set, nothing changes (same results, same response shape, no new dependencies). Any OpenAI-compatible `/v1/embeddings` endpoint works (Ollama, llama.cpp server, vLLM, or a hosted API); the HTTP call uses only the standard library.

### Enable it with Ollama + `bge-m3` (local, multilingual)

```bash
ollama pull bge-m3

# .env
AGENT_VAULT_EMBEDDINGS_URL=http://127.0.0.1:11434/v1/embeddings
AGENT_VAULT_EMBEDDINGS_MODEL=bge-m3
# AGENT_VAULT_EMBEDDINGS_API_KEY=      # only for endpoints that require a Bearer key
# AGENT_VAULT_EMBEDDINGS_TIMEOUT=30    # seconds

# Embed memories written before enabling it (safe to re-run)
uv run agent-vault reindex
uv run agent-vault serve
```

When running in Docker, point the URL at an address reachable from the container (e.g. `http://host.docker.internal:11434/v1/embeddings`).

### How it works

- **On write**: `memory_append` stores the memory first, then embeds `title + body` and saves the L2-normalized vector as a float32 BLOB in a separate `memory_vec` table (FK to the memory, tagged with the model name). If the endpoint is down or slow, the write still succeeds (`"embedded": false`) and the memory stays pending.
- **Reindex**: `agent-vault reindex [--batch-size 32] [--limit N]` embeds memories without a vector or with a vector from a different model, so switching models is just changing `AGENT_VAULT_EMBEDDINGS_MODEL` and reindexing. It stops at the first failing batch and reports what is still pending.
- **On search**: BM25 top-N and cosine top-N (N = max(5 × limit, 50)) are fused with Reciprocal Rank Fusion (`k = 60`). The `scope` filter applies to both branches. If the endpoint fails during a hybrid search, it falls back to lexical results and adds a `degraded` field.
- **Modes** for `memory_search`: `relevant` (default: `hybrid` when embeddings are enabled, BM25 otherwise), `recent`, `lexical`, `semantic`, `hybrid`. Non-lexical results include a `score`.
- **Scale**: cosine similarity is computed in pure Python over all stored vectors (no SQLite extension). That is fine up to tens of thousands of memories; beyond that, a dedicated vector index would be the next step.

---

## Connecting Remote MCP Clients (e.g. Meta Muse)

1. Expose the server behind TLS (`https://mcp.example.com/mcp`) using a reverse proxy such as Traefik, Caddy, or Nginx (no redirects on authenticated requests).
2. Set `AGENT_VAULT_PUBLIC_URL=https://mcp.example.com` and `AGENT_VAULT_ALLOWED_HOSTS=mcp.example.com`.
3. Register the connector in your client:
   - **Transport:** Remote Streamable HTTP
   - **URL:** `https://mcp.example.com/mcp`
   - **Auth:** `Authorization: Bearer <token>` (or `X-API-Key: <token>`)
4. Start by enabling read-only tools (`memory_digest`, `memory_search`, `memory_get`, `asset_list`, `asset_search`, `asset_get`), then enable write tools once verified.

---

## Kubernetes (k3s + Traefik) & Backups

Sample manifests are provided in [deploy/k3s/deployment.yaml](deploy/k3s/deployment.yaml), including a `PersistentVolumeClaim`, Traefik `Ingress` with cert-manager TLS, and a daily `CronJob` running:

```bash
agent-vault backup --out /data/backups --include-assets
agent-vault verify
```

If semantic search is enabled, `agent-vault reindex` can run on the same schedule to embed any memory that was written while the embeddings endpoint was unavailable.

To restore from a backup, stop the server, replace `db/memory.db` and `db/assets.db` (removing any stale `-wal`/`-shm` files), extract `assets.tar.gz` if needed, run `agent-vault verify`, and start the server again.

---

## Running Tests

```bash
uv run pytest -v
```

## License

MIT — see [LICENSE](LICENSE).
