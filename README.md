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
| `memory_search(query, limit=8, mode="relevant", scope=None)` | Read | FTS5 lexical search (`relevant` via BM25 or `recent` chronological). |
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

To restore from a backup, stop the server, replace `db/memory.db` and `db/assets.db` (removing any stale `-wal`/`-shm` files), extract `assets.tar.gz` if needed, run `agent-vault verify`, and start the server again.

---

## Running Tests

```bash
uv run pytest -v
```

## License

MIT — see [LICENSE](LICENSE).
