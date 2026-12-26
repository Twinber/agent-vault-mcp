# Agent Vault — Antigravity MCP App Addon (`v0.2.4`)

A **client-agnostic MCP App** plugin for [Antigravity](https://antigravity.google) that connects to any self-hosted [`agent-vault-mcp`](https://github.com/Twinber/agent-vault-mcp) server (remote HTTPS or local HTTP).

It renders directly inside the IDE (side pane, global sidebar view, or inline) with a **Token-Zero** design: only `agent_vault_open` is exposed to the model, while all 9 browsing, search, graph, media, and safe text-preview tools are `app`-only (`_meta.ui.visibility = ["app"]`).

## Features

- **Episodic Memory** — hybrid search (`⚡ Hybrid`, `✨ Semantic`, `🔎 Exact`), scope filter, canonical **tag chips** (with cross-filtering to Assets), opt-in **Include history** toggle for superseded memories, **version chain banner** with previous/newer jump buttons, discreet mode (`🔒 Discreet`), temporal navigation (`memory_around`), clickable semantic links (`memory_related`), **incremental pagination** (`50` items/page + **Load more**), and **linked assets** with role badges (`origin` / `attachment` / `reference`) that jump directly to the Assets tab.
- **3D Semantic Constellation** — powered by the server-side single-query `memory_graph` tool (`agent-vault-mcp >= v0.6.1`, with graceful `ToolNotFoundError`-only fallback to `memory_index` + `memory_related` for older servers). Interactive force-directed 3D graph rendered on pure Canvas 2D with orbit rotation, pan, zoom, scope legend filtering, neighbor jumping, and automatic `requestAnimationFrame` pause when `document.hidden` is true.
- **Unified Asset Vault** — dynamic collections, **kind filters** (`image`, `video`, `audio`, `document`, `code`, `archive`, `other` — including `.svg` classified as `image` in parity with server `taxonomy.py`, while still treated as an active file type), shared tag cross-filtering to Memory, discreet blur toggle for private assets, **incremental pagination** (`50` items/page + **Load more**), lazy batched thumbnails for visual media (never auto-downloading oversized multi-MB videos for grid thumbnails), high-res image viewer, inline audio playback, loopback HTTP `Range (206)` streaming for video, **safe escaped `<pre><code>` text preview** for code/documents, and **linked memories** that jump directly to the Memory tab.
- **Windows Compatibility (`v0.2.4`)**:
  - Reconfigures `stdin`/`stdout`/`stderr` to UTF-8 and serializes JSON-RPC responses with `ensure_ascii=True` so `cp1252` consoles never fail when serving Unicode UI assets (`ui://agent-vault/app.html`).
  - Guards `os.fchmod()` behind a POSIX availability helper (`chmod_private_fd()`) in `cache.py` and `vault_client.py` so cache writes and signed downloads work on Windows.
- **Security Hardening (`v0.2.3`)**:
  - **No master `media_token`** exposed in `agent_vault_open` / `structuredContent` — `LocalMediaServer` issues short-TTL **per-file HMAC-SHA256 signed URLs**.
  - **Strict inline MIME allowlist** on `LocalMediaServer` (raster images verified by magic bytes, audio, video, and plain text); `.svg`, `.svgz`, `.pdf`, HTML, XML, XSL, JS, and unknown types are forced to `Content-Disposition: attachment` + `application/octet-stream`.
  - `Content-Security-Policy: default-src 'none'; sandbox`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, **no** `Access-Control-Allow-Origin: *`, and **no** `Cross-Origin-Resource-Policy: cross-origin`.
  - Strict hex sanitization + `is_relative_to()` containment before touching `MEDIA_CACHE_DIR` (`0o700` dirs, `0o600` files).
  - `VaultMCPClient.download_signed()` enforces `http`/`https` scheme, exact same-origin check against `AGENT_VAULT_URL`, blocks cross-origin redirects, uses atomic `NamedTemporaryFile` + per-`media_id` lock, reuses persistent keep-alive HTTP connections, and sends `DELETE /mcp` cleanly on shutdown.
  - Bounded LRU+TTL in-memory caches, disk quota LRU eviction, and bounded JS `BoundedMap` caches (all cleared on Refresh).
- **Backward compatible** — works seamlessly with `agent-vault-mcp` `v0.6.x` (including single-query `memory_graph`, OAuth 2.1 / device tokens, and static Bearer tokens) and degrades gracefully on `v0.3.0+` servers.
- **Zero local DB coupling** — talks exclusively to your Agent Vault MCP server over Streamable HTTP using Python 3 stdlib only.

---

## Requirements

- **Python 3.10+** (stdlib only for MCP transport; optional `Pillow` for resized image thumbnails and `ffmpeg` for video frame thumbnails / audio transcoding)
- A running **Agent Vault MCP** server (`v0.3.0+`; `v0.6.2+` recommended for single-query `memory_graph`, multi-user OAuth/device tokens, and hardened signed downloads)
- **Node.js 18+** (only required to run JS unit tests or rebuild `ui/dist/agent-vault.html`; the compiled bundle is already committed)

---

## Authentication (`AGENT_VAULT_TOKEN`)

`AGENT_VAULT_TOKEN` accepts any valid Bearer token issued by your Agent Vault server:
- **Static API token** (`AGENT_VAULT_TOKEN` configured on single-user servers), OR
- **Scoped device / OAuth 2.1 access token** minted from the server's `/devices` dashboard, Device Flow (`agent-vault remote login`), or Authorization Code + PKCE flow (`agent-vault-mcp >= v0.5.0`).

---

## Installation

### Option A — Antigravity Marketplace (Recommended)

This plugin ships with a Marketplace-ready manifest (`plugin.json`, `mcp_config.json`, `assets/logo.svg`, and prebuilt `ui/dist/agent-vault.html`).

Once published to the Antigravity Agent Marketplace:
1. Search for **Agent Vault** and click **Install**.
2. Because `mcp_config.json` declares `variables`, the plugin starts **disabled** until configured. Open its plugin page and fill in:
   - **`AGENT_VAULT_URL`** — Base URL of your Agent Vault MCP server (e.g. `https://mcp.example.com` or `http://127.0.0.1:8765`).
   - **`AGENT_VAULT_TOKEN`** — Your Bearer API, device, or OAuth access token.
3. Enable the plugin. **Agent Vault** will appear in the side pane `+` menu and in the sidebar.

### Option B — Local Install (from this repository)

Copy (or symlink) the plugin directory into Antigravity's plugins folder:

```bash
ln -s /path/to/agent-vault-mcp/addons/antigravity/agent-vault \
  ~/.gemini/config/plugins/agent-vault
```

Then open **Customizations → Plugins → Agent Vault**, enter `AGENT_VAULT_URL` and `AGENT_VAULT_TOKEN`, and toggle it **On**.

*(On Windows, copy the folder to `%USERPROFILE%\.gemini\config\plugins\agent-vault`.)*

### Optional: `.env` file fallback & cache quotas

For standalone CLI testing outside Antigravity:

```bash
export AGENT_VAULT_ENV_FILE=/path/to/your/agent_vault.env
export AGENT_VAULT_APP_DATA_DIR=~/.cache/agent-vault-app
export AGENT_VAULT_MEDIA_CACHE_MAX_BYTES=268435456   # 256 MiB default
export AGENT_VAULT_THUMB_CACHE_MAX_BYTES=33554432    # 32 MiB default
export AGENT_VAULT_MAX_VIDEO_THUMB_BYTES=4194304     # 4 MiB auto-thumb cap
python3 addons/antigravity/agent-vault/mcp_server/server.py
```

---

## Rebuilding & Testing

```bash
# Build self-contained UI bundle
cd addons/antigravity/agent-vault/ui
npm ci
npm run build

# Run JS unit tests (XSS escaping, safeMediaSrc, BoundedMap LRU)
node --test test/*.test.mjs

# Run Python addon unit tests (from repo root)
cd ../../../..
uv run pytest tests/test_addon.py -q
```

For fast UI iteration without restarting the host, set `AGENT_VAULT_APP_HTML=/absolute/path/to/agent-vault.html`.

---

## Plugin Layout

```text
addons/antigravity/agent-vault/
├── plugin.json                # Marketplace manifest (v0.2.4)
├── mcp_config.json            # Stdio MCP server + user-facing variables
├── README.md                  # This guide
├── assets/
│   └── logo.svg               # Square plugin icon (dark/light legible)
├── mcp_server/
│   ├── cache.py               # Bounded LRUTTLCache, disk quota eviction, 0o700/0o600 helpers
│   ├── media_server.py        # Hardened loopback server with per-file HMAC URLs & Range 206
│   ├── taxonomy.py            # Kind classification & active-content rules (parity w/ server)
│   ├── thumbnails.py          # Cached JPEG thumbnails & audio preview transcoding
│   ├── vault_client.py        # Persistent keep-alive Streamable HTTP MCP client + DELETE /mcp
│   └── server.py              # Token-Zero MCP App server + persistent ThreadPoolExecutors
└── ui/
    ├── package.json           # v0.2.4 + test script
    ├── build.mjs              # esbuild single-file bundler
    ├── src/
    │   ├── template.html
    │   ├── styles.css
    │   ├── utils.js           # Pure helpers, escapeHtml/escapeAttr, safeMediaSrc, BoundedMap
    │   ├── state.js           # Shared state, bounded caches, safe async runner
    │   ├── memoryView.js      # Memory list (paginated), reader, cross-links
    │   ├── assetsView.js      # Asset grid (paginated), lazy thumbs, safe previews
    │   ├── constellation3d.js # Canvas 2D 3D semantic graph (pauses when tab hidden)
    │   └── app.js             # Entrypoint, tabs, refresh, MCP Apps SDK wiring
    ├── test/
    │   └── utils.test.mjs     # node:test unit suite
    └── dist/
        └── agent-vault.html   # Prebuilt self-contained UI bundle
```

## Tools Exposed

| Tool | Visibility | Purpose |
|---|---|---|
| `agent_vault_open` | Model + App | Opens Agent Vault (optional `tab`, `collection`, `query`, `uid`) |
| `agent_vault_bootstrap` | App-only | Clears caches and loads initial paginated lists + derived overview counts |
| `agent_vault_memory_list` | App-only | Paginated memory listing & hybrid search (`limit`, `offset`, `scope`, `tag`, history, privacy) |
| `agent_vault_memory_get` | App-only | Fetches full memory, version chain, tags, linked assets, parallel temporal neighbors & semantic links |
| `agent_vault_memory_graph` | App-only | Single-query `memory_graph` (with `ToolNotFoundError`-only fallback to `memory_related` fan-out) |
| `agent_vault_asset_list` | App-only | Paginated asset listing & search (`limit`, `offset`, dynamic collections, kinds, tags) |
| `agent_vault_asset_get` | App-only | Fetches full asset metadata, kind, tags, linked memories, and media descriptors |
| `agent_vault_asset_thumbs` | App-only | Returns cached JPEG thumbnail data URIs (skips oversized remote videos) |
| `agent_vault_asset_media` | App-only | Returns image/audio data URI, per-file signed Range streaming URL, or forced-attachment download URL |
| `agent_vault_asset_preview_text` | App-only | Downloads a code/text document to cache and returns a safe truncated UTF-8 text preview |

## License

MIT — same license as `agent-vault-mcp`.
