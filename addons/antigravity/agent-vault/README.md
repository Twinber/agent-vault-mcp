# Agent Vault — Antigravity All-in-One Plugin (`v0.4.4`)

A **client-agnostic Antigravity plugin** for [Antigravity](https://antigravity.google) that connects to any self-hosted [`agent-vault-mcp`](https://github.com/Twinber/agent-vault-mcp) server (remote HTTPS or local HTTP).

It bundles everything in a single installable unit:
- **Interactive MCP App Viewer** inside the IDE (episodic memory, 3D semantic constellation, unified asset gallery, and visual **Taxonomy Manager** modal for scopes and tags).
- **26 model-visible agent tools** (`agent_vault_open` + full memory, taxonomy, grant, and asset toolset routed through the active profile — or a specific saved profile via the optional `profile` parameter — including local-file `asset_upload(file_path=...)` and SHA-256 verified `asset_download(...)`) plus **20 app-only UI tools** (`_meta.ui.visibility = ["app"]`).
- **Official `skills/agent-vault/SKILL.md` skill** teaching agents token-efficient reading, strict per-user scopes & tags (with mandatory human confirmation before mutating), visibility privacy rules, and explicit N:M asset linking.

## Features

- **Concurrency, Hygiene & UI Tests (`v0.4.4`)** — adds cross-process advisory file locking (`fcntl.flock` / `msvcrt.locking` on `.profiles.lock`) around `profiles.json` read-modify-write operations, prunes 24 dead legacy CSS selectors (trimming the bundle to `645.6 KiB`), and expands `node:test` coverage across `state.js`, `profilesView.js`, `taxonomyView.js`, `memoryView.js`, and `assetsView.js` (21 tests total).
- **Security & Reliability Hardening (`v0.4.3`)** — validates same-origin `http`/`https` `verification_uri*` and blocks cross-origin redirects during Device Flow, isolates per-profile client invalidation with generation counters (`_PROFILE_GENS`), rotates `LocalMediaServer` HMAC secrets on profile switch/delete (with relative-path signed tokens, `no-store`, timeouts, and cache cleanup), fixes `asset_upload` contract and SSE framing, supports `audio/x-wav` playback on Linux, verifies SHA-256 on downloads before replace, protects inline markdown code spans, restricts external links to `http:`/`https:`, and adds `fullMediaCache` TTL plus `Escape`/connect-CTA fixes.
- **Optional Per-Call `profile` Routing (`v0.4.2`)** — all 25 agent tools accept an optional `profile` parameter (saved profile label, case-insensitive, or exact ID) to route a call to a specific vault without switching the viewer's active profile. Unknown or ambiguous profiles fail closed. Omitting `profile` keeps using the active profile.
- **In-App Multi-Profile Vault Switcher (`v0.3.0+`)** — zero required plugin settings or `.env` files! Manage and switch between multiple Agent Vault servers or accounts directly from the viewer header dropdown:
  - **Browser Sign-In (RFC 8628 Device Flow)** with optional RFC 7591 client registration and automatic `refresh_token` rotation on `HTTP 401`.
  - **One-Time Pairing Code** (`POST /auth/pair`).
  - **Bearer API Token** (validated via `memory_index` before saving).
  - Stored atomically in `${PLUGIN_DATA}/profiles.json` (`0o600`), tokens never sent to the UI iframe, and disk caches strictly partitioned per profile (`media/<profile_id>/`, `thumbs/<profile_id>/`).
- **Visual Taxonomy Manager (`v0.4.0`)** — manage per-user strict scopes (`create`, `update`, `merge`, `delete`) and shared tags (with combined memory + asset counts) directly from the header **🏷️** button. Degrades gracefully on older servers that do not expose `vault_scopes`/`vault_tags`.
- **Unified `visibility` Privacy Model (`v0.4.0+`)** — removed legacy `is_private` / `exclude_private` flags and asset `collection` labels (`v0.4.1`); `visibility` (`private` | `shared` | `public`) is the sole privacy gate and assets are organized by `kind` and shared `tags`.
- **Episodic Memory** — hybrid search (`⚡ Hybrid`, `✨ Semantic`, `🔎 Exact`), scope filter, canonical **tag chips** (with cross-filtering to Assets), opt-in **Include history** toggle for superseded memories, **version chain banner** with previous/newer jump buttons, temporal navigation (`memory_around`), clickable semantic links (`memory_related`), **incremental pagination** (`50` items/page + **Load more**), and **linked assets** with role badges (`origin` / `attachment` / `reference`) that jump directly to the Assets tab.
- **3D Semantic Constellation** — powered by the server-side single-query `memory_graph` tool (`agent-vault-mcp >= v0.6.1`, with graceful `ToolNotFoundError`-only fallback to `memory_index` + `memory_related` for older servers). Interactive force-directed 3D graph rendered on pure Canvas 2D with orbit rotation, pan, zoom, scope legend filtering, neighbor jumping, and automatic `requestAnimationFrame` pause when `document.hidden` is true.
- **Unified Asset Vault (`v0.4.1`)** — **kind filters** (`image`, `video`, `audio`, `document`, `code`, `archive`, `other` — including `.svg` classified as `image` in parity with server `taxonomy.py`, while still treated as an active file type), clickable shared **tag ribbon** (with cross-filtering to Memory), **incremental pagination** (`50` items/page + **Load more**), lazy batched thumbnails for visual media (never auto-downloading oversized multi-MB videos for grid thumbnails), high-res image viewer, inline audio playback, loopback HTTP `Range (206)` streaming for video, **safe escaped `<pre><code>` text preview** for code/documents, and **linked memories** that jump directly to the Memory tab.
- **Windows Compatibility (`v0.2.4`)**:
  - Reconfigures `stdin`/`stdout`/`stderr` to UTF-8 and serializes JSON-RPC responses with `ensure_ascii=True` so `cp1252` consoles never fail when serving Unicode UI assets (`ui://agent-vault/app.html`).
  - Guards `os.fchmod()` behind a POSIX availability helper (`chmod_private_fd()`) in `cache.py` and `vault_client.py` so cache writes and signed downloads work on Windows.
- **Security Hardening (`v0.2.3`)**:
  - **No master `media_token`** exposed in `agent_vault_open` / `structuredContent` — `LocalMediaServer` issues short-TTL **per-file HMAC-SHA256 signed URLs**.
  - **Strict inline MIME allowlist** on `LocalMediaServer` (raster images verified by magic bytes, audio, video, and plain text); `.svg`, `.svgz`, `.pdf`, HTML, XML, XSL, JS, and unknown types are forced to `Content-Disposition: attachment` + `application/octet-stream`.
  - `Content-Security-Policy: default-src 'none'; sandbox`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, **no** `Access-Control-Allow-Origin: *`, and **no** `Cross-Origin-Resource-Policy: cross-origin`.
  - Strict hex sanitization + `is_relative_to()` containment before touching `MEDIA_CACHE_DIR` (`0o700` dirs, `0o600` files).
  - `VaultMCPClient.download_signed()` enforces `http`/`https` scheme, exact same-origin check against the connected profile's base URL, blocks cross-origin redirects, uses atomic `NamedTemporaryFile` + per-`media_id` lock, reuses persistent keep-alive HTTP connections, and sends `DELETE /mcp` cleanly on shutdown.
  - Bounded LRU+TTL in-memory caches, disk quota LRU eviction, and bounded JS `BoundedMap` caches (all cleared on Refresh).
- **Backward compatible** — works seamlessly with `agent-vault-mcp` `v0.6.x` (including single-query `memory_graph`, OAuth 2.1 / device tokens, and static Bearer tokens) and degrades gracefully on `v0.3.0+` servers.
- **Zero local DB coupling** — talks exclusively to your Agent Vault MCP server over Streamable HTTP using Python 3 stdlib only.

---

## Requirements

- **Python 3.10+** (stdlib only for MCP transport; optional `Pillow` for resized image thumbnails and `ffmpeg` for video frame thumbnails / audio transcoding)
- A running **Agent Vault MCP** server (`v0.3.0+`; `v0.6.2+` recommended for single-query `memory_graph`, multi-user OAuth/device tokens, and hardened signed downloads)
- **Node.js 18+** (only required to run JS unit tests or rebuild `ui/dist/agent-vault.html`; the compiled bundle is already committed)

---

## Authentication & Connection Management

No `AGENT_VAULT_URL` or `AGENT_VAULT_TOKEN` plugin variables are required. Open **Agent Vault** inside Antigravity and click **Connect a Vault** (or use the profile dropdown in the top bar) to add any number of servers or accounts via:
- **Browser Sign-In (OAuth 2.1 Device Flow)** — works with Google OIDC or local scrypt passwords (`agent-vault-mcp >= v0.5.0`).
- **One-time pairing code** (`agent-vault token pair --principal <slug> --label <label>`).
- **Bearer API token** (`agent-vault token create` or static server token).

---

## Installation

### Option A — Antigravity Marketplace (Recommended)

This plugin ships with a Marketplace-ready manifest (`plugin.json`, `mcp_config.json`, `assets/logo.svg`, and prebuilt `ui/dist/agent-vault.html`).

Once published to the Antigravity Agent Marketplace:
1. Search for **Agent Vault** and click **Install**.
2. Open **Agent Vault** from the side pane `+` menu or sidebar and click **Connect a Vault**.

### Option B — Download `.zip` from GitHub Releases (Recommended Today)

Each addon release (`addon-v*`) and server release (`v*`) attaches a prebuilt, deterministic `agent-vault-antigravity-v<version>.zip` archive (plus `.sha256` checksum) with no Git clone or Node.js required:

1. Download `agent-vault-antigravity-v0.4.4.zip` (and optional `.sha256`) from [GitHub Releases](https://github.com/Twinber/agent-vault-mcp/releases).
2. If upgrading from an older version, uninstall the previous **Agent Vault** plugin in Antigravity (or run `agy plugin uninstall agent-vault`).
3. Extract and install:
   - **With `agy` CLI:**
     ```bash
     unzip agent-vault-antigravity-v0.4.4.zip
     agy plugin install ./agent-vault
     ```
   - **Without CLI:** extract the `agent-vault/` folder directly into `~/.gemini/config/plugins/` (Linux/macOS) or `%USERPROFILE%\.gemini\config\plugins\` (Windows) and restart Antigravity.
4. Open **Agent Vault** inside Antigravity → **Connect a Vault** → **Browser Sign-In**.

### Option C — Local Install (from this repository)

```bash
agy plugin validate /path/to/agent-vault-mcp/addons/antigravity/agent-vault --strict
agy plugin install /path/to/agent-vault-mcp/addons/antigravity/agent-vault
```

Then open **Agent Vault** inside Antigravity and connect your vault(s) directly from the UI.

### Optional: Cache quotas & standalone CLI testing

```bash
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
├── plugin.json                # Marketplace manifest (v0.4.4)
├── mcp_config.json            # Stdio MCP server (zero required env variables)
├── README.md                  # This guide
├── assets/
│   └── logo.svg               # Square plugin icon (dark/light legible)
├── skills/
│   └── agent-vault/
│       └── SKILL.md           # Official agent skill bundled with the plugin
├── mcp_server/
│   ├── cache.py               # Bounded LRUTTLCache, disk quota eviction, 0o700/0o600 helpers
│   ├── media_server.py        # Hardened loopback server with per-file HMAC URLs & Range 206
│   ├── profiles.py            # Multi-profile store (${PLUGIN_DATA}/profiles.json), Device Flow & pairing
│   ├── taxonomy.py            # Kind classification & active-content rules (parity w/ server)
│   ├── thumbnails.py          # Cached JPEG thumbnails & audio preview transcoding
│   ├── vault_client.py        # Persistent keep-alive Streamable HTTP MCP + multipart upload client
│   └── server.py              # All-in-one MCP server (26 model-visible + 20 app-only tools)
└── ui/
    ├── package.json           # v0.4.4 + test script
    ├── build.mjs              # esbuild single-file bundler
    ├── src/
    │   ├── template.html
    │   ├── styles.css
    │   ├── utils.js           # Pure helpers, escapeHtml/escapeAttr, safeMediaSrc, BoundedMap
    │   ├── state.js           # Shared state, bounded caches, safe async runner
    │   ├── profilesView.js    # Header profile switcher, onboarding screen & connections modal
    │   ├── taxonomyView.js    # Visual Taxonomy Manager modal (per-user scopes & tags)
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
| `agent_vault_open` | Model + App | Opens Agent Vault (optional `tab`, `query`, `uid`) |
| `memory_*` (11 tools) | Model + App | Proxied memory tools (`index`, `digest`, `search`, `get`, `around`, `related`, `graph`, `append`, `supersede`, `link_asset`, `unlink_asset`) |
| `vault_scopes`, `vault_scope_manage`, `vault_tags`, `vault_tag_manage` | Model + App | Per-user taxonomy lookup & human-confirmation-gated management |
| `resource_grant`, `resource_revoke`, `resource_grants` | Model + App | Owner/admin explicit principal sharing grants |
| `asset_list`, `asset_search`, `asset_get`, `asset_signed_url`, `asset_register` | Model + App | Proxied asset listing, search, metadata, signing, and registration |
| `asset_upload` | Model + App | Local `file_path` multipart upload + `asset_register`, or inline text/base64 MCP upload |
| `asset_download` | Model + App | Downloads asset locally with SHA-256 verification and `public_only` enforcement |
| `agent_vault_bootstrap` | App-only | Clears caches and loads initial paginated lists + derived overview counts |
| `agent_vault_memory_list` | App-only | Paginated memory listing & hybrid search (`limit`, `offset`, `scope`, `tag`, history) |
| `agent_vault_memory_get` | App-only | Fetches full memory, version chain, tags, linked assets, parallel temporal neighbors & semantic links |
| `agent_vault_memory_graph` | App-only | Single-query `memory_graph` (with `ToolNotFoundError`-only fallback to `memory_related` fan-out) |
| `agent_vault_asset_list` | App-only | Paginated asset listing & search (`limit`, `offset`, `kind`, `tag`, `query`) |
| `agent_vault_asset_get` | App-only | Fetches full asset metadata, kind, tags, linked memories, and media descriptors |
| `agent_vault_asset_thumbs` | App-only | Returns cached JPEG thumbnail data URIs (skips oversized remote videos) |
| `agent_vault_asset_media` | App-only | Returns image/audio data URI, per-file signed Range streaming URL, or forced-attachment download URL |
| `agent_vault_asset_preview_text` | App-only | Downloads a code/text document to cache and returns a safe truncated UTF-8 text preview |
| `agent_vault_profile_*` (8 tools) | App-only | Multi-profile management: list, switch, rename, delete, add Bearer token, redeem pairing code, start/poll OAuth Device Flow |
| `agent_vault_taxonomy_list`, `agent_vault_scope_manage`, `agent_vault_tag_manage` | App-only | Powers the visual Taxonomy Manager modal |

## License

MIT — same license as `agent-vault-mcp`.
