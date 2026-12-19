# Agent Vault — Antigravity MCP App Addon

A **client-agnostic MCP App** plugin for [Antigravity](https://antigravity.google) that connects to any self-hosted [`agent-vault-mcp`](https://github.com/Twinber/agent-vault-mcp) server (remote HTTPS or local HTTP).

It renders directly inside the IDE (side pane, global sidebar view, or inline) with a **Token-Zero** design: only `agent_vault_open` is exposed to the model, while all 9 browsing, search, graph, media, and safe text-preview tools are `app`-only (`_meta.ui.visibility = ["app"]`).

## Features

- **Episodic Memory** — hybrid search (`⚡ Hybrid`, `✨ Semantic`, `🔎 Exact`), scope filter, canonical **tag chips** (with cross-filtering to Assets), opt-in **Include history** toggle for superseded memories, **version chain banner** with previous/newer jump buttons, discreet mode (`🔒 Discreet`), temporal navigation (`memory_around`), clickable semantic links (`memory_related`), and **linked assets** with role badges (`origin` / `attachment` / `reference`) that jump directly to the Assets tab.
- **3D Semantic Constellation** — interactive force-directed 3D graph rendered on pure Canvas 2D (no WebGL/Three.js dependencies) with orbit rotation, pan, zoom, scope legend filtering, and neighbor jumping.
- **Unified Asset Vault** — dynamic collections, **kind filters** (`image`, `video`, `audio`, `document`, `code`, `archive`, `other`), shared tag cross-filtering to Memory, discreet blur toggle for private assets, lazy batched thumbnails for visual media, high-res image viewer, inline audio playback, loopback HTTP `Range (206)` streaming for video, **safe escaped `<pre><code>` text preview** for code/documents (active HTML/SVG/JS/XML content is never executed raw), safe metadata + forced-attachment download cards for binary documents/archives, and **linked memories** that jump directly to the Memory tab.
- **Backward compatible** — works seamlessly with `agent-vault-mcp` `v0.4.0+` and degrades gracefully on `v0.3.0` servers (missing `kind`, `status`, `tags`, `top_tags`, `assets`, or `memories` fields are handled cleanly).
- **Zero local DB coupling** — talks exclusively to your Agent Vault MCP server over Streamable HTTP using Python 3 stdlib only.

---

## Requirements

- **Python 3.10+** (stdlib only for MCP transport; optional `Pillow` for resized image thumbnails and `ffmpeg` for video frame thumbnails / audio transcoding)
- A running **Agent Vault MCP** server (`v0.3.0+`; `v0.4.0+` recommended for tags, version chains, unified asset kinds, and memory ↔ asset links) with an `AGENT_VAULT_TOKEN`
- **Node.js 18+** (only required if you rebuild `ui/dist/agent-vault.html` from source; the compiled bundle is already committed)

---

## Installation

### Option A — Antigravity Marketplace (Recommended)

This plugin ships with a Marketplace-ready manifest (`plugin.json`, `mcp_config.json`, `assets/logo.svg`, and prebuilt `ui/dist/agent-vault.html`).

Once published to the Antigravity Agent Marketplace:
1. Search for **Agent Vault** and click **Install**.
2. Because `mcp_config.json` declares `variables`, the plugin starts **disabled** until configured. Open its plugin page and fill in:
   - **`AGENT_VAULT_URL`** — Base URL of your Agent Vault MCP server (e.g. `https://mcp.example.com` or `http://127.0.0.1:8765`).
   - **`AGENT_VAULT_TOKEN`** — Your server's Bearer API token.
3. Enable the plugin. **Agent Vault** will appear in the side pane `+` menu and in the sidebar.

### Option B — Local Install (from this repository)

Copy (or symlink) the plugin directory into Antigravity's plugins folder:

```bash
ln -s /path/to/agent-vault-mcp/addons/antigravity/agent-vault \
  ~/.gemini/config/plugins/agent-vault
```

Then open **Customizations → Plugins → Agent Vault**, enter `AGENT_VAULT_URL` and `AGENT_VAULT_TOKEN`, and toggle it **On**.

*(On Windows, copy the folder to `%USERPROFILE%\.gemini\config\plugins\agent-vault`.)*

### Optional: `.env` file fallback (development)

For standalone CLI testing outside Antigravity, you can also pass:

```bash
export AGENT_VAULT_ENV_FILE=/path/to/your/agent_vault.env
export AGENT_VAULT_APP_DATA_DIR=~/.cache/agent-vault-app
python3 addons/antigravity/agent-vault/mcp_server/server.py
```

---

## Rebuilding the UI Bundle

The self-contained HTML bundle lives at `ui/dist/agent-vault.html`. To rebuild it after editing `ui/src/*`:

```bash
cd addons/antigravity/agent-vault/ui
npm install
npm run build
```

For fast UI iteration without restarting the host, set `AGENT_VAULT_APP_HTML=/absolute/path/to/agent-vault.html`.

---

## Plugin Layout

```text
addons/antigravity/agent-vault/
├── plugin.json                # Marketplace manifest (strict schema)
├── mcp_config.json            # Stdio MCP server + user-facing variables
├── README.md                  # This guide
├── assets/
│   └── logo.svg               # Square plugin icon (dark/light legible)
├── mcp_server/
│   ├── vault_client.py        # Autonomous Streamable HTTP MCP client (stdlib)
│   └── server.py              # Token-Zero MCP App server + LocalMediaServer
└── ui/
    ├── package.json
    ├── build.mjs              # esbuild single-file bundler
    ├── src/
    │   ├── template.html
    │   ├── styles.css
    │   └── app.js
    └── dist/
        └── agent-vault.html   # Prebuilt self-contained UI bundle
```

## Tools Exposed

| Tool | Visibility | Purpose |
|---|---|---|
| `agent_vault_open` | Model + App | Opens Agent Vault (optional `tab`, `collection`, `query`, `uid`) |
| `agent_vault_bootstrap` | App-only | Loads overview counts, media server token, and initial data |
| `agent_vault_memory_list` | App-only | Lists and hybrid-searches memories with scope, tag, history, and privacy filters |
| `agent_vault_memory_get` | App-only | Fetches full memory, version chain, tags, linked assets, temporal neighbors, and semantic links |
| `agent_vault_memory_graph` | App-only | Builds nodes & kNN edges for the 3D Constellation view |
| `agent_vault_asset_list` | App-only | Lists and searches unified assets across dynamic collections, kinds, and tags |
| `agent_vault_asset_get` | App-only | Fetches full asset metadata, kind, tags, linked memories, and media descriptors |
| `agent_vault_asset_thumbs` | App-only | Returns cached JPEG thumbnail data URIs for visual media (batched) |
| `agent_vault_asset_media` | App-only | Returns high-res image/audio data URI, Range streaming URL for video, or safe attachment download URL |
| `agent_vault_asset_preview_text` | App-only | Downloads a code/text document to cache and returns a safe truncated UTF-8 text preview |

## License

MIT — same license as `agent-vault-mcp`.
