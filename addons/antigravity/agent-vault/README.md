# Agent Vault — Antigravity MCP App Addon

A **client-agnostic MCP App** plugin for [Antigravity](https://antigravity.google) that connects to any self-hosted [`agent-vault-mcp`](https://github.com/Twinber/agent-vault-mcp) server (remote HTTPS or local HTTP).

It renders directly inside the IDE (side pane, global sidebar view, or inline) with a **Token-Zero** design: only `agent_vault_open` is exposed to the model, while all 8 browsing, search, graph, and media tools are `app`-only (`_meta.ui.visibility = ["app"]`).

## Features

- **Episodic Memory** — hybrid search (`⚡ Hybrid`, `✨ Semantic`, `🔎 Exact`), scope filter, discreet mode (`🔒 Discreet` to hide private scopes), temporal navigation (`memory_around`), and clickable semantic links (`memory_related`).
- **3D Semantic Constellation** — interactive force-directed 3D graph rendered on pure Canvas 2D (no WebGL/Three.js dependencies) with orbit rotation, pan, zoom, scope legend filtering, and neighbor jumping.
- **Multimedia Asset Vault** — dynamic collections discovered from your server, discreet blur toggle for private assets, lazy batched thumbnails, high-res image viewer, inline audio playback, and loopback HTTP `Range (206)` streaming for video.
- **Zero local DB coupling** — talks exclusively to your Agent Vault MCP server over Streamable HTTP using Python 3 stdlib only.

---

## Requirements

- **Python 3.10+** (stdlib only for MCP transport; optional `Pillow` for resized image thumbnails and `ffmpeg` for video frame thumbnails / audio transcoding)
- A running **Agent Vault MCP** server (`v0.3.0+`) with an `AGENT_VAULT_TOKEN`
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
| `agent_vault_memory_list` | App-only | Lists and hybrid-searches memories with scope/privacy filters |
| `agent_vault_memory_get` | App-only | Fetches full memory, temporal neighbors, and semantic links |
| `agent_vault_memory_graph` | App-only | Builds nodes & kNN edges for the 3D Constellation view |
| `agent_vault_asset_list` | App-only | Lists and searches assets across dynamic collections |
| `agent_vault_asset_get` | App-only | Fetches full asset metadata and media descriptors |
| `agent_vault_asset_thumbs` | App-only | Returns cached JPEG thumbnail data URIs (batched) |
| `agent_vault_asset_media` | App-only | Returns high-res image/audio data URI or HTTP Range video URL |

## License

MIT — same license as `agent-vault-mcp`.
