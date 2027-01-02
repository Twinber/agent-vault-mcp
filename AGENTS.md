# AGENTS.md — Repository Rules for Agent Vault MCP

These rules apply to every AI or human contributor working inside `agent-vault-mcp`.

## 1. Language & Style

- Write all code, comments, commit messages, docs, changelogs, and `plan/` documents in clear, idiomatic **English**.
- Keep changes minimal, focused, and well-factored. Match existing repository conventions (Python 3.11+, type annotations, dataclasses, `pytest`).

## 2. Planning & Change Control

- **Plan before implementing:** Do not modify production source code for a new feature or milestone until its scope is documented in `plan/` and explicitly approved by the maintainer.
- **Track every change in `CHANGELOG.md`:** Update `[Unreleased]` using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`) in the same turn/PR as any notable change.
- **Release & Documentation Sync (Mandatory):** In the same commit as any version bump or milestone close, ALWAYS update `pyproject.toml`, `src/agent_vault_mcp/__init__.py`, `uv.lock`, `CHANGELOG.md` (`## [X.Y.Z]`), `README.md` (including `(vX.Y.Z)`, tools, CLI, HTTP routes, and env vars), `.env.example`, `plan/ROADMAP.md` (the `> **Status:**` header and `*(Shipped)*` / `*(Next)*` markers), and all deployment manifests (`deploy/k8s/**`, `deploy/k3s/deployment.yaml`, `docker-compose.yml`, `deploy/compose/docker-compose.yml`, and `.github/workflows/deploy.yml`). Never leave docs or roadmap status for the maintainer to request manually.
- **Do not touch remote infrastructure or deploy without approval:** Validate everything locally first. Never run remote VPS/Kubernetes commands or release tags unless explicitly asked.

## 3. Agnostic Open-Source Standard

- **Zero personal references:** Never commit personal agent names, user nicknames, private emails, private server hostnames, local home paths (e.g. `/home/<user>/...`), or hardcoded tokens anywhere in code, tests, docs, or addons.
- Every addon must be standalone and configurable through in-app connection profiles (`${PLUGIN_DATA}/profiles.json`) without hardcoded server URLs or tokens.

## 4. Architecture & Data Model Invariants

- **Dual-backend parity:** Any schema or behavioral change affecting memories, assets, search, or relations must be implemented consistently in both:
  - SQLite (`src/agent_vault_mcp/memory_store.py`, `asset_store.py`)
  - PostgreSQL + `pgvector` (`src/agent_vault_mcp/pg_memory_store.py`, `pg_asset_store.py`)
- **Unified `assets` model:** Images, video, audio, documents, source code, Markdown, JSON, and archives belong in `assets`. Do not introduce parallel attachment subsystems. Classify assets solely by `kind`, shared per-user `tags`, and unified `visibility` (no legacy `collection` concept).
- **Cross-backend relation keys:** Link memories and assets explicitly by stable `uid` (`memory_uid`, `asset_uid`), never by integer row IDs across separate SQLite databases. Standalone assets must **not** create synthetic `scope="asset"` origin memories.
- **Single privacy model (`visibility`):** Every memory and asset uses `visibility` (`private` | `shared` | `public`). Real tenant isolation belongs in `owner_id` / explicit UID-keyed `resource_grant` (`read` | `write`) sharing.
- **Non-blocking writes & graceful degradation:** Commit memory/asset rows before calling embedding providers. Search must fall back cleanly to lexical mode with a `"degraded"` notice if embeddings fail.
- **No silent overwrites of memory history:** Use immutable supersede chains (`status`, `supersedes_uid`, `superseded_by_uid`) rather than destructive updates.
- **Per-user controlled taxonomy:** Keep `user_scope` (`name`, `description`) and `user_tag` (`tag`, `description`) strictly enforced per `owner_id`, normalized server-side (kebab-case, deduplicated, capped by `AGENT_VAULT_MAX_TAGS`), and shared across `memory` and `assets`. Agents must obtain explicit human confirmation before calling `vault_scope_manage` or `vault_tag_manage`.
- **No hardcoded deployment targets:** CI/CD workflows (`.github/workflows/*.yml`) must be fully variable- and secret-driven (GitHub Variables/Secrets), use `${{ github.repository }}` for container images, run pre-deploy backups when `DEPLOY_BACKUP_BEFORE_ROLLOUT` is enabled, and stay disabled by default unless `DEPLOY_ENABLED == "true"` so forks never fail.
- **Safe asset serving & upload bounds:** Always enforce configurable upload size caps on `POST /assets/upload` and `asset_upload`, and bound non-upload request bodies in `parse_request_params` (HTTP `413`). Serve signed downloads with `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and force `Content-Disposition: attachment` for active/non-allowlisted types (`.html`, `.htm`, `.svg`, `.svgz`, `.pdf`, `.js`, `.xml`).
- **Keep scope tight:** Agent-to-agent messaging / mailboxes do not belong in this repository.

## 5. Addons & Antigravity Marketplace Compliance

- Antigravity addons live under `addons/antigravity/<plugin-name>/` with their own `README.md`.
- `plugin.json` must only contain loader-recognized top-level fields (`name`, `displayName`, `version`, `description`, `logo`, `suggestedPrompts`, `author`, `homepage`, `repository`, `disabled`).
- `mcp_config.json` sits at the plugin root and uses `--data-dir=${PLUGIN_DATA}` with **zero** required `variables` (connections are managed in-app via `profiles.json`).
- **All-in-One plugin tool visibility:** Expose `agent_vault_open` plus the 25 agent tools (26 model-visible tools total, each accepting optional `profile` routing). Mark all viewer-internal browsing, thumbnail, media, profile-management, and Taxonomy Manager UI tools (20 tools) with `_meta.ui.visibility = ["app"]`.
- Commit the prebuilt single-file UI bundle (`ui/dist/*.html`) while ignoring `node_modules/`.
- Always rebuild `ui/dist/` and run JSON-RPC stdio smoke tests after editing any addon UI or server file.

## 6. Verification Checklist (Before Finishing Work)

- Run lint, typing, and tests: `uv run ruff check src tests addons/antigravity/agent-vault/mcp_server addons/antigravity/package_addon.py`, `uv run mypy src`, and `uv run pytest -v` (noting clearly if PostgreSQL-gated tests were skipped).
- Compile-check modified Python modules (`python3 -m py_compile ...`) and run `gitleaks` when adding credentials/test fixtures.
- For addon changes: run `npm run build` in `addons/antigravity/agent-vault/ui`, validate `plugin.json` and `mcp_config.json`, verify zero personal references, and run a stdio JSON-RPC smoke test.
- Verify version, `CHANGELOG.md`, `README.md`, `.env.example`, `plan/ROADMAP.md`, and deployment manifests are all in sync (enforced automatically by CI).
- Never commit secrets, `.env` files, local `.db` files, or `node_modules/`.
