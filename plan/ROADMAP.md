# Agent Vault MCP — Product & Engineering Roadmap

This document captures the agreed scope, data-model decisions, and phased release plan for **Agent Vault MCP** (`v0.4.0` onward). It serves as the single source of truth before implementation begins.

> **Status:** `v0.4.0` through `v0.6.6` (and Antigravity plugin `v0.4.3`) are **shipped and deployed**; **`v0.6.7`** (structural refactor) is the next milestone, followed by `v0.7.0`.  
> **Rule:** Never break existing contracts unexpectedly; update `CHANGELOG.md` under `[Unreleased]` with every shipped change.

---

## Core Architectural Principles

1. **Client-agnostic & open-source first:** Zero hardcoded agent names, personal personas, or host-specific paths anywhere in the server, CLI, or addons.
2. **Unified `assets` model:** Images, video, audio, documents, source code, Markdown, JSON, archives, and agent packages all live in `assets`, classified by `kind`, shared per-user `tags`, and unified `visibility` (no legacy `collection`).
3. **Explicit N:M memory-asset links:** Assets remain first-class entities (independently listable, searchable, and deliverable) linked explicitly to memories via `memory_asset` without creating synthetic `scope="asset"` origin memories.
4. **Unified `visibility` privacy model:** Every memory and asset uses `visibility` (`private` | `shared` | `public`). Multi-tenant isolation relies on `owner_id` and UID-keyed `resource_grant` (`read` | `write`) sharing.
5. **Dual-backend parity:** Features must work identically on **PostgreSQL + `pgvector`** and **SQLite WAL + FTS5 + `memory_vec`**.
6. **Non-blocking & resilient:** Writes commit before embedding generation; search degrades gracefully to lexical mode if embeddings are unavailable.
7. **Per-user controlled taxonomy:** Each owner maintains strictly enforced `user_scope` and normalized kebab-case `user_tag` tables shared across `memory` and `assets`, with mandatory human confirmation before agent mutations.

---

## Phased Roadmap

### `v0.4.0` — Living Memories, Unified Assets & Memory↔Asset Links *(Shipped)*

**Goal:** Eliminate the two biggest daily friction points — append-only stale memories and unattached/text-only file payloads — while keeping the architecture clean and general-purpose.

#### 1. Memory Versioning (`memory_update` / `memory_supersede`)
- Add lifecycle columns to `memory` (SQLite & PostgreSQL):
  - `status` (`'active'` | `'superseded'`, default `'active'`)
  - `supersedes_uid` (`TEXT`, nullable)
  - `superseded_by_uid` (`TEXT`, nullable)
- New MCP tool `memory_supersede(target_uid, title?, body?, scope?, ts?, attach_asset_uids?, detach_asset_uids?, replace_assets?)`:
  - Inserts a new `active` memory pointing to `supersedes_uid = target_uid`.
  - Marks the previous memory `status = 'superseded'` and sets `superseded_by_uid = new_uid`.
  - **Asset inheritance:** by default inherits all `memory_asset` links from the superseded memory, optionally adding/removing or replacing them in the same operation.
  - Preserves audit history while keeping `memory_index`, `memory_digest`, `memory_search`, and semantic graph weaving focused on `active` entries by default (`include_superseded: bool = False` opt-in for history views).
  - Non-blocking embedding & auto-weaving for the new version.
- Optionally alias or expose `memory_update` backed by the same immutable supersede chain so history is never silently overwritten.

#### 2. Unified `assets` (Multimedia + Documents + Code + Archives)
- Classify every cataloged file with a normalized `kind` field derived from `mime_type` / extension:
  - `image`, `video`, `audio`, `document`, `code`, `archive`, `other`
- Keep `collection`, `tags`, `asset_media`, and expiring HMAC signed URLs unchanged.
- Allow filtering `asset_list` and `asset_search` by `kind`.
- **Fix `asset_list` pagination & metadata consistency:**
  - Return `total` alongside `count`, `limit`, `offset`, and `entries` (matching `memory_index` conventions).
  - Raise or clearly document the page cap and avoid silent truncation.

#### 3. N:M Memory ↔ Asset Linking (`memory_asset`)
- Cross-backend relation table keyed by stable UIDs (avoids cross-DB FK issues in SQLite where `memory.db` and `assets.db` are separate files):
  ```sql
  CREATE TABLE IF NOT EXISTS memory_asset (
      memory_uid  TEXT NOT NULL,
      asset_uid   TEXT NOT NULL,
      role        TEXT NOT NULL DEFAULT 'attachment', -- 'origin' | 'attachment' | 'reference'
      created_at  TEXT NOT NULL,
      PRIMARY KEY (memory_uid, asset_uid)
  );
  CREATE INDEX IF NOT EXISTS idx_memory_asset_asset ON memory_asset(asset_uid);
  ```
- **Origin-memory guarantee:**
  - An asset may be uploaded/registered standalone (without `memory_uid`). When omitted, the server **automatically creates a lightweight origin memory** (`scope = "asset"`, built from the asset's `title` and `description`) and links it with `role = 'origin'`.
  - When `memory_uid` is provided, links the asset directly to that memory (with `role = 'origin'` or `'attachment'`).
- New/updated MCP tools:
  - `memory_get` returns `assets: [{uid, collection, title, kind, role, media_count, ...}]` plus `supersedes_uid` / `superseded_by_uid` / `status`.
  - `asset_get` returns `memories: [{uid, scope, title, ts, role, status}]`.
  - `memory_link_asset(memory_uid, asset_uid, role='attachment')`
  - `memory_unlink_asset(memory_uid, asset_uid)`
- **Backfill migration CLI (`agent-vault backfill-asset-origins`):**
  - Idempotently scans all existing assets lacking any `memory_asset` link.
  - Creates a lightweight origin memory (`scope = "asset"`) from each orphan asset's title and description (preserving its `ts`).
  - Supports `--dry-run` before writing.

#### 4. Pure-MCP Upload (`asset_upload`)
- Add MCP tool `asset_upload(filename, collection, title?, description?, tags?, kind?, memory_uid?, content_text?, content_base64?, mime_type?, ts?)` for MCP-only clients (e.g., mobile agents) that cannot send HTTP `multipart/form-data`.
- Supports:
  - `content_text` (UTF-8 source code, Markdown, JSON, configs, logs)
  - `content_base64` (small binaries/archives up to a configurable limit, default e.g. `10 MiB`)
- Atomically saves under `assets/<collection>/`, registers metadata, links/auto-creates the origin memory, and triggers non-blocking embedding.
- Retains `POST /assets/upload` (HTTP multipart) for large videos and bulk media.

#### 5. Controlled Taxonomy: Closed `scope` & Shared Guided `tags`
- **Closed `scope` taxonomy (1 per memory):**
  - Configurable allowlist via `AGENT_VAULT_ALLOWED_SCOPES` (small agnostic defaults such as `note`, `decision`, `milestone`, `project`, `technical`, `journal`, `identity`, `asset`).
  - Expose valid scopes directly as a JSON Schema `enum` on `memory_append` and `memory_supersede` so LLM callers pick the right scope on the first try with zero extra tool calls.
  - Normalize `scope` (`trim`, `lowercase`) and support optional aliases. Under `strict` policy (`AGENT_VAULT_SCOPE_POLICY`), reject unknown scopes and return the allowed list in the error message.
- **Shared guided `tags` vocabulary (0..N, shared across `memory` and `assets`):**
  - Enforce server-side normalization: `lowercase`, strip leading `#`, kebab-case, deduplicate, and cap tags per entry (e.g. `max 6–8`).
  - Relation and vocabulary tables (same design across SQLite and PostgreSQL):
    - `tag_vocab (tag, canonical_tag, status, description, created_at)` where `status` is `'canonical' | 'alias' | 'proposed'`.
    - `memory_tag (memory_uid, tag)` alongside existing `asset_tag` so memories and assets speak the exact same tag vocabulary.
  - Policy via `AGENT_VAULT_TAG_POLICY`:
    - `guided` *(default)*: automatically rewrites known aliases to `canonical_tag`; warns with similar existing tags (`suggested_tags`) when a new tag looks close to an existing one; stores genuinely new tags as `proposed` for periodic review.
    - `strict`: accepts only canonical tags (and known aliases mapped to canonical), returning close suggestions on rejection.
- **Low-token discovery & hygiene tooling:**
  - Expose compact top canonical tags (with counts) in `memory_index` and/or a lightweight `vault_tags` tool so agents reuse existing tags before inventing new ones.
  - Add CLI commands:
    - `agent-vault tags audit` (lists `count = 1` / `proposed` tags and likely synonym pairs)
    - `agent-vault tags merge <old> <new>` (rewrites references across `memory_tag` and `asset_tag`)
    - `agent-vault tags alias <old> <canonical>` (keeps future writes automatically mapped)

#### 6. Antigravity MCP App Addon (`addons/antigravity/agent-vault/` → `v0.2.0`)
- **Memory view:**
  - Show linked **Assets** section (thumbnails for image/video, audio player, text/code preview or download link for non-media files, role badge `origin`/`attachment`/`reference`, click to jump to Assets tab).
  - Show `Superseded` / version chain banner and navigation between previous/next versions, plus an opt-in **Include history** toggle.
  - Show canonical tag chips with cross-filtering between memories and assets.
- **Assets view:**
  - Add **`kind` filter** (`all`, `image`, `video`, `audio`, `document`, `code`, `archive`) alongside dynamic `collection` filters and shared tag filtering.
  - Show clickable **Linked Memories** section (click to jump directly to the Memory tab).
  - Add safe preview/download handling for text/code/document/archive assets.
- Keep the **Token-Zero** pattern (`agent_vault_open` public; all browsing/media tools `app`-only).

#### 7. Agnostic CI/CD (GitHub Actions, Variable-Driven)
- **CI workflow (`.github/workflows/ci.yml` — PRs & pushes to `main`):**
  - Run `pytest` against both SQLite and a `pgvector/pgvector:pg17` service container.
  - Verify addon compliance: validate `plugin.json` / `mcp_config.json`, syntax-check `mcp_server/*.py`, and run a JSON-RPC stdio smoke test.
  - Run an agnosticism/hygiene check (no hardcoded home paths, tokens, or secrets).
  - Verify `Dockerfile` builds cleanly (no push on PRs).
- **Release & image publishing (`.github/workflows/release.yml` — `v*` tags & `workflow_dispatch`):**
  - Build and push `ghcr.io/${{ github.repository }}` using `GITHUB_TOKEN` (zero hardcoded org/repo names), tagged with SemVer (`vX.Y.Z`, `X.Y`, `latest`, and short SHA).
  - Optionally publish a GitHub Release with notes extracted from `CHANGELOG.md`.
- **Opt-in CD workflow (`.github/workflows/deploy.yml` — GitHub Environment `production`):**
  - **Disabled by default** unless repository/environment variable `DEPLOY_ENABLED == "true"` (so forks stay green out of the box).
  - Driven entirely by GitHub **Variables** and **Secrets** — zero hardcoded hosts, IPs, domains, or namespaces.
  - Selectable strategy via `DEPLOY_TARGET`:
    - `k3s` — `KUBECONFIG_DATA` (secret), `K8S_NAMESPACE` (var), `K8S_DEPLOYMENT` (var), `K8S_CONTAINER` (var) → `kubectl set image` + `rollout status`.
    - `compose` — `DEPLOY_SSH_HOST`, `DEPLOY_SSH_USER`, `DEPLOY_SSH_KEY`, `DEPLOY_SSH_PORT` (optional), `DEPLOY_PATH` → pull new image & `docker compose up -d`.
    - `webhook` — `DEPLOY_WEBHOOK_URL` (secret) for PaaS / GitOps triggers (Dokploy, Coolify, Portainer, etc.).
  - Optional post-deploy health check against `DEPLOY_HEALTH_URL` (`/healthz`) with timeout and failure surfacing.
  - **Pre-deploy backup hook:** controlled by `DEPLOY_BACKUP_BEFORE_ROLLOUT` (default `true` for `k3s` and `compose`) — runs `agent-vault backup` before rolling out a new image so schema migrations always have a clean rollback snapshot.
  - Recommend configuring GitHub Environment protection rules (*required reviewers*) so production deploys always remain gated by explicit approval.

#### 8. Security & Contributor Hygiene
- **Safe signed asset delivery:** send `X-Content-Type-Options: nosniff` on `GET /assets/signed/{token}` and force `Content-Disposition: attachment` for active content types (`.html`, `.htm`, `.svg`, `.js`, `.xml`) so unified code/document uploads cannot trigger same-origin XSS.
- **Upload size limits:** enforce configurable max payload sizes on both `POST /assets/upload` and MCP `asset_upload` (prevent runaway agent loops from exhausting disk).
- **Secret scanning in CI:** add secret scanning (e.g. `gitleaks`) to `.github/workflows/ci.yml` to block accidental commits of tokens, `.env` files, or private hosts.
- **`.dockerignore`:** exclude `.env`, `data/`, `.git/`, `addons/`, `plan/`, and caches from the Docker build context (note: `Dockerfile` already runs as non-root `USER vault`, UID `10001`).
- **PR template (`.github/pull_request_template.md`):** concise checklist matching `AGENTS.md` (`CHANGELOG.md` updated, SQLite/PG parity, tests passing, zero personal references, addon bundle rebuilt if changed).
- **`SECURITY.md`:** brief private vulnerability reporting policy.

#### 9. Packaging & Deployment Plan (no remote deployment yet)
- Detailed deployment strategy and target comparison (`k3s` on VPS vs. `GKE` vs. `Docker Compose` vs. `PaaS/webhook`) documented in [plan/DEPLOYMENT.md](DEPLOYMENT.md).
- Review and bump recommended Kubernetes container memory limits (`deploy/k3s/deployment.yaml`, currently `512Mi` → `1Gi` recommended for `model2vec` headroom).
- Keep `CHANGELOG.md` updated under `[Unreleased]` until release tagging.

---

### `v0.5.0` — Device-Scoped Auth, MCP OAuth 2.1, Device Flow & Google OIDC *(Shipped)*

**Goal:** Replace the single static Bearer token with revocable, auditable per-device credentials and browser-driven self-service authorization (zero SSH required for end users), while keeping backward compatibility.

- Schema tables (SQLite `auth.db` and PostgreSQL):
  - `principals` (`id`, `slug`, `display_name`, `role`, `email`, `external_provider`, `external_subject`, `password_hash`, `created_at`, `disabled_at`)
  - `api_tokens` (`id`, `principal_id`, `label` e.g. `laptop-main` / `mobile-client`, `token_hash`, `scopes` JSON/array, `expires_at`, `revoked_at`, `last_used_at`, `created_at`)
  - `pairing_codes` (`code_hash`, `principal_id`, `label`, `scopes`, `expires_at`, `redeemed_at`, `created_at`)
  - `oauth_clients` (`client_id`, `client_secret_hash`, `client_name`, `redirect_uris`, `grant_types`, `token_endpoint_auth_method`, `created_at`)
  - `oauth_codes` (`code_hash`, `client_id`, `principal_id`, `redirect_uri`, `scopes`, `code_challenge`, `code_challenge_method`, `resource`, `expires_at`, `used_at`, `created_at`)
  - `oauth_refresh_tokens` (`id`, `family_id`, `client_id`, `principal_id`, `label`, `token_hash`, `scopes`, `expires_at`, `revoked_at`, `last_used_at`, `created_at`)
  - `oauth_device_codes` (`device_code_hash`, `user_code_hash`, `client_id`, `client_name`, `scopes`, `status`, `principal_id`, `expires_at`, `interval_seconds`, `last_polled_at`, `redeemed_at`, `created_at`)
- **MCP OAuth 2.1 (`2025-06-18`):**
  - Protected Resource Metadata (`/.well-known/oauth-protected-resource`, RFC 9728) and `WWW-Authenticate: Bearer resource_metadata=...` on `401`.
  - Authorization Server Metadata (`/.well-known/oauth-authorization-server`, RFC 8414).
  - Dynamic Client Registration (`POST /oauth/register`, RFC 7591) enforcing HTTPS or loopback HTTP redirect URIs.
  - Authorization Code + mandatory PKCE (`S256`) (`/oauth/authorize` + `/oauth/token`).
  - Rotating refresh tokens (`avmr_`) with replay-family revocation and RFC 7009 token revocation (`POST /oauth/revoke`).
- **OAuth 2.0 Device Authorization Grant (RFC 8628):** `POST /oauth/device/code` + `/device` approval page for CLI, mobile, and headless agents without a local browser.
- **Human identity providers for interactive consent & `/devices` management UI:**
  - **Google OIDC** (`AGENT_VAULT_GOOGLE_CLIENT_ID`, `AGENT_VAULT_GOOGLE_CLIENT_SECRET`, fail-closed `AGENT_VAULT_GOOGLE_ALLOWED_EMAILS` / `AGENT_VAULT_GOOGLE_ALLOWED_DOMAINS`, optional `AGENT_VAULT_GOOGLE_AUTO_PROVISION`).
  - **Self-hosted local login** (`AGENT_VAULT_ADMIN_PASSWORD` / `scrypt`-hashed principal passwords via `agent-vault principal set-password`) for offline or air-gapped deployments.
- **Browser-based device console (`/devices`):** create one-time API tokens (`POST /devices/token`, CSRF-protected, server-side admin-scope check), inspect active tokens & refresh sessions, and revoke devices with one click (no SSH required).
- CLI token lifecycle commands (`agent-vault principal create|list|set-password`, `agent-vault token create|list|revoke|pair`).
- Hash-only storage (never persist plaintext tokens, pairing codes, auth codes, or refresh tokens after issuance).
- Optional static admin token (`AGENT_VAULT_TOKEN`; leave unset to enforce OAuth 2.1 and device tokens only).
- Scope enforcement (`read`, `write`, `admin`) across MCP tools and HTTP endpoints.

---

### `v0.6.0` — Multi-User Isolation & Agnostic Remote CLI *(Shipped — hardened through `v0.6.3`)*

**Goal:** Support multiple independent agents/users on one single Agent Vault server without duplicate instances or wrapper scripts.

- Add `owner_id` (FK to `principals`) and visibility (`private` | `shared` | `public`) on memories and assets, plus explicit sharing grants (`resource_grant`).
- Change hash uniqueness constraints to `(owner_id, sha256)`.
- Apply strict query scoping (and evaluate PostgreSQL Row-Level Security where beneficial).
- Ship an **agnostic remote CLI** (e.g. `agent-vault remote ...` or `vault-remote`) supporting profile/env selection (`--profile`, `AGENT_VAULT_URL`, `AGENT_VAULT_TOKEN`) and RFC 8628 browser sign-in (`agent-vault remote login`) so multi-agent setups need zero custom wrapper scripts.
- Safe ownership transfer CLI (`agent-vault transfer-owner --to <principal-slug> [--from default] [--dry-run]`) transferring `'default'` rows to a principal without losing embeddings, links, tags, or hashes.
- Update the Antigravity addon to reflect active principal / shared visibility indicators.

---

### `v0.6.7` — Structural Refactor, Modular Stores & Hardened Tooling *(Next)*

**Goal:** Reduce maintenance overhead and eliminate large-file duplication without changing external MCP, HTTP, or CLI contracts. *(Scoped on branch `refactor/v0.6.7` — see [plan/REFACTOR_0_6_7.md](REFACTOR_0_6_7.md).)*

- Consolidate duplicated `AuthStore` / `PostgresAuthStore` logic behind `_BaseAuthStore` (`auth_store_base.py`, `pg_auth_store.py`).
- Modularize `server.py:build_app()` routes into `src/agent_vault_mcp/routes/`.
- Extract dialect-neutral domain helpers shared between `memory_store.py` and `pg_memory_store.py`.
- Bring `remote_cli.py` to full 24-tool parity with the MCP server.
- Add cross-process locking for `ProfileStore`, prune unused CSS classes, and expand `node:test` UI coverage.
- Pin `docker/setup-qemu-action` and add a pre-push Trivy scan gate in `.github/workflows/release.yml`.

---

### `v0.7.0` — Memory Quality, Runtime Privacy & Consolidation *(Planned)*

**Goal:** Prevent memory decay and accidental secret ingestion, improve recall on long technical notes, and support bounded, reversible memory consolidation while keeping the dual-backend (SQLite / PostgreSQL) contract intact. *(Draft scope — to be refined item by item before implementation.)*

- **Runtime secret & privacy redaction:**
  - Strip `<private>...</private>` blocks and deterministically redact common credential shapes (API keys, private keys, JWTs, URL credentials, `Authorization` headers, key/password assignments) before persistence, deduplication, or embedding on `memory_append` and `memory_supersede`.
  - Guarantee linear-time regex evaluation (no catastrophic backtracking) with a corpus of false-positive fixtures (git SHAs, UUIDs, SHA-256 digests).
- **Heading-aware chunking for long-memory embeddings:**
  - Split long memories (e.g. >2,400 chars) into Markdown heading/paragraph-aware chunks (~700–2,000 chars) preserving ancestor heading context on each chunk, while keeping search results collapsed to one hit per memory (scored by its best-matching chunk) across both SQLite `memory_vec` and PostgreSQL `pgvector`.
- **Composite ranking (freshness, scope confidence & usefulness) + accent/code-aware lexical search:**
  - Combine relevance with scope-aware freshness decay (e.g., evergreen `decision` / `identity` vs. gentle half-life on transient `note` / `journal`), optional pinning, and lightweight usefulness signals without bloating the MCP tool surface.
  - Normalize accents (`unaccent` / Unicode folding) while preserving technical identifiers (`v0.6.3`, issue IDs, `18/2026`) in full-text queries across both backends.
- **Bounded, reversible consolidation pass ("Sleep" / memory hygiene):**
  - Provide a bounded consolidation workflow (CLI + optional MCP flow) that surfaces fragmented near-duplicates, stale memories, and potential contradictions, merges/refines them via immutable `memory_supersede` chains grouped under a single consolidation batch ID for one-shot rollback, and leaves ambiguous decisions on a short human review list.

---

### `v0.8.0` — Conflict Surfacing, Topic Keys, Obsidian Export & Operator UX *(Planned)*

**Goal:** Improve write-time conflict awareness, make evolving topics effortless to update, expose the vault as a navigable Obsidian knowledge graph, and reduce client onboarding and diagnostic friction. *(Draft scope — to be refined item by item before implementation.)*

- **Semantic conflict surfacing on write (`memory_append` / `memory_supersede`):**
  - Leverage local/pgvector embeddings and hybrid search on write to return related or potentially conflicting `candidates[]` alongside a structured verdict vocabulary (`related`, `compatible`, `scoped`, `conflicts_with`, `supersedes`, `not_conflict`).
  - Include a clear escalation rule: resolve silently only on high-confidence non-conflicting relations, and ask the user when confidence is low or when `conflicts_with` / `supersedes` touches `decision` or `architecture` memories.
- **Two-step Preview + Fingerprint consolidation contract:**
  - Require a `confirm=false` preview returning source entries, the proposed surviving memory, and a deterministic state `fingerprint`.
  - Require `confirm=true` with that exact `fingerprint`, aborting safely with a fresh preview if any source memory changed in the meantime (integrating directly with the `v0.7.0` consolidation pass).
- **Stable `topic_key` upsert workflow:**
  - Support an optional canonical `topic_key` (e.g. `architecture/auth-model`) on `memory_append` so evolving topics automatically chain immutable `memory_supersede` revisions without requiring a prior lookup for `target_uid`.
- **One-way Obsidian graph exporter (`agent-vault export-obsidian`):**
  - Export a non-destructive one-way mirror under `{vault}/<namespace>/` emitting Markdown notes with YAML frontmatter, wikilinks, automatic `_topics/` hub notes (only for topics with >=2 memories to avoid orphan clutter), linked `assets` references, and optional `.obsidian/graph.json` presets.
- **Operator UX (`doctor`, `setup`, IDE hooks & pinning):**
  - Add read-only diagnostics with explicit `--plan` / `--dry-run` / `--apply` repair modes (`agent-vault remote doctor`).
  - Add automated client onboarding (`agent-vault remote setup <client>`) and lightweight native IDE hooks (e.g. `SessionStart` protocol injection without dumping memories into context).
  - Add explicit `memory_pin` / `memory_unpin` support and concise compaction-recovery guidance paired with `memory_digest`.

---

### `v0.9.0` — Groups, Directory Governance & Generic OIDC / Active Directory (Entra ID) *(Planned)*

**Goal:** Govern discoverability and sharing strictly within shared groups/projects, ready for enterprise identity directories.

- Add `groups` and `group_memberships` tables (with optional `external_group_id` for 1:1 mapping to external IdP groups).
- Scope directory discovery (`vault_principals`) and sharing (`resource_grant`) to members who share at least one group/project (admins retain full visibility).
- Support group-level grants (`group:<slug>`) so membership changes automatically propagate read/write access across resources.
- Add generic OIDC group-claim synchronization compatible with Active Directory / Microsoft Entra ID, Okta, Keycloak, and Google Workspace.

---

## Explicitly Out of Scope

- **Agent-to-agent (A2A) messaging / mailboxes:** Belongs in a dedicated project/protocol rather than inside `agent-vault-mcp`, keeping the vault focused on durable memory and asset storage.
- **Host-specific personal integrations** (custom private diaries, local legacy SQLite viewers, etc.): Stay outside this repository so `agent-vault-mcp` remains clean, reusable, and open-source.

---

## Open Decisions to Revisit Before Starting `v0.7.0+`

- Storage backend options for stateless deployments (S3/GCS adapter for `assets/`).
- External/off-cluster backup destination and retention policy for Kubernetes deployments.
- Scope and sequencing of `v0.7.0` structural refactoring (`_BaseAuthStore`, service layer, strict `protocols.py`).
