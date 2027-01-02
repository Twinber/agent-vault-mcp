# Changelog

All notable changes to **Agent Vault MCP** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.7] - 2027-01-02

### Added
- **Remote CLI full 24-tool parity (`remote_client.py`, `remote_cli.py`):**
  - Extracted reusable stdlib HTTP/SSE/profile transport into `remote_client.py` (keeping backward-compatible re-exports in `remote_cli.py`).
  - Added subcommands for `memory around|related|graph|link-asset|unlink-asset`, `asset register|signed-url|download` (with same-origin redirect blocking and atomic SHA-256 verified temp-file replacement), `scopes [list]|create|update|merge|delete`, `tags [list]|create|update|merge|delete`, and `grants list|grant|revoke`.
- **Expanded Antigravity UI test suite (`ui/test/state.test.mjs`, `ui/test/views.test.mjs`):** Added pure Node ESM `node:test` coverage for `state.js`, `profilesView.js`, `taxonomyView.js`, `memoryView.js`, and `assetsView.js` (21 tests total, zero new npm dependencies).

### Changed
- **Auth store consolidation (`auth_store_base.py`, `pg_auth_store.py`, `auth_store.py`):** Extracted shared dialect-neutral `_BaseAuthStore` and PostgreSQL `PostgresAuthStore` into dedicated modules, cutting 1,269 net lines of duplicated code while preserving `FOR UPDATE`, `pg_advisory_xact_lock`, `RETURNING`, `BEGIN IMMEDIATE`, fast `slow_down` pre-checks, and backward-compatible re-exports from `auth_store.py`.
- **HTTP route modularization (`src/agent_vault_mcp/routes/`):** Split `server.py:build_app()` (1,483 → 228 lines) into `routes/{deps,health,auth_web,oauth,assets}.py` with unchanged route paths, middleware ordering, `app.state` attributes, exception handlers, and lifespan management.
- **Shared memory store helpers (`memory_helpers.py`):** Extracted dialect-neutral scope/tag validation, access checks, digest shaping, graph edge deduplication, tag merging, and non-blocking embedding helpers shared by `memory_store.py` and `pg_memory_store.py` (eliminating private cross-module imports).
- **Antigravity addon hardening & hygiene (`profiles.py`, `styles.css` → plugin `v0.4.4`):** Added cross-process advisory file locking (`fcntl.flock` / `msvcrt.locking` on `.profiles.lock`) around `profiles.json` read-modify-write operations, and pruned 24 confirmed-unused legacy CSS selectors (rebuilding `ui/dist/agent-vault.html` from 648.3 to 645.6 KiB).
- **Release CI supply-chain hardening (`.github/workflows/release.yml`):** Added commit-SHA-pinned `docker/setup-qemu-action` (`v4.4.0`) and a pre-push single-arch Trivy CRITICAL/HIGH scan gate (`ghcr.io/aquasecurity/trivy:0.77.0`) ahead of multi-arch GHCR pushes.

## [0.6.6] - 2027-01-02

### Added
- **Upgrade & migration guide (`UPGRADING.md`):** Documented breaking changes, mandatory backups, and irreversible `DROP COLUMN collection` migration across `v0.6.4` and `v0.6.5`.
- **Antigravity plugin (`addons/antigravity/agent-vault/` → `v0.4.2`, bundled with Wave 2B hardening as `v0.4.3`):**
  - Added optional per-call `profile` parameter (saved profile label, case-insensitive, or exact ID) across all 25 model-visible agent tools (`memory_*`, `vault_*`, `resource_*`, `asset_*`), routing each call with isolated per-profile HTTP sessions and fail-closed validation without switching the viewer's active profile.
  - Added `ProfileStore.get_by_id()` / `ProfileStore.resolve()` and per-profile HTTP 401 token refresh (`_try_refresh_token`) that leaves the active profile untouched.

### Changed
- **Structural refactor & strict typing (Wave 4):**
  - Extracted shared cryptographic primitives to `crypto.py` (removing duplicated scrypt/base64url helpers and inverted imports into `oauth.py`).
  - Extracted server-rendered auth/devices HTML & CSS to `ui_templates.py` (halving `oauth.py` size from 830 to 460 lines).
  - Extracted shared asset/signed-URL helpers to `asset_helpers.py` (removing 12 private cross-module imports from `pg_asset_store.py` to `asset_store.py`).
  - Replaced all `*args: Any, **kwargs: Any` signatures in `MemoryStoreProtocol` and `AssetStoreProtocol` with explicit typed signatures and enabled `check_untyped_defs = true` in `pyproject.toml`.
- **SRE, Kubernetes, CI/CD & dead-code cleanup (Wave 3):**
  - Added dedicated `GET /livez` process liveness probe (exempt from auth and host check) and updated K8s/k3s `livenessProbe` to `/livez` (keeping `/healthz` for startup/readiness).
  - Hardened `backup-cronjob.yaml` (`backoffLimit: 1`, `podAffinity`, prune on failure), `networkpolicy.yaml` (Postgres default-deny egress), `mcp.yaml` (`optional: true` on `AGENT_VAULT_TOKEN`), Compose (`cap_drop: [ALL]`, `read_only: true`, `tmpfs`, `required: false`), and `Dockerfile` (layer caching, removed runtime `chmod -R`, dynamic port healthcheck).
  - Hardened `.github/workflows/release.yml` (least-privilege `permissions`, tag-vs-`pyproject.toml` check, `mypy` on addons, `pip-audit`), `deploy.yml` (updates backup CronJob and scopes Compose rollout to `agent-vault-mcp --no-deps`), and `ci.yml` (`mypy` on addons + stronger doc-sync checks).
  - Hardened `addons/antigravity/package_addon.py` (slug validation, symlink/escape rejection, temp-file filtering, `ui/package.json` version check) and pruned dead code (`redeem_authorization_code`, `unpack_vector`, `dot_product`, `MEMORY_STATUSES`, `ACTIVE_DOWNLOAD_MIMES`, `_try_refresh_active_token`, `_normalize_tag_filter`).
  - Preserved all DSN query parameters (e.g. `sslrootcert`) in `_pg_subprocess_env_and_target()` while scrubbing passwords into `PGPASSWORD`.
- **PostgreSQL pool performance (`db_pool.py`, `pg_memory_store.py`, `pg_asset_store.py`, `auth_store.py`):** Tracked pgvector adapter registration per connection via `WeakSet` to eliminate 4 redundant `pg_catalog.pg_type` round-trips per pool checkout, and switched `health_ping()` / `integrity_check()` to `autocommit=True` with `register_pgvector=False`.
- **Repository & docs sync:** Updated `AGENTS.md`, `SECURITY.md`, `README.md`, `addons/antigravity/agent-vault/README.md`, `.env.example`, `plan/ROADMAP.md`, `plan/DEPLOYMENT.md`, `pyproject.toml` (PEP 639 license metadata), and `ui/package-lock.json` (`0.4.3`); added `pgdata/` to `.gitignore`/`.dockerignore` (and `deploy/` to `.dockerignore`); removed obsolete `plan/EXECUTION_PLAN.md`.

### Fixed
- **CI workflow expression parsing (`.github/workflows/ci.yml`):** Escaped the literal `--data-dir=${PLUGIN_DATA}` string in the addon config check so GitHub Actions no longer fails workflow parsing on push to `main`.
- **Antigravity addon & UI (Wave 2B → `v0.4.3`):** Validated same-origin `http`/`https` `verification_uri*` in Device Flow and blocked cross-origin redirects; replaced cross-thread socket closing with per-profile generation invalidation (`_PROFILE_GENS`); rotated `LocalMediaServer` HMAC secret (relative path tokens + MAC-first + `no-store` + timeout + short-EOF close) and cleared profile disk caches on delete; fixed `asset_upload` inline/file_path contract, SSE framing, `.wav` (`audio/x-wav`) playback on Linux, `fullMediaCache` TTL, `snake_case` in inline markdown code spans, and `Escape`/default connect CTA wiring.
- **Backend parity & reliability (Wave 2A):** Fixed `Model2VecProvider._tokenize_batch()` LRU `KeyError`, `reassign_owner()` `idempotency_key` collision detection and lock-free `dry_run`, transactional `PostgresMemoryStore.weave()`, SQLite `supersede()` TOCTOU and empty `ts` parity, `memory_au` trigger scope (`AFTER UPDATE OF title, body`), `config.py` OpenAI+PG default model and redacted `Settings` repr, `remote_cli.py` atomic `profiles.json` writes, `/mcp` URL normalization, SSE parser, and DCR registration.
- **SQLite restore safety (`cli.py`):** `_restore_sqlite_file()` now copies and runs `PRAGMA integrity_check` before removing `-wal`/`-shm` sidecars of the active database.

### Security
- **Multi-tenancy, OAuth 2.1 & DoS hardening (Wave 2A):** Made `_caller_context()`, `can_read()`, `can_write()`, and `AuthContext.has_scope()` fail-closed; prevented cross-tenant `user_tag` leak in `list_tags(owner_id=None)`, `asset_links`/`asset_uids` leaks, and owner taxonomy leaks in `supersede()`; serialized PostgreSQL refresh-token family rotation/revocation via `pg_advisory_xact_lock`; added `redirect_uri` origin + `client_id` to consent screen; blocked `client_name` spoofing and confidential client bypass in Device Flow; added RFC 8707 `resource` validation, `oauth_clients` pruning, dummy `scrypt` timing equalization, LRU `RateLimiter`, `AGENT_VAULT_TRUSTED_PROXIES` support, tightened HTML CSP + optional HSTS, and MAC-first signed token verification.
- **Bounded request parsing (`http_security.py`, `server.py`):** `parse_request_params()` now streams and caps request bodies at `32 KiB` (returning HTTP `413` via `PayloadTooLargeError` handler) and rejects multipart payloads on non-upload routes.
- **BREACH mitigation (`http_security.py`):** Excluded auth/session HTML paths (`/login`, `/logout`, `/device`, `/devices`, `/devices/token`, `/devices/revoke`, `/oauth/*`) and `text/html` responses from `SelectiveGZipMiddleware`.

## [0.6.5] - 2027-01-02

### Added
- **Clickable `top_tags` ribbon on Assets:** `AssetStore.list_entries()` and `PostgresAssetStore.list_entries()` now return `top_tags` (owner-scoped tag counts across visible assets), surfaced in the Antigravity viewer Assets tab with cross-filtering to Memory.

### Changed
- **Removed legacy `collection` concept from assets:** Assets are now classified solely by `kind` (`image`, `video`, `audio`, `document`, `code`, `archive`, `other`), shared per-user `tags`, and unified `visibility` (`private` | `shared` | `public`).
  - SQLite (`_migrate_schema`) drops `idx_asset_collection`, rebuilds `asset_fts` over `(title, description)`, and drops `asset_entry.collection`.
  - PostgreSQL (`_asset_schema_sql`) idempotently drops `idx_pg_asset_collection` and `asset_entry.collection`.
  - Existing files on disk remain untouched: `_is_within_owner_dir()` accepts both legacy nested `assets/<owner>/<old_sub>/<file>` and new flat `assets/<owner>/<file>` paths.
  - Updated `POST /assets/upload`, `asset_list`, `asset_search`, `asset_register`, `asset_upload`, `agent-vault remote asset ...`, and plugin tool schemas to drop `collection`.
- **Antigravity plugin (`addons/antigravity/agent-vault/` → `v0.4.1`):**
  - Removed asset collection pills, `Discreet` blur toggle, and `🔒 public` card badges; added a clickable `top_tags` ribbon mirroring the Memory tab.
  - Kept the header `Assets` / `Memory` count badges synced when unfiltered lists reload (fixing the stale `Assets 0` badge).

## [0.6.4] - 2027-01-02

### Added
- **Antigravity all-in-one plugin (`addons/antigravity/agent-vault/` → `v0.4.0`):**
  - Exposed all 25 agent MCP tools (memory, human-confirmation-gated taxonomy, grants, and assets including local-file multipart `asset_upload(file_path=...)` and SHA-256 verified `asset_download`) directly through the active in-app profile alongside `agent_vault_open` (26 model-visible tools + 20 app-only UI tools), clearing caches on writes.
  - Added `VaultMCPClient.upload_file()` (stdlib-only multipart `POST /assets/upload` with HTTP 401 auto-refresh retry).
  - Added visual **Taxonomy Manager** modal (`ui/src/taxonomyView.js`) to create, edit, merge, and delete per-user scopes and tags across memories and assets, with graceful fallback on older servers.
  - Removed legacy `is_private` / `exclude_private` / `hidePrivate` flags from the addon server and UI in favor of `visibility` (`private` | `shared` | `public`).
  - Bundled the official `skills/agent-vault/SKILL.md` inside the plugin and deterministic `.zip` packager (`addons/antigravity/package_addon.py`), and updated CI/release smoke tests and docs (also replacing a stray personal domain example in `.github/workflows/release-addon.yml`).
- **Per-user strictly enforced scopes and tags (`taxonomy.py`, `memory_store.py`, `pg_memory_store.py`, `mcp_tools.py`, `cli.py`, `remote_cli.py`):**
  - Replaced global scope/tag policies with per-owner `user_scope` (`name`, `description`, lazily seeded with `journal`, `technical`, `project`, `personal`) and `user_tag` (`tag`, `description`) tables across SQLite and PostgreSQL.
  - Added MCP tools `vault_scopes`, `vault_scope_manage`, and `vault_tag_manage` (24 tools total) requiring explicit human confirmation before mutating scopes or tags; unknown tags return close-match suggestions and the owner's allowed tags.
  - Added CLI management commands `agent-vault scopes list|create|update|merge|delete`, `agent-vault tags list|create|update|merge|delete`, `agent-vault normalize-ts`, `agent-vault purge-asset-origins`, and `agent-vault remote scopes`.
- **UTC ISO-8601 timestamp normalization (`taxonomy.py`, `memory_store.py`, `pg_memory_store.py`, `asset_store.py`, `pg_asset_store.py`):** Normalized `ts` to `YYYY-MM-DDTHH:MM:SSZ` on write across memories and assets, with `normalize_timestamps()` for existing rows.
- **Antigravity addon zero-env multi-profile switcher (`addons/antigravity/agent-vault/` → `v0.3.0`):**
  - Removed legacy `AGENT_VAULT_URL` / `AGENT_VAULT_TOKEN` plugin variables and `AGENT_VAULT_ENV_FILE` loading from `mcp_config.json` and `vault_client.py`; all connections are now managed directly in-app via `${PLUGIN_DATA}/profiles.json` (`0o600` atomic writes via `mcp_server/profiles.py`).
  - Added header profile dropdown, onboarding welcome screen, and **Vault Connections** modal (`ui/src/profilesView.js`) supporting **Browser Sign-In (RFC 8628 Device Flow with RFC 7591 DCR `redirect_uris` & `_REFRESH_LOCK`-serialized `refresh_token` rotation on HTTP 401)**, **one-time pairing codes** (`POST /auth/pair`), and **Bearer API tokens** (verified before save), plus in-place reconnect by `(label, url)`, inline rename/remove actions, copy fallback with selectable approval URL input, and persistent **Session expired / Reconnect vault** notice on `401`.
  - Pre-initialized Pillow plugins (`Image.preinit()` / `Image.init()`) on the main thread in `mcp_server/thumbnails.py` to prevent concurrent thumbnail failures in worker pools.
  - Partitioned disk caches per profile (`media/<profile_id>/`, `thumbs/<profile_id>/`) and added generation-guarded client/cache invalidation on profile switch.
  - Kept Token-Zero design: all 8 new profile tools carry `_meta.ui.visibility = ["app"]` (only `agent_vault_open` is visible to the LLM).
  - Updated CI addon gate (`.github/workflows/ci.yml`) and `tests/test_addon.py` to match the zero-env config and cover multi-profile CRUD, cache partitioning, Device Flow, DCR `redirect_uris`, concurrent `401` single-refresh, pairing, and concurrent Pillow thumbnail generation.
- **Antigravity addon `.zip` release packaging (`addons/antigravity/package_addon.py`, `.github/workflows/release-addon.yml`, `.github/workflows/release.yml`, `.github/workflows/ci.yml`):**
  - Added stdlib-only deterministic packager emitting `agent-vault-antigravity-v<version>.zip` (runtime-only, prefixed `agent-vault/`) plus `.sha256` checksum sidecar.
  - Added CI archive verification + extracted-zip stdio JSON-RPC smoke test, attached the addon `.zip` + `.sha256` to `v*` server GitHub Releases, and added an independent `Release Addon` workflow (`addon-v*` tags) that publishes standalone addon releases without triggering `deploy.yml`.

### Changed
- **Single privacy model (`visibility`):** Standardized on `visibility` (`private` | `shared` | `public`) across memories and assets; `asset_signed_url(public_only=True)` now checks `visibility == "public"` exclusively.
- **Explicit memory-asset linking:** `asset_register` and `asset_upload` no longer auto-create synthetic `scope="asset"` origin memories; pass `memory_uid` or use `memory_link_asset` to link assets to real memories. `memory_append` now requires an explicit `scope`.
- **Owner-scoped asset tag mutations (`asset_store.py`, `pg_asset_store.py`):** Scoped `tag_counts`, `rename_tag`, and new `delete_tag` by optional `owner_id`.

### Removed
- Removed legacy global taxonomy/privacy configuration (`AGENT_VAULT_ALLOWED_SCOPES`, `AGENT_VAULT_SCOPE_POLICY`, `AGENT_VAULT_TAG_POLICY`, `AGENT_VAULT_PRIVATE_MEMORY_SCOPES`, `AGENT_VAULT_PRIVATE_COLLECTIONS`) from `config.py`, `.env.example`, `README.md`, `docker-compose.yml`, and Kubernetes manifests.
- Removed `is_private`, `exclude_private`, signed-token `colpub` scope, global `tag_vocab` creation, synthetic `_create_origin_memory` helpers, and legacy CLI subcommands (`backfill-asset-origins`, `tags audit`, `tags alias`).

### Fixed
- **`vault_tags` omitted asset-only tags (`mcp_tools.py`, `memory_store.py`, `pg_memory_store.py`):** Merged `assets.tag_counts(owner_id=owner_id)` into `vault_tags` so responses accurately report both `memory_count` and `asset_count`.
- **`README.md` grant tool signatures:** Aligned documented parameters for `resource_grant`, `resource_revoke`, and `resource_grants` with `mcp_tools.py` (`resource_uid`, `principal_slug`).
- **Antigravity addon Windows compatibility (`addons/antigravity/agent-vault/` → `v0.2.4`):**
  - Reconfigured stdio streams to UTF-8 and switched JSON-RPC serialization in `mcp_server/server.py` to `ensure_ascii=True` so Windows `cp1252` consoles do not raise `UnicodeEncodeError` when sending `ui://agent-vault/app.html` (e.g., `\u2194`).
  - Guarded `os.fchmod()` behind `chmod_private_fd()` in `mcp_server/cache.py` and reused it in `mcp_server/vault_client.py` so cache writes and signed downloads do not fail with `AttributeError` on Windows.

## [0.6.3] - 2026-12-22

### Added
- **Selective HTTP gzip compression (`http_security.py`, `server.py`):** Added `SelectiveGZipMiddleware` (`minimum_size=1024`, `compresslevel=6`) compressing large HTTP and `POST /mcp` streaming JSON-RPC/SSE responses (e.g. `memory_graph`), while excluding `/assets/signed/*` binary downloads and open `GET /mcp` SSE streams.
- **Persistent keep-alive + gzip client (`remote_cli.py`):** Added stdlib-only `_KeepAliveHTTPClient` reusing a single TCP/TLS connection across `initialize`, `notifications/initialized`, `tools/call`, and `DELETE /mcp` with transparent `gzip` decompression and single reconnect retry on dropped sockets; updated `_http_json()` to advertise/decode `gzip`.

### Security
- **Hide ASGI server fingerprint (`cli.py`):** Passed `server_header=False` to `uvicorn.run(...)` so responses no longer expose `Server: uvicorn`.

### Fixed
- **Unnormalizable tag filter (`memory_store.py`, `pg_memory_store.py`, `asset_store.py`, `pg_asset_store.py`):** When callers pass a non-empty `tag` filter that normalizes to an empty string (e.g. `tag="%"`), `search()`, `index()`, and `list_entries()` now return `0` results instead of silently dropping the filter. (`tag=None` and whitespace-only values continue to leave the filter unset.)

## [0.6.2] - 2026-12-22

### Security
- **OAuth 2.1 / Device Flow admin escalation fix (`server.py`, `http_security.py`, `multiuser.py`):** Rejected `admin` scope across `/oauth/authorize`, `/device`, and `/oauth/token` when `principal["role"] != "admin"`, and made `is_admin_context()` fail-closed (`None -> False`), requiring both `role == "admin"` and `"admin" in scopes`.
- **Cross-tenant asset isolation (`asset_store.py`, `pg_asset_store.py`, `mcp_tools.py`):** Isolated new uploads under `assets_root/<owner_id>/<collection>/`, required ownership and collection match on non-admin `asset_register`, and always recomputed `sha256` and `size_bytes` from disk (keeping existing flat paths readable).
- **Safe signed asset delivery (`taxonomy.py`, `server.py`, `asset_store.py`, `pg_asset_store.py`):** Replaced the MIME denylist with strict magic-byte-verified `is_safe_inline_mime()`, always sent `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff` (forcing SVG/SVGZ/PDF/XML/MathML/XSL/HTML/JS and spoofed raster files to `attachment` + `application/octet-stream`), capped signed URL TTL (`AGENT_VAULT_MAX_SIGNED_URL_TTL <= 3600`), and revalidated access/grants on non-public signed downloads.
- **OAuth 2.1 & Google OIDC hardening (`oauth.py`, `auth_store.py`, `server.py`):** Verified `client_secret_post`, required `client_id` and allowed `grant_types` on `/oauth/token` and `/oauth/revoke`, revoked `api_tokens` via `family_id` on refresh replay/revocation, verified Google `id_token` cryptographically against JWKS (`iss`, `aud`, `exp`, `nonce`, `email_verified`) and Workspace `hd` claim, refused blind email re-linking onto local/differently-bound accounts, and bidirectionally synced OIDC admin demotions.
- **Rate limiting, CSRF, sessions & headers (`rate_limit.py`, `http_security.py`, `config.py`, `audit_log.py`):** Added sliding-window rate limits (`429` + `Retry-After`), RFC 8628 `slow_down`, `scrypt` startup hashing for `AGENT_VAULT_ADMIN_PASSWORD`, `POST /login` double-submit CSRF, server-side `session_version` revocation on `/logout`, HKDF-SHA256 subkeys (`session`, `oidc-state`, `signed-url`), `PathAwareTrustedHostMiddleware` (strict root host protection while exempting `GET /healthz` for Kubernetes `kubelet` probes), streaming `413` enforcement on `/assets/upload`, allowlisted `/devices?msg=` codes, and structured `agent_vault_mcp.audit` logging with `request_id`.
- **Multi-tenant & query hardening (`memory_store.py`, `pg_memory_store.py`, `asset_store.py`, `pg_asset_store.py`):** Migrated `idempotency_key` to `UNIQUE(owner_id, idempotency_key)`, escaped `%`/`_`/`\` in `LIKE` prefix lookups, scoped `vault_tags`/`resolve_tags` to visible active entries, blocked non-owner `visibility` changes and verified `attach_asset_uids` access on `memory_supersede`, and removed foreign private UID leaks from error messages.
- **Antigravity addon security (`addons/antigravity/agent-vault/` → `v0.2.3`):** Fixed local cache path traversal (`_build_local_media_path` hex-only `sha256` + `is_relative_to` + `0o700`/`0o600`), blocked `file://`/SSRF/cross-origin redirects in `download_signed()`, removed master `media_token` from `agent_vault_open` and `Access-Control-Allow-Origin: *` from `LocalMediaServer` (per-file HMAC URLs + strict allowlist + CSP sandbox), and escaped `formatDate()`/`src`/`poster` in the UI.

### Added
- **Shared infrastructure modules:** `db_pool.py` (`sqlite_conn`, `create_pg_pool`, `pg_conn`, `pg_repeatable_read_conn`), `audit_log.py`, `rate_limit.py`, `protocols.py`, `http_security.py`, and `mcp_tools.py`.
- **Complete PostgreSQL backups, restore & maintenance CLI (`cli.py`):** `pg_dump --format=custom` + `--include-assets` (with complete JSON fallback including metadata/grants/auth), new `agent-vault restore`, complete `migrate-sqlite-to-pg` (including relations, tags, vocab, links, grants, and `auth.db`), `agent-vault auth prune`, and scheduled hourly pruning in `lifespan`.
- **Runtime & observability env vars:** `AGENT_VAULT_MAX_SIGNED_URL_TTL`, `AGENT_VAULT_LOG_LEVEL`, `AGENT_VAULT_LOG_FORMAT`, `AGENT_VAULT_UVICORN_LIMIT_CONCURRENCY`, and `AGENT_VAULT_UVICORN_TIMEOUT_KEEP_ALIVE` (plus `/healthz` access-log filtering).
- **Test coverage:** Added `tests/test_audit_security.py`, `tests/test_concurrency.py`, `tests/test_parity_contract.py`, `tests/test_addon.py` (32 tests), and `addons/antigravity/agent-vault/ui/test/utils.test.mjs` (13 tests).

### Changed
- **Connection pooling & async offloading:** Shared `psycopg_pool.ConnectionPool` across all three PG stores, guaranteed `con.close()` on every SQLite connection via `sqlite_conn`, pure ASGI `BearerAuthMiddleware` (removed `BaseHTTPMiddleware`), `anyio.to_thread.run_sync` for sync DB/crypto/OIDC/disk work, and minimal `GET /healthz` (`{"status": "ok"}` / `503 {"status": "degraded"}`) including `auth_store`.
- **Performance & indexing:** Rewrote `memory_around()` as bounded keyset `LIMIT` queries on `(ts, id)`, throttled `api_tokens.last_used_at` updates (300s), vectorized SQLite search/`weave()` with NumPy, batched PG `weave()`, replaced `ORDER BY RANDOM()` in `digest()`, added `hnsw.iterative_scan` fallback, added missing indexes (`asset_tag(tag)`, `memory_link(dst_id)`, `uid text_pattern_ops`, partial active indexes, `auth` expiry/email indexes), bounded `Model2VecProvider` LRU cache with non-blocking reads, and switched `OpenAICompatibleEmbeddingProvider` to persistent `httpx.Client`.
- **Addon `v0.2.3` performance & modularization:** Split `mcp_server/` and `ui/src/` ES modules, added persistent executor pools + keep-alive `VaultMCPClient` + `DELETE /mcp`, bounded LRU/TTL memory & disk caches, incremental pagination (`PAGE_SIZE = 50`), parallel `around`+`related`, SVG aligned to `kind='image'`, and paused `requestAnimationFrame` when hidden.
- **CI/CD, Docker, K8s & docs:** Multi-stage `Dockerfile` with `postgresql-client` (no `uv` in runtime); `deploy.yml` requires pinned `DEPLOY_SSH_KNOWN_HOSTS` (no `ssh-keyscan`), env-based webhook HMAC, `workflow_run.head_sha`, registry-port-safe image parsing, and Compose rollback; `release.yml` gated on SQLite + PG17 tests with multi-arch + provenance/SBOM; `ci.yml` adds Python `3.11`/`3.12`/`3.13`, `ruff`, `mypy`, `pip-audit`, `kustomize`, addon version/drift checks, `trivy`, pinned `gitleaks`, and Node 24 SHA-pinned Actions; hardened K8s `securityContext`/`NetworkPolicy`/`startupProbe`/`512Mi` PG/CronJob `--include-assets`; moved Compose `./data/pgdata` to `./pgdata`; updated `README.md`, `SECURITY.md`, and `.env.example`.

### Fixed
- **SQLite/PostgreSQL parity & concurrency:** Fixed `psycopg 3.3` implicit `BEGIN` silently downgrading `REPEATABLE READ` in `export_snapshot()`; aligned `audit_tags().singletons` (`list[str]`, 4-decimal similarity), transitive `alias_tag()`, `index(scope)` `top_tags`, `append()` idempotent payloads, default `search(mode="relevant")`, `AssetStore.search()` `matched_by`, and PG `embedding_model` filtering; added `FOR UPDATE`/`BEGIN IMMEDIATE` + partial unique index preventing forked `memory_supersede` chains, atomic `reassign_owner()`, and `tempfile.mkstemp` + `os.link` in `save_upload()`.

## [0.6.1] - 2026-12-20

### Added
- **Single-query `memory_graph` MCP tool (`memory_store.py`, `pg_memory_store.py`, `server.py`, `auth.py`):**
  - Added `memory_graph(scope, limit, min_similarity, max_edges_per_node, exclude_private, include_superseded)` across SQLite and PostgreSQL returning visible nodes and deduplicated undirected semantic edges in a single SQL query (eliminating N+1 `memory_related` fan-out for graph viewers).

### Changed
- **Strict token-scope admin visibility (`src/agent_vault_mcp/multiuser.py`):**
  - Updated `is_admin_context` to require the `"admin"` scope on the presented token (rather than `role == "admin"`), ensuring `read write` tokens belonging to an admin principal remain scoped to that principal's own/shared/public resources.
- **Antigravity MCP App addon (`addons/antigravity/agent-vault/` → `v0.2.2`):**
  - Uses server-side `memory_graph` in a single request (with automatic fallback to `memory_index` + `memory_related` on `<= v0.6.0` servers), caches graph payloads for 10 minutes, skips redundant layout passes, reduces force-layout iterations to `45`, caps canvas DPR at `2`, and batches star/edge canvas strokes to keep rotation smooth at 60 FPS.
  - Includes the `v0.2.1` threading, parallel bootstrap, client-side filtering, and `IntersectionObserver` thumbnail optimizations.
- Bumped package version to `0.6.1` (`pyproject.toml`, `src/agent_vault_mcp/__init__.py`, `uv.lock`).

## [0.6.0] - 2026-12-19

### Added
- **Multi-user isolation primitives (`src/agent_vault_mcp/multiuser.py`):**
  - Added `VISIBILITIES` (`private`, `shared`, `public`), `GRANT_PERMISSIONS` (`read`, `write`), `RESOURCE_TYPES` (`memory`, `asset`), `DEFAULT_OWNER_ID = "default"`, `can_read` / `can_write` access checks, and async/thread-safe active `AuthContext` binding via `contextvars.ContextVar`.
- **Dual-backend multi-user schema & idempotent migrations (`memory_store.py`, `asset_store.py`, `pg_memory_store.py`, `pg_asset_store.py`):**
  - Added `owner_id` (default `'default'`), `visibility` (default `'private'`), indexes, and UID-keyed `resource_grant` table across SQLite and PostgreSQL.
  - Migrated `memory` `sha256` uniqueness from global `UNIQUE(sha256)` to composite `UNIQUE(owner_id, sha256)` — rebuilding pre-v0.6 SQLite `memory` tables safely with `PRAGMA foreign_keys=OFF` (preserving IDs, FTS, `memory_vec`, and `memory_link`) and dropping single-column unique constraints dynamically via `pg_constraint` on PostgreSQL.
  - Enforced strict caller visibility scoping across `index`, `digest`, `search`, `get`, `around`, `related`, `supersede`, `list_entries`, `asset_search`, `asset_get`, `get_summaries_by_uids`, `get_memory_links_for_asset`, and `create_signed_token`, while keeping admin tokens unrestricted.
  - Added `grant_access`, `revoke_access`, and `list_grants` methods on all four stores.
  - Inherited `resource_grant` rows across `memory_supersede` chains and scoped semantic dedup and graph weaving per owner.
- **Active principal wiring & grant MCP tools (`src/agent_vault_mcp/server.py`, `src/agent_vault_mcp/auth.py`):**
  - Bound active `AuthContext` in both `BearerAuthMiddleware` and MCP `_ScopeEnforcementMiddleware` for safe per-request isolation over stateful Streamable HTTP sessions.
  - Added optional `visibility` parameter to `memory_append`, `memory_supersede`, `asset_register`, and `asset_upload`, automatically recording `owner_id` from the authenticated caller (or `'default'`).
  - Added owner/admin-only MCP tools: `resource_grant`, `resource_revoke`, and `resource_grants`.
- **Agnostic stdlib-only remote CLI (`src/agent_vault_mcp/remote_cli.py`, wired into `src/agent_vault_mcp/cli.py`):**
  - Added `agent-vault remote` supporting `--profile` (`~/.config/agent-vault/profiles.json` or `AGENT_VAULT_PROFILES_FILE`), `AGENT_VAULT_URL` / `AGENT_VAULT_TOKEN` overrides, and subcommands `profile set|list|use`, `health`, `login` (RFC 8628 Device Flow), `pair`, `tags`, `memory index|digest|search|get|append|supersede`, and `asset list|search|get|upload`.
- **Safe ownership migration (`memory_store.py`, `asset_store.py`, `pg_memory_store.py`, `pg_asset_store.py`, `cli.py`):**
  - Added `reassign_owner(from_owner_id, to_owner_id, dry_run=...)` across SQLite and PostgreSQL preserving UIDs, content, embeddings, semantic links, asset links, and tags (reporting and skipping `(owner_id, sha256)` collisions).
  - Added `agent-vault transfer-owner --to <principal-slug> [--from default] [--dry-run]`.

### Changed
- Bumped package version to `0.6.0` (`pyproject.toml`, `src/agent_vault_mcp/__init__.py`, `uv.lock`).
- Updated `agent-vault migrate-sqlite-to-pg` and `backfill-asset-origins` to preserve `owner_id` and `visibility`.

## [0.5.0] - 2026-12-19

> Shipped together with `v0.6.0`.

### Added
- **Device-scoped auth primitives (`src/agent_vault_mcp/auth.py`):**
  - Added `TOKEN_SCOPES` (`read`, `write`, `admin`), SHA-256 `hash_token`, `generate_token` (`avm_` prefix), human-friendly `generate_pairing_code`, `AuthContext`, and fail-closed MCP tool/endpoint required-scope mappings.
- **Dual-backend auth storage (`src/agent_vault_mcp/auth_store.py`):**
  - Added `AuthStore` (SQLite `data/db/auth.db`) and `PostgresAuthStore` (PostgreSQL) with identical `principals`, `api_tokens`, and `pairing_codes` schemas.
  - Hash-only persistence (plaintext tokens and pairing codes are returned once on issuance and never stored).
  - Supports principal create/list/disable, token create/list/revoke/expiry/last-used tracking, and atomic single-use pairing code creation and redemption.
- **Device auth middleware, pairing endpoint & scope enforcement (`src/agent_vault_mcp/server.py`):**
  - Updated `BearerAuthMiddleware` to accept `Authorization: Bearer <token>` or `X-API-Key: <token>`, verify hashed device tokens first, accept an optional static admin `AGENT_VAULT_TOKEN` when configured (leave unset to enforce OAuth 2.1 and device tokens only), and attach `AuthContext` to `request.state.auth`.
  - Added MCP `ServerMiddleware` enforcing `read`/`write`/`admin` scopes on `tools/call` requests, plus `write` scope enforcement on `POST /assets/upload`.
  - Added unauthenticated `POST /auth/pair` endpoint for single-use pairing code redemption.
- **Auth & token CLI commands (`src/agent_vault_mcp/cli.py`):**
  - Added `agent-vault principal create|list|set-password` and `agent-vault token create|list|revoke|pair`.
  - Extended `agent-vault backup` (SQLite) to include `auth.db` when present.
- **MCP OAuth 2.1, Device Flow (RFC 8628), Google OIDC & `/devices` console (`src/agent_vault_mcp/oauth.py`, `auth_store.py`, `server.py`):**
  - Added RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource` and `/mcp` suffix) and `WWW-Authenticate: Bearer resource_metadata=...` on `401`.
  - Added RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`).
  - Added RFC 7591 Dynamic Client Registration (`POST /oauth/register`) restricting redirect URIs to HTTPS or loopback HTTP.
  - Added Authorization Code + mandatory PKCE (`S256`) flow (`/oauth/authorize` + `/oauth/token`), rotating refresh tokens (`avmr_`) with replay-family revocation, and RFC 7009 token revocation (`POST /oauth/revoke`).
  - Added OAuth 2.0 Device Authorization Grant (`POST /oauth/device/code` + `/device`) for headless CLI, mobile, and remote agents.
  - Added Google OIDC sign-in (`/oauth/google/start`, `/oauth/google/callback`) using stdlib HTTP with fail-closed `AGENT_VAULT_GOOGLE_ALLOWED_EMAILS` / `AGENT_VAULT_GOOGLE_ALLOWED_DOMAINS`, admin role promotion via `AGENT_VAULT_GOOGLE_ADMIN_EMAILS`, and optional principal auto-provisioning.
  - Added local `scrypt` password sign-in (`/login`, `/logout`) and CSRF-protected self-service `/devices` console to create one-time API tokens (`POST /devices/token`, with server-side admin-scope enforcement), inspect sessions, and revoke access tokens and refresh sessions without SSH.
  - Extended dual-backend `AuthStore` / `PostgresAuthStore` with idempotent migrations (`email`, `external_provider`, `external_subject`, `password_hash` on `principals`, plus `oauth_clients`, `oauth_codes`, `oauth_refresh_tokens`, and `oauth_device_codes`).
  - Added `tests/test_v05_oauth_oidc.py` verifying OAuth 2.1, Google OIDC, Device Flow, CSRF, open-redirect protection, and zero-data-loss preservation of pre-existing memories/assets/links across token issuance on both SQLite and PostgreSQL.

### Changed
- Made `AGENT_VAULT_TOKEN` optional when Google OIDC, `AGENT_VAULT_ADMIN_PASSWORD`, or `AGENT_VAULT_SIGNING_SECRET` is configured; added `auth_db_path` (`<data_dir>/db/auth.db`) to `Settings`.
- Extended `/healthz` with `static_token_enabled`, `oauth_enabled`, and `google_oidc_enabled`.
- Bumped package version to `0.5.0-dev` (`pyproject.toml`, `src/agent_vault_mcp/__init__.py`).

## [0.4.0] - 2026-12-19

### Added
- **Living memories (immutable supersede chains)** with full SQLite and PostgreSQL + `pgvector` parity:
  - Added `status` (`active` | `superseded`), `supersedes_uid`, and `superseded_by_uid` columns with idempotent migrations on existing databases.
  - Added `memory_supersede` MCP tool preserving linear version chains, inheriting tags and `memory_asset` links (with optional attach/detach/replace), and keeping `memory_index`, `memory_digest`, `memory_search`, `memory_around`, `memory_related`, `weave`, and semantic dedup focused on `active` entries by default (`include_superseded=true` opt-in).
- **Unified `assets` model & N:M `memory_asset` relations:**
  - Added normalized `kind` classification (`image`, `video`, `audio`, `document`, `code`, `archive`, `other`) with automatic backfill from existing `asset_media` rows.
  - Added UID-keyed `memory_asset` table (`origin` | `attachment` | `reference`) across SQLite and PostgreSQL.
  - Added MCP tools `memory_link_asset`, `memory_unlink_asset`, and `asset_upload` (pure-MCP UTF-8 / base64 upload with configurable `AGENT_VAULT_MAX_MCP_UPLOAD_BYTES`, default `10 MiB`).
  - Automatic origin-memory guarantee: standalone `asset_register` and `asset_upload` create/link a lightweight `scope="asset"` origin memory (`role="origin"`).
  - Bidirectional enrichment: `memory_get` returns linked `assets`; `asset_get` returns linked `memories`.
  - Fixed `asset_list` pagination: raised cap from `50` to `100` and now returns filtered `total`, `count`, `limit`, `offset`, `collections`, and `kinds`.
- **Controlled taxonomy & shared tag governance (`src/agent_vault_mcp/taxonomy.py`):**
  - Closed `scope` policy (`AGENT_VAULT_ALLOWED_SCOPES`, `AGENT_VAULT_SCOPE_POLICY=guided|strict`) with JSON Schema `enum` injection in `strict` mode while keeping `guided` mode backward-compatible for legacy clients.
  - Shared `tag_vocab` (`canonical` | `alias` | `proposed`) and `memory_tag` tables with kebab-case normalization, deduplication, cap (`AGENT_VAULT_MAX_TAGS`, default `8`), alias rewriting, and similarity suggestions (`AGENT_VAULT_TAG_POLICY=guided|strict`).
  - Added `vault_tags` MCP tool, `top_tags` in `memory_index`, and CLI commands: `agent-vault backfill-asset-origins [--dry-run]`, `agent-vault tags audit`, `agent-vault tags merge <old> <new>`, and `agent-vault tags alias <old> <canonical>`.
- **Antigravity Marketplace MCP App addon (`addons/antigravity/agent-vault/` → `v0.2.0`):**
  - Added opt-in **History** toggle (`include_superseded`), superseded/version chain banner with previous/newer navigation, canonical `top_tags` ribbon with cross-filtering to Assets, and clickable **Linked Assets** cards in the Memory tab.
  - Added `kind` filter ribbon, shared tag filter, escaped `<pre><code>` preview for text/code assets (`agent_vault_asset_preview_text`, app-only), safe download/metadata cards for binary documents/archives, and clickable **Linked Memories** cards in the Assets tab.
  - Preserved strict **Token-Zero** architecture (`agent_vault_open` is the only model-visible tool; 9 tools are `app`-only) and backward compatibility with `v0.3.0` servers.
  - Hardened `LocalMediaServer` with `X-Content-Type-Options: nosniff` and `Content-Disposition: attachment` for active types / `?download=1`.
- **Agnostic CI/CD, security, and Kustomize deployment manifests:**
  - Added `.github/workflows/ci.yml` (`test-sqlite`, `test-postgres` with `pgvector/pgvector:pg17`, `test-addon`, `hygiene-and-secrets` with `gitleaks`, and `docker-build`), `.github/workflows/release.yml` (GHCR multi-tag publishing + GitHub Release notes from `CHANGELOG.md`), and opt-in `.github/workflows/deploy.yml` (`DEPLOY_ENABLED == 'true'`, `k3s` via SSH or kubeconfig, `gke`, `compose`, `webhook`, pre-rollout backup, `/healthz` retry loop, automatic rollback).
  - Added `.dockerignore`, `.github/pull_request_template.md`, `SECURITY.md`, Kustomize base & overlays (`deploy/k8s/base/`, `deploy/k8s/overlays/{k3s-vps,gke}/`), and `deploy/compose/docker-compose.yml`.
  - Added `plan/ROADMAP.md`, `plan/DEPLOYMENT.md`, `plan/EXECUTION_PLAN.md`, and `AGENTS.md`.
- **Safe asset serving & upload bounds:**
  - Enforced configurable upload limits on `POST /assets/upload` (`AGENT_VAULT_MAX_UPLOAD_BYTES`, default `50 MiB`, returning HTTP `413`) and MCP `asset_upload` (`AGENT_VAULT_MAX_MCP_UPLOAD_BYTES`, default `10 MiB`).
  - Added `X-Content-Type-Options: nosniff` on `GET /assets/signed/{token}` and forced `Content-Disposition: attachment` for active types (`.html`, `.htm`, `.svg`, `.js`, `.mjs`, `.xml`, `.xhtml`).

### Changed
- Bumped server version to `0.4.0` (`pyproject.toml`, `src/agent_vault_mcp/__init__.py`) and Antigravity addon version to `0.2.0`.
- Updated `Dockerfile` to copy `uv.lock`, run `uv sync --no-dev --no-editable --frozen`, and set `chmod -R a+rX /app` for compatibility with both UID `10001` (`vault`) and UID `1000` Kubernetes deployments.
- Bumped recommended `agent-vault-mcp` Kubernetes memory limits from `512Mi` to `1Gi` (`256Mi` request) in `deploy/k3s/deployment.yaml` and Kustomize manifests to prevent `OOMKilled` restarts under `model2vec`, and added backup retention pruning to the backup `CronJob`.
- Updated `.env.example` with all `v0.4.0` taxonomy and upload-limit environment variables.
- Extended `/healthz` to expose `scope_policy`, `tag_policy`, and `allowed_scopes`.
- Made `migrate-sqlite-to-pg` defensively detect optional `v0.4.0` columns when migrating legacy `v0.3.0` SQLite databases.

### Fixed
- Paginated `asset_list` fetches in the Antigravity addon to respect page caps so vaults with more than 50 assets load completely.
- Preserved `asset_fts` integrity during `kind` backfill migrations on SQLite by scoping `asset_au` to `AFTER UPDATE OF title, description, collection`.

## [0.3.0] - 2026-12-12

### Added
- **Resilient hybrid search on both PostgreSQL (`pgvector`) and SQLite (`memory_vec`):**
  - Optional Reciprocal Rank Fusion (RRF, `k = 60`) over lexical ranking + cosine vector similarity on standalone SQLite deployments as well as PostgreSQL.
  - Non-blocking writes: memories and assets commit before embedding generation (`"embedded": false` if embeddings fail) so writes are never lost.
  - Graceful lexical fallback with `"degraded"` notices when embedding providers are unavailable.
- **Model-aware `reindex` CLI** (`agent-vault reindex [--batch-size N] [--limit N] [--force]`): tracks `embedding_model` per vector and only re-embeds stale entries after model changes.
- **Semantic duplicate detection on `memory_append`:** checks nearest neighbors against `AGENT_VAULT_DEDUP_THRESHOLD` (default `0.85`), returning `similar_memories` warnings or skipping duplicates with `on_duplicate="skip"`.
- **Semantic memory graph (`memory_link`):** kNN link weaving (`agent-vault weave` and auto-weaving on append) and traversal via `memory_related(uid, limit, min_similarity, exclude_private)`.
- **Private memory scopes:** scopes configured in `AGENT_VAULT_PRIVATE_MEMORY_SCOPES` carry `is_private=true` and are excluded when `exclude_private=true`.
- Added hybrid search and resilience test suite (`tests/test_hybrid_search.py`) and updated Kubernetes manifests (`deploy/k3s/deployment.yaml`), `.env.example`, and `README.md`.

### Changed
- Updated project version to `0.3.0` (`pyproject.toml`, `src/agent_vault_mcp/__init__.py`).

## [0.2.0] - 2026-12-12

### Added
- **PostgreSQL 17 + `pgvector` backend** (`pg_memory_store.py`, `pg_asset_store.py`) with HNSW cosine indexes and hybrid RRF fusion (`hybrid.py`) combining `tsvector` full-text search and vector similarity.
- **Ultra-lightweight `Model2VecProvider`** (`minishlab/potion-multilingual-128M`, 256 dimensions, ~38 MiB RSS) as the default embedder (`e898f5e`), alongside optional `FastEmbed` (`agent-vault-mcp[fastembed]`) and OpenAI-compatible `/v1/embeddings` endpoints.
- Docker Compose setup with `pgvector` (`docker-compose.yml`), updated k3s manifests, and SQLite-to-PostgreSQL migration CLI (`agent-vault migrate-sqlite-to-pg`).

## [0.1.0] - 2026-12-12

### Added
- Initial open-source release of **Agent Vault MCP** (`Streamable HTTP MCP` server, Bearer / `X-API-Key` auth, MIT license).
- **SQLite WAL + FTS5 episodic memory store** (`memory_store.py`): `memory_index` (`d4d88f4`), `memory_digest`, `memory_search`, `memory_get`, `memory_around`, and idempotent `memory_append` (`SHA-256` / `idempotency_key`).
- **Multimedia asset vault** (`asset_store.py`): `asset_list`, `asset_search`, `asset_get`, `asset_register`, hard privacy boundary on `AGENT_VAULT_PRIVATE_COLLECTIONS`, authenticated `POST /assets/upload`, and expiring HMAC-SHA256 `GET /assets/signed/{token}` URLs.
- Health probe endpoint (`GET /healthz`), CLI operations (`serve`, `backup`, `verify`), `Dockerfile`, Kubernetes k3s deployment template (`deploy/k3s/deployment.yaml`), and core test suite (`tests/test_vault.py`).

[Unreleased]: https://github.com/Twinber/agent-vault-mcp/compare/v0.6.7...HEAD
[0.6.7]: https://github.com/Twinber/agent-vault-mcp/compare/v0.6.6...v0.6.7
[0.6.6]: https://github.com/Twinber/agent-vault-mcp/compare/v0.6.5...v0.6.6
[0.6.5]: https://github.com/Twinber/agent-vault-mcp/compare/v0.6.4...v0.6.5
[0.6.4]: https://github.com/Twinber/agent-vault-mcp/compare/v0.6.3...v0.6.4
[0.6.3]: https://github.com/Twinber/agent-vault-mcp/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/Twinber/agent-vault-mcp/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/Twinber/agent-vault-mcp/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/Twinber/agent-vault-mcp/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/Twinber/agent-vault-mcp/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/Twinber/agent-vault-mcp/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Twinber/agent-vault-mcp/compare/de99f31...v0.3.0
[0.2.0]: https://github.com/Twinber/agent-vault-mcp/compare/fd25078...de99f31
[0.1.0]: https://github.com/Twinber/agent-vault-mcp/releases/tag/v0.1.0
