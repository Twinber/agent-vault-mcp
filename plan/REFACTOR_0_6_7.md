# Engineering Plan — `v0.6.7` Structural Refactor

> **Status:** All 6 refactor tracks implemented and verified locally on branch `refactor/v0.6.7` (pending review, CI PostgreSQL verification, and `v0.6.7` release bump).  
> **Target Release:** `v0.6.7` (Antigravity plugin `v0.4.4`).  
> **Rule:** Zero breaking changes to public imports, HTTP routes, MCP tool schemas, CLI flags, or database schemas.

---

## Baseline Metrics (`v0.6.6`)

| File | Lines | Notes |
| --- | ---: | --- |
| `src/agent_vault_mcp/auth_store.py` | 3,419 | `AuthStore` (40 methods, L391–L1918) + `PostgresAuthStore` (39 methods, L1921–L3419) |
| `src/agent_vault_mcp/memory_store.py` | 2,954 | `MemoryStore` (61 methods, L198–L2954) |
| `src/agent_vault_mcp/pg_memory_store.py` | 2,983 | `PostgresMemoryStore` (64 methods, L152–L2983) |
| `src/agent_vault_mcp/server.py` | 1,483 | `build_app()` nests 30 inner closures (L315–L1483) |
| `src/agent_vault_mcp/remote_cli.py` | 983 | Partial remote CLI surface (missing graph, links, grants, taxonomy writes, asset register/signed-url/download) |
| `addons/antigravity/agent-vault/mcp_server/profiles.py` | 589 | Thread lock only around `profiles.json` read-modify-write |
| `addons/antigravity/agent-vault/ui/src/styles.css` | 2,231 | Unaudited legacy/unused CSS selectors |

---

## Refactor Tracks

### Track 1 — Auth Store Consolidation (`auth_store.py`)
- **Problem:** `AuthStore` (40 methods, L391–L1918) and `PostgresAuthStore` (39 methods, L1921–L3419) duplicate validation, scrypt timing equalization, token hashing, OIDC linking/role rules, refresh/device/prune orchestration, and row-to-dict serialization across 3,419 lines.
- **Target layout:**
  - `src/agent_vault_mcp/auth_store_base.py` — `_BaseAuthStore` holding shared dialect-neutral validation, scrypt timing-equalization, token hashing, OIDC account-linking and role-reconciliation helpers, refresh-family/device/prune orchestration, and row-to-dict serializers.
  - `src/agent_vault_mcp/pg_auth_store.py` — `PostgresAuthStore` subclass preserving `pg_advisory_xact_lock`, `%s` placeholders, `RETURNING`, and `pg_conn()`.
  - `src/agent_vault_mcp/auth_store.py` — SQLite `AuthStore` subclass plus explicit re-export of `PostgresAuthStore` so existing `from agent_vault_mcp.auth_store import PostgresAuthStore` imports never break.
- **Parity guard:** Verify `tests/test_v05_auth.py`, `tests/test_v05_oauth_oidc.py`, `tests/test_wave2a_security_parity.py`, and all PostgreSQL-gated auth tests pass identically.

### Track 2 — HTTP Server Route Modularization (`server.py`)
- **Problem:** `server.py:build_app()` nests 30 inner route closures (L315–L1483), making middleware ordering, auth checks, and route testing hard to audit.
- **Target package (`src/agent_vault_mcp/routes/`):**
  - `routes/deps.py` — `AppContext` dataclass holding `settings`, `memory`, `assets`, `auth`, rate limiters, session cookie helpers, and `audit_log` helper.
  - `routes/health.py` — `GET /healthz`, `GET /livez`.
  - `routes/auth_web.py` — `/login`, `/logout`, `/devices`, `/devices/token`, `/devices/revoke`, `/auth/pair`, `/oauth/google/*`.
  - `routes/oauth.py` — `/.well-known/*`, `/oauth/register`, `/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, `/oauth/device/code`, `/device`.
  - `routes/assets.py` — `POST /assets/upload`, `GET /assets/signed/{token}`.
- **Target `server.py` (~250 lines):** `build_stores()`, `build_auth_store()`, middleware stack (`SelectiveGZipMiddleware`, `PathAwareTrustedHostMiddleware`, `_ScopeEnforcementMiddleware`), exception handlers (`PayloadTooLargeError`), Streamable HTTP MCP mount, and `lifespan`.

### Track 3 — Memory Store Shared Core (`memory_store.py` & `pg_memory_store.py`)
- **Problem:** 2,954 + 2,983 lines of parallel SQLite and PostgreSQL code duplicate business rules around taxonomy validation, access checks, supersede lineage, digest/graph shaping, RRF post-processing, and embedding fallback.
- **Target layout:**
  - Extract dialect-neutral domain helpers into `src/agent_vault_mcp/memory_helpers.py` (or `_BaseMemoryStore`):
    - Scope/tag normalization and close-match suggestion formatting.
    - Visibility and `resource_grant` authorization helpers.
    - Supersede lineage and attachment validation.
    - Digest and semantic graph payload shaping.
    - Hybrid RRF fusion post-processing and non-blocking embedding wrapper.
- **Parity guard:** Enforce 100% SQLite/PostgreSQL parity via `tests/test_parity_contract.py` and the full dual-backend pytest suite.

### Track 4 — Remote CLI Full 24-Tool Parity (`remote_cli.py`)
- **Problem:** `remote_cli.py` (983 lines) covers only a subset of the 24 MCP tools exposed by the server.
- **Scope:**
  - Add CLI subcommands for all remaining MCP tools:
    - Memory: `memory around`, `memory related`, `memory graph`, `memory link-asset`, `memory unlink-asset`.
    - Assets: `asset register`, `asset signed-url`, `asset download` (with SHA-256 verification).
    - Taxonomy: `scopes create|update|merge|delete`, `tags create|update|merge|delete`.
    - Grants: `grants list|grant|revoke`.
  - Extract reusable HTTP/SSE transport (`_KeepAliveHTTPClient`, `_parse_sse_or_json`, `mcp_call_tool`) into `src/agent_vault_mcp/remote_client.py` if `remote_cli.py` exceeds ~1,100 lines.

### Track 5 — Antigravity Addon Concurrency, CSS Hygiene & UI Tests
- **Cross-process profile locking (`addons/antigravity/agent-vault/mcp_server/profiles.py`):**
  - Wrap `profiles.json` read-modify-write cycles in cross-process advisory file locking (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows) alongside the existing thread lock.
- **CSS audit & pruning (`addons/antigravity/agent-vault/ui/src/styles.css`):**
  - Run a deterministic script matching selectors in `styles.css` (2,231 lines) against `ui/src/template.html` and `ui/src/*.js` (accounting for dynamic class toggles), remove confirmed-unused rules, and rebuild `ui/dist/agent-vault.html`.
- **Expanded UI test suite (`addons/antigravity/agent-vault/ui/test/`):**
  - Expand `node:test` coverage (zero heavy browser dependencies) across `state.js`, `profilesView.js`, `taxonomyView.js`, `memoryView.js`, and `assetsView.js` using lightweight DOM stubs where needed.

### Track 6 — CI/CD Supply-Chain Polish (`.github/workflows/`)
- **Pinned QEMU setup:** Add explicit commit-SHA-pinned `docker/setup-qemu-action` before multi-arch builds in `.github/workflows/release.yml`.
- **Pre-push Trivy gate:** Mirror `ci.yml`'s `ghcr.io/aquasecurity/trivy:0.77.0` CRITICAL/HIGH scan (`--ignore-unfixed --exit-code 1`) in `release.yml` before pushing release images to GHCR (or scanning the built local single-arch/index image before publish).

---

## Sequencing & Atomic Phases

Execute one track per commit (or tight PR) so every change is independently reviewable and revertible:

1. **Phase 1:** Track 1 — `auth_store_base.py`, `pg_auth_store.py`, thin `auth_store.py` (with re-exports).
2. **Phase 2:** Track 2 — `routes/{deps,health,auth_web,oauth,assets}.py` and lean `server.py`.
3. **Phase 3:** Track 3 — `memory_helpers.py` / `_BaseMemoryStore` extracted from `memory_store.py` and `pg_memory_store.py`.
4. **Phase 4:** Track 4 — Full 24-tool `remote_cli.py` parity (+ `remote_client.py` split if >1,100 lines).
5. **Phase 5:** Track 5 — `profiles.py` cross-process file locking, `styles.css` pruning + rebuilt bundle, expanded `ui/test/` suite.
6. **Phase 6:** Track 6 — `release.yml` pinned `docker/setup-qemu-action` and pre-push Trivy gate.
7. **Phase 7:** Release sync — bump server to `0.6.7` and Antigravity plugin to `0.4.4`, update `uv.lock`, `CHANGELOG.md`, `README.md`, `SECURITY.md`, `plan/ROADMAP.md`, `plan/DEPLOYMENT.md`, and all deployment manifests.

---

## Invariants & Acceptance Criteria

- **Zero breaking changes:** Backward-compatible Python imports, identical HTTP routes/status codes/headers, identical MCP tool names/schemas, identical CLI flags (additive subcommands only), zero schema changes.
- **Full verification gate on every phase:**
  - `uv run ruff check src tests addons/antigravity/agent-vault/mcp_server addons/antigravity/package_addon.py`
  - `uv run mypy src addons/antigravity/agent-vault/mcp_server addons/antigravity/package_addon.py` (`check_untyped_defs = true`)
  - `uv run pytest -q` (both SQLite and PostgreSQL + `pgvector` via CI)
  - `cd addons/antigravity/agent-vault/ui && npm run build && node --test test/*.test.mjs && git diff --exit-code dist/agent-vault.html`
  - `python3 addons/antigravity/package_addon.py --out /tmp/avm-pkg-check --json`
  - `kubectl kustomize` on `base`, `overlays/k3s-vps`, `overlays/gke`
  - `gitleaks` secret scan + agnosticism checks
  - `doc-sync` check passing for `v0.6.7` / addon `v0.4.4`
- **No unapproved remote deploys:** Local validation and CI green before merging to `main` or tagging `v0.6.7`.
