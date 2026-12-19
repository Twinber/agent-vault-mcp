# Autonomous Swarm Execution Plan — Agent Vault MCP (`v0.4.0` → `v0.6.0` + Addon + CI/CD + `k3s` Deploy)

> **Purpose:** Step-by-step execution blueprint for an autonomous multi-agent swarm, including quality gates, rollback strategy, pre-flight blockers, and verification criteria.  
> **Companion docs:** [ROADMAP.md](ROADMAP.md) · [DEPLOYMENT.md](DEPLOYMENT.md) · [../AGENTS.md](../AGENTS.md)  
> **Default deploy target:** `k3s` on VPS over **SSH** (`K8S_TRANSPORT=ssh`, keeping `:6443` closed) with **public GHCR image** and **GitHub Environment `production` secrets**.

---

## 0. Pre-Flight Checklist (Verified Ready)

1. **GitHub CLI scopes** — **DONE & VERIFIED**: `admin:public_key`, `gist`, `read:org`, `repo`, `workflow`, `write:packages`.
2. **GHCR package visibility** — **CONFIRMED**: **public** container image (`ghcr.io/${{ github.repository }}`), secrets stored in GitHub Environment `production`.
3. **`k3s` CD transport** — **CONFIRMED**: **`k3s` over SSH** (`DEPLOY_TARGET=k3s`, `K8S_TRANSPORT=ssh`) using `DEPLOY_SSH_HOST`, `DEPLOY_SSH_USER`, and a dedicated `DEPLOY_SSH_KEY` secret (port `:6443` stays closed).
4. **Live VPS baseline (read-only verified 2026-12-19):**
   - Host accessible non-interactively via SSH.
   - Disk usage: `73%` (`10 GB` free of `38 GB`).
   - Current pod: `5` restarts, last termination `exit=137` (`OOMKilled` under `limits.memory: 512Mi`).
   - Daily backup `CronJob`: last 3 runs `Completed`.
   - Current live image runs directly on a base Python/uv image; `v0.4.0` rollout transitions the deployment cleanly to the versioned GHCR image **without overwriting existing Secrets or Ingress**.
5. **Recommended scope split for unattended run:**
   - **Ship & verify `v0.4.0`** end-to-end (code, tests on SQLite + `pgvector/pg17`, addon `v0.2.0`, CI/CD, GitHub `production` env/secrets, tag `v0.4.0`, pre-rollout backup, `k3s` rollout with `1Gi` RAM limit, `backfill-asset-origins --dry-run` → apply, post-deploy verification).
   - **Keep `v0.5.0` / `v0.6.0` on separate feature branches (`feat/v0.5.0`, `feat/v0.6.0`)** without cutting over live authentication unattended.
6. **Antigravity Marketplace submission (external step):**
   - The swarm guarantees the addon (`addons/antigravity/agent-vault/`) passes every schema, build, agnosticism, and stdio test, commits the prebuilt bundle, and verifies it locally. Public Marketplace catalog submission itself requires the maintainer's own portal account.

---

## 1. Known Risks & Mitigations

| # | Risk | Mitigation |
|---|---|---|
| 1 | **`gh` token lacks `workflow` scope** | Caught in pre-flight; refuse to skip CI files — request `gh auth refresh -s workflow,write:packages` upfront. |
| 2 | **`k3s` API `:6443` usually binds to `127.0.0.1`** | Prefer SSH-based `kubectl` deploy (`DEPLOY_TARGET=k3s`, optional `K8S_TRANSPORT=ssh`) using a restricted SSH key instead of exposing `:6443`. |
| 3 | **Pod `OOMKilled` (`Exit Code 137`) — 5 restarts observed** | Bump `agent-vault-mcp` memory limit (`512Mi` → `1Gi`, request `256Mi`) in `deploy/k8s/` before or alongside `v0.4.0` rollout. |
| 4 | **Breaking existing MCP clients on deploy** | Keep `v0.3.0` tools backward-compatible (`memory_append`, `memory_index`, `memory_search`, `memory_get`, `asset_list`, etc.); keep `AGENT_VAULT_TOKEN` fallback active in `v0.5.0`. |
| 5 | **VPS disk growth from backups/images** | Prune backup retention in `CronJob`, verify free disk (`>3 GB` headroom) before rollout, and never touch unrelated namespaces. |
| 6 | **Schema migration corrupting live data** | Mandatory `agent-vault backup` **before** image rollout + dry-run check of `backfill-asset-origins` + tested `kubectl rollout undo` rollback path. |
| 7 | **Unattended auth lockout (`v0.5.0`/`v0.6.0`)** | Never disable legacy `AGENT_VAULT_TOKEN` until device tokens are issued and verified against every live client. |
| 8 | **Local PostgreSQL port conflict / missing `pgvector`** | Run ephemeral Docker container `pgvector/pgvector:pg17` on a non-conflicting port (e.g. `127.0.0.1:55432`) for CI-parity tests; remove container on exit. |
| 9 | **Parallel swarm merge conflicts** | Freeze API/schema contracts in Phase 1 before fanning out; assign each authoring worker exclusive file ownership in `workspace: "share"`. |
| 10 | **Personal data / secret leaks into public repo** | Mandatory grep hygiene check + secret scan before every push/release. |

---

## 2. Swarm Topology (Roles & File Ownership)

- **Coordinator (main agent):** freezes Phase 1 contracts, merges worker branches, manages release gates, updates `CHANGELOG.md`, coordinates final verification and rollback decisions.
- **`backend-sqlite` (`workspace: "share"`):** owns `src/agent_vault_mcp/{config.py,taxonomy.py,memory_store.py,asset_store.py}` and SQLite unit tests.
- **`backend-pg` (`workspace: "share"`):** owns `src/agent_vault_mcp/{pg_memory_store.py,pg_asset_store.py}` and PG parity tests (runs against ephemeral `pgvector/pgvector:pg17` container).
- **`api-cli` (`workspace: "share"`):** owns `src/agent_vault_mcp/{server.py,cli.py}` (MCP tools `memory_supersede`, `asset_upload`, `memory_link_asset`, `memory_unlink_asset`, `vault_tags`, safe download headers, upload size caps, CLI `tags` & `backfill-asset-origins`).
- **`addon-ui` (`workspace: "share"`):** owns `addons/antigravity/agent-vault/` (linked assets in Memory, linked memories in Assets, `kind` filter, supersede history UI, canonical tag chips, rebuild `ui/dist/agent-vault.html`, stdio smoke test).
- **`cicd-ops` (`workspace: "share"`):** owns `.github/workflows/{ci.yml,release.yml,deploy.yml}`, `.github/pull_request_template.md`, `.dockerignore`, `SECURITY.md`, `deploy/k8s/`, `deploy/compose/`.
- **`verifier` (`workspace: "inherit"`, read-only):** runs full verification matrix, audits agnosticism/secrets, checks `CHANGELOG.md` and `AGENTS.md` compliance, verifies live deployment health after rollout.

---

## 3. Phase-by-Phase Execution Plan

### Phase 0 — Environment & Baseline Gate
- Check local tools (`git`, `gh` scopes incl. `workflow`, `uv`, `node`, `npm`, `docker`, `ssh`).
- Run baseline `uv run pytest -v` and confirm clean starting state (commit or branch baseline docs & addon `v0.1.0` first).
- Spin up ephemeral `pgvector/pgvector:pg17` container on `127.0.0.1:55432` for integration tests.
- Check VPS read-only health: `hostname`, namespace pods, disk headroom (`df -h /`).

**Gate 0:** Baseline tests pass, `gh` has required scopes, VPS headroom confirmed (`>3 GB` free).

### Phase 1 — Contract Freeze (`coordinator`)
- Define shared module interfaces and constants before fanning out:
  - Lifecycle columns (`status`, `supersedes_uid`, `superseded_by_uid`)
  - Asset `kind` classifier (`image|video|audio|document|code|archive|other`)
  - `memory_asset` relation contract (`memory_uid`, `asset_uid`, `role`)
  - Taxonomy config env vars (`AGENT_VAULT_ALLOWED_SCOPES`, `AGENT_VAULT_SCOPE_POLICY`, `AGENT_VAULT_TAG_POLICY`, `AGENT_VAULT_MAX_TAGS`)
  - Exact MCP tool signatures & response envelopes
  - Upload limits & safe download headers contract

**Gate 1:** Contract reviewed and committed on working branch `feat/v0.4.0`.

### Phase 2 — Parallel Implementation (`v0.4.0`)
Run independent slices in parallel (`workspace: "share"`):
1. **`backend-sqlite`**: `taxonomy.py`, SQLite schema migrations, supersede logic, `memory_asset`, `tag_vocab`, `memory_tag`, `asset_list` (`total` + limit fix), `kind` classification.
2. **`backend-pg`**: mirror every schema/query/behavior identically in `pg_memory_store.py` & `pg_asset_store.py`.
3. **`api-cli`**: wire new MCP tools (`memory_supersede`, `asset_upload`, `memory_link_asset`, `memory_unlink_asset`, `vault_tags`), JSON Schema `enum` for `scope`, safe download headers (`nosniff`, `attachment` for active types), upload size caps, CLI commands (`backfill-asset-origins`, `tags audit|merge|alias`).
4. **`addon-ui`**: upgrade Antigravity addon to `v0.2.0` (linked assets/memories, `kind` filter, supersede history navigation, tag chips, rebuild `dist/agent-vault.html`).
5. **`cicd-ops`**: create `.github/workflows/{ci.yml,release.yml,deploy.yml}`, `.dockerignore`, `SECURITY.md`, `.github/pull_request_template.md`, `deploy/k8s/base` + `overlays/{k3s-vps,gke}`, bump recommended RAM limit (`1Gi`).

### Phase 3 — Merge & Automated Verification (`coordinator` + `verifier`)
- Merge all 5 branches cleanly into `feat/v0.4.0`.
- Run full test matrix:
  - `uv run pytest -v` (SQLite + live ephemeral `pgvector/pgvector:pg17` container)
  - `python3 -m py_compile` on all Python modules
  - Addon build check (`npm run build`), manifest validation, stdio JSON-RPC smoke test
  - Docker build check (`docker build .`)
  - Local agnosticism & secret hygiene scan (`grep` + `gitleaks` via Docker if not installed locally)
  - Backward-compatibility check: test `v0.3.0`-style calls against `v0.4.0` server
- Update `CHANGELOG.md` (`[0.4.0]`) and `README.md`.

**Gate 3:** 100% tests green (0 regressions), Docker image builds cleanly, zero secret/personal leaks.

### Phase 4 — Release & CI/CD Activation (`coordinator`)
- Merge `feat/v0.4.0` → `main`, push branch & tag `v0.4.0`.
- Watch `.github/workflows/ci.yml` and `.github/workflows/release.yml` reach **green** (verify image published to `ghcr.io/${{ github.repository }}:v0.4.0`).
- Configure GitHub Environment `production` variables & secrets (using values authorized in Phase 0; never print secrets).

**Gate 4:** CI green, GHCR image published and pullable.

### Phase 5 — Safe Production Rollout (`k3s` on VPS) & Post-Deploy Verification
1. Verify `ssh` target hostname strictly matches expected VPS before running any remote command.
2. Run pre-rollout backup (`agent-vault backup`) and verify snapshot file integrity/size.
3. Apply updated `k3s` manifest (including `1Gi` memory limit) and roll out image `v0.4.0` (`kubectl rollout status --timeout=180s`).
4. Run `GET /healthz` + authenticated MCP smoke tests (`memory_index`, `asset_list` checking `total == count` across pages, `vault_tags`).
5. Run `agent-vault backfill-asset-origins --dry-run` → inspect output counts → apply live if counts match expectation → verify zero orphan assets remain.
6. Test round-trip `memory_append` → `memory_supersede` → `asset_upload` → verify links in both `memory_get` and `asset_get` (using clearly tagged synthetic smoke entry, or clean test check).
7. On **any** rollout or health failure: immediately execute `kubectl rollout undo`, verify `/healthz` recovers, record failure report, and stop without destructive cleanup.

**Gate 5:** Production healthy on `v0.4.0`, zero restarts, backup verified, backfill complete, addon tested read-only against live server.

### Phase 6 — Follow-On Milestones (Hold on Feature Branches Unless Pre-Approved)
- **`v0.5.0` (Device Auth):** implement `principals` + `api_tokens` + CLI lifecycle + tests on `feat/v0.5.0` (keep legacy `AGENT_VAULT_TOKEN` fallback enabled). Do **not** cut over production auth unattended unless explicitly approved.
- **`v0.6.0` (Multi-User + Agnostic Remote CLI):** implement `owner_id`, visibility/grants, `(owner_id, sha256)` uniqueness, and `agent-vault remote` CLI on `feat/v0.6.0`.

### Phase 7 — Final Handover Report
- Tear down temporary local Docker test containers.
- Write concise summary for the maintainer: commits/tags shipped, CI/CD run URLs, backup path, live `v0.4.0` verification numbers (memory count, asset count, orphan count after backfill, pod restarts/memory), addon local status, and any pending decisions for `v0.5.0` / `v0.6.0` / Marketplace submission.
