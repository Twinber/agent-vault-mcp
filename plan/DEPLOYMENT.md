# Deployment Plan — Agent Vault MCP

This document designs the **deployment architecture and comparison of targets** for `agent-vault-mcp`. It stays strictly **agnostic** (zero private hosts, IPs, domains, or GCP project IDs in this repository).

> **Important note (`k3s` vs. `GKE`):**  
> **GKE** (*Google Kubernetes Engine*) is Google Cloud's managed Kubernetes service — it does **not** run inside a standalone VPS. A single VPS runs lightweight self-managed Kubernetes such as **`k3s`**.  
> Below, **Kubernetes (`k3s` / `GKE`)** is treated as the default target via shared base manifests (plus thin overlays), so you can run on **`k3s` on a VPS** today or move to **`GKE`** later with minimal friction.

---

## 1. Target Comparison

| Target | Best For | Complexity | Typical Monthly Cost | Storage / Assets | Notes |
|---|---|---|---|---|---|
| **`k3s` on VPS** *(default self-hosted)* | Existing VPS clusters, single-node Kubernetes with Traefik & cert-manager | Medium | VPS cost only (flat) | Local PVCs (`agent-vault-data`, `agent-vault-pgdata`) + CronJob backups | Already aligned with `deploy/k3s/deployment.yaml`. Watch disk usage and pod memory limits (`>512Mi` recommended when running `model2vec`). |
| **GKE (Google Cloud)** *(future / managed K8s)* | Multi-user / team production (`v0.6.0+`), HA, managed DBs, enterprise governance | High | Higher (cluster + DB + storage + egress) | Cloud SQL (PostgreSQL + `pgvector`) + Persistent Disk or GCS bucket adapter | Reuses Kubernetes manifests via Kustomize overlay; adds IAM, Workload Identity, and Cloud SQL Proxy / private VPC complexity. |
| **Docker Compose on VPS** *(simplest fork path)* | First-time self-hosters, single agent, small team without Kubernetes | Low | VPS cost only (flat) | Docker named volumes + host cron/backup script | Zero cluster overhead; ideal quickstart (`docker-compose.yml`). |
| **PaaS / Serverless** (Coolify, Dokploy, Cloud Run) | Minimal ops / managed TLS via webhook | Low–Medium | Variable | Managed volume or Cloud SQL + object storage | Triggered cleanly via `DEPLOY_TARGET=webhook`. Note: Cloud Run requires external DB + object storage because local disk is ephemeral. |

**Recommendation:**  
- **Default (`v0.6.6`):** Run **Kubernetes manifests (`deploy/k8s/`)** on a single VPS (`k3s`), and keep **Docker Compose** as the zero-friction alternative for forks/local servers.  
- **Managed cloud / HA:** Use the **Kustomize overlay for GKE** (and, if running stateless pods, Cloud SQL + an object-storage adapter for `assets/`).

---

## 2. Default Kubernetes Architecture (`deploy/k3s/` → Kustomize-ready)

Recommended layout when implementing CI/CD and `v0.4.0`:

```text
deploy/
├── k8s/
│   ├── base/                  # Shared Deployment, Service, Ingress template, PVCs, CronJob
│   └── overlays/
│       ├── k3s-vps/           # Single-node VPS settings (local-path PVC, Traefik, cert-manager)
│       └── gke/               # Future placeholder: GKE Ingress/Gateway, Workload Identity, Cloud SQL
└── compose/
    └── docker-compose.yml     # Single-host Docker Compose deployment
```

### Key Hardening & Sizing Decisions
1. **Memory limits:** bump `agent-vault-mcp` limit from `512Mi` to a safer ceiling (e.g., `1Gi` with `256Mi` request) so `model2vec` loading + embedding bursts + concurrent queries never hit `Exit Code 137` (`OOMKilled`). Keep `agent-vault-postgres` tuned conservatively (`shared_buffers=64MB`, `256Mi–512Mi` limit depending on host RAM).
2. **Secrets out of Git:** never commit real tokens or passwords. Apply `agent-vault-secrets` out-of-band (or via External Secrets / Sealed Secrets / GCP Secret Manager on GKE).
3. **Storage & backup hygiene:**
   - Separate PVCs for PostgreSQL data and `assets/` + `backups/` (or offload backups to external object storage / Google Drive so backups never fill the VPS root disk).
   - Add retention pruning in the backup `CronJob` (e.g., keep last 7–14 daily snapshots) to avoid gradual disk exhaustion.
4. **Probes & rollout strategy:**
   - Keep `strategy: Recreate` while using `ReadWriteOnce` PVCs (prevents Multi-Attach deadlocks on single-node `k3s`).
   - Prefer `/livez` (process liveness) for `livenessProbe` and `/healthz` (DB connectivity) for `readinessProbe` / `startupProbe`.
5. **TLS & exposure:**
   - Public HTTPS Ingress with `cert-manager` (`letsencrypt-prod`) for remote/mobile MCP clients, **or** private mesh exposure (Tailscale / WireGuard) when all clients are inside the same VPN.

---

## 3. Variable-Driven CD Contract (`.github/workflows/deploy.yml`)

All deployment details come from **GitHub Environment (`production`) Variables and Secrets**. The workflow stays skipped unless `DEPLOY_ENABLED == "true"`.

### Common Variables & Secrets
| Name | Type | Purpose |
|---|---|---|
| `DEPLOY_ENABLED` | Variable | Master switch (`"true"` to enable CD; defaults to disabled for forks) |
| `DEPLOY_TARGET` | Variable | `k3s` \| `gke` \| `compose` \| `webhook` |
| `DEPLOY_IMAGE` | Variable | Optional override; defaults to `ghcr.io/${{ github.repository }}` |
| `DEPLOY_HEALTH_URL` | Variable | Optional HTTPS URL to verify `/healthz` after rollout |
| `DEPLOY_BACKUP_BEFORE_ROLLOUT` | Variable | `"true"` (default for `k3s`/`compose`) to snapshot before image update |

### Target-Specific Variables & Secrets

- **`DEPLOY_TARGET=k3s` (default VPS Kubernetes):**
  - `K8S_TRANSPORT` *(Variable, optional)* — `ssh` (default for closed `:6443`) or `kubeconfig`.
  - `DEPLOY_SSH_HOST`, `DEPLOY_SSH_USER`, `DEPLOY_SSH_KEY`, `DEPLOY_SSH_PORT` (optional), `DEPLOY_SSH_KNOWN_HOSTS` *(Secret — mandatory pinned host key for SSH transport; no TOFU `ssh-keyscan`)*.
  - `KUBECONFIG_DATA` *(Secret, required when `K8S_TRANSPORT=kubeconfig`)* — base64-encoded kubeconfig scoped to the target namespace (least privilege).
  - `K8S_NAMESPACE` *(Variable)* — target namespace (e.g. `agent-vault`).
  - `K8S_DEPLOYMENT` *(Variable)* — deployment name (e.g. `agent-vault-mcp`).
  - `K8S_CONTAINER` *(Variable)* — container name (e.g. `agent-vault-mcp`).
  - Flow:
    1. Optional pre-rollout backup (`kubectl exec` running `agent-vault backup`).
    2. `kubectl set image` to the exact immutable tag/digest pushed by `release.yml`.
    3. `kubectl rollout status --timeout=180s`.
    4. Optional `curl -fsS "${DEPLOY_HEALTH_URL}"` smoke check.

- **`DEPLOY_TARGET=gke` (future managed Google Kubernetes Engine):**
  - `GCP_WORKLOAD_IDENTITY_PROVIDER` *(Secret/Var)* & `GCP_SERVICE_ACCOUNT` *(Var)* — keyless OIDC auth (no long-lived JSON keys).
  - `GKE_CLUSTER` *(Var)*, `GKE_LOCATION` *(Var — zone or region)*, `GCP_PROJECT_ID` *(Var)*.
  - `K8S_NAMESPACE`, `K8S_DEPLOYMENT`, `K8S_CONTAINER` *(Vars)*.
  - Flow: `google-github-actions/auth` → `get-gke-credentials` → same `kubectl set image` + `rollout status` + health check.
  - Note: for production GKE HA, plan to move PostgreSQL to **Cloud SQL (PostgreSQL + `pgvector`)** and `assets/` to **GCS** (`S3`/GCS storage adapter) so pods become stateless and can use `RollingUpdate`.

- **`DEPLOY_TARGET=compose` (single-host Docker Compose):**
  - `DEPLOY_SSH_HOST`, `DEPLOY_SSH_USER`, `DEPLOY_SSH_KEY`, `DEPLOY_SSH_PORT` (optional), `DEPLOY_PATH`.
  - Flow: optional backup → `docker compose pull` → `docker compose up -d` → health check.

- **`DEPLOY_TARGET=webhook` (PaaS / GitOps):**
  - `DEPLOY_WEBHOOK_URL` *(Secret)*, optional `DEPLOY_WEBHOOK_SECRET` *(Secret)*.
  - Flow: signed `POST` trigger → optional health check.

---

## 4. Rollout & Rollback Protocol

1. **Before deploying:** run CI locally/on GitHub (`pytest` on SQLite + PG, addon checks, secret scan, Docker build).
2. **Gate:** GitHub Environment `production` requires explicit approval (*required reviewers*) before executing `deploy.yml`.
3. **Backup first:** take a snapshot before any schema migration (see [UPGRADING.md](../UPGRADING.md) for irreversible migrations such as `v0.6.5`'s `DROP COLUMN collection`).
4. **Rollback:** revert image tag with `kubectl rollout undo deployment/<name> -n <ns>` (or re-run `deploy.yml` with the previous release tag) and restore DB snapshot only if a migration was destructive.

---

## 5. Open Decisions Before Enabling CD

- Confirm whether the primary target right now is **`k3s` on your VPS** (recommended) or provisioning a new **GKE** cluster on Google Cloud.
- Define backup retention policy (days kept) and off-cluster destination.
- Decide whether `assets/` needs an S3/GCS adapter (only required if moving to stateless GKE / Cloud Run).
