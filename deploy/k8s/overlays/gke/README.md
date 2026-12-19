# GKE Overlay (Placeholder)

This Kustomize overlay is a starting point for deploying **Agent Vault MCP** to **Google Kubernetes Engine (GKE)** in future multi-user / high-availability setups (`v0.6.0+`).

It is **not** intended for a standalone VPS — use `../k3s-vps/` for single-node `k3s` clusters.

## Checklist Before Production GKE Use

1. **Database:** Replace the in-cluster `agent-vault-postgres` Deployment with **Cloud SQL for PostgreSQL** (with the `pgvector` extension enabled) via private VPC or Cloud SQL Auth Proxy.
2. **Object storage:** Configure an S3/GCS backend for `assets/` (planned for stateless multi-replica rollouts) or keep a single `ReadWriteOnce` Persistent Disk with `strategy: Recreate`.
3. **Secrets:** Sync `agent-vault-secrets` from **GCP Secret Manager** using External Secrets Operator or the Secret Manager CSI driver. Never commit secret values to Git.
4. **Authentication:** Enable **Workload Identity** and keyless GitHub Actions OIDC (`google-github-actions/auth@v2` + `google-github-actions/get-gke-credentials@v2`) as configured in `.github/workflows/deploy.yml` (`DEPLOY_TARGET=gke`).
5. **Ingress & TLS:** Patch `Ingress` with `ingressClassName: gce` (or migrate to Gateway API) and attach a Google-managed certificate or `cert-manager`.
6. **Memory sizing:** Keep `agent-vault-mcp` at `requests.memory: 256Mi` and `limits.memory: 1Gi` (or higher for heavy embedding traffic).
