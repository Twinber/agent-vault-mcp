# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.6.x` | Yes       |
| `< 0.6` | No        |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately using **GitHub Security Advisories**:

1. Open the repository's **Security** tab on GitHub.
2. Select **Advisories** -> **Report a vulnerability**.
3. Include a clear description, affected version, reproduction steps, and potential impact.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Hardened Security Model (v0.6.5)

- **Strict multi-tenant authorization & admin privilege boundary:**
  - Administrative access (`is_admin_context`) is fail-closed and requires **both** `role == "admin"` **and** the `"admin"` token scope.
  - OAuth 2.1 Authorization Code, Device Flow (RFC 8628), and token endpoints reject requests for the `admin` scope from non-admin principals.
  - Resources carry explicit `owner_id` and `visibility` (`private`, `shared`, `public`), with UID-keyed `resource_grant` (`read` | `write`) sharing. Visibility changes are restricted to owners/admins, tag listings are scoped to visible active resources, and `idempotency_key` uniqueness is scoped per `owner_id`.
- **OAuth 2.1, Google OIDC, and Device Flow hardening:**
  - Mandatory PKCE `S256`, `client_secret_post` verification with constant-time comparison, mandatory `client_id` binding on refresh/device flows, and `grant_types` validation.
  - Refresh-token rotation with reuse detection revokes the entire token family, including issued access tokens.
  - Google OIDC verifies `id_token` signatures against Google JWKS (`iss`, `aud`, `exp`, `nonce`), enforces the Workspace `hd` claim for allowed domains, refuses silent email takeover of accounts bound to another provider or local password, and reconciles admin demotions.
  - Public authentication endpoints enforce rate limiting, RFC 8628 `slow_down` polling backoff, and `scrypt` hashing for configured admin passwords.
  - Web sessions support server-side revocation on `/logout`, CSRF protection, `HttpOnly`/`SameSite=Lax`/`Secure` cookies, and `PathAwareTrustedHostMiddleware` host validation across all HTTP routes except `GET /healthz` and `GET /livez` (exempt for Kubernetes `kubelet` pod-IP probes).
  - Non-upload auth and OAuth form/JSON endpoints enforce bounded request body reads (`parse_request_params`, HTTP `413`), and authenticated/session HTML routes are excluded from HTTP GZip compression (`SelectiveGZipMiddleware`) to mitigate BREACH side-channels.
- **Asset isolation & safe signed delivery:**
  - Uploads are physically isolated per tenant under `assets_root/<owner_id>/` (legacy nested paths remain readable). `asset_register` verifies ownership and recomputes `sha256` and `size_bytes` from disk.
  - Signed download URLs (`GET /assets/signed/{token}`) enforce an upper TTL cap (`<= 3600s`), revalidate access on non-public assets, serve `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`, and use a strict inline allowlist (forcing SVG, SVGZ, HTML, XML/MathML/XSL, PDF, JS, and all other non-allowlisted types to `Content-Disposition: attachment` + `application/octet-stream`).
  - Bounded streaming uploads return HTTP `413` for both `Content-Length` and chunked requests exceeding `AGENT_VAULT_MAX_UPLOAD_BYTES` (default `50 MiB`) or `AGENT_VAULT_MAX_MCP_UPLOAD_BYTES` (default `10 MiB`).
- **Audit logging & observability:**
  - Authentication, authorization denials (`401`/`403`), login attempts, token issuance/revocation, and refresh-token reuse events are logged to the `agent_vault_mcp.audit` channel with `request_id`, actor, and outcome.
- **Hardened container, Kubernetes, and CI/CD defaults:**
  - Multi-stage container image (no `uv` build tool in runtime), non-root `USER vault` (UID `10001`), and `postgresql-client` for full `pg_dump`/`pg_restore` backups.
  - Kubernetes manifests set `automountServiceAccountToken: false`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true` (with `emptyDir` `/tmp`), `capabilities: drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, and a `NetworkPolicy` isolating `agent-vault-postgres:5432`.
  - GitHub Actions workflows are pinned to verified Node 24 commit SHAs, gated by CI before releasing images, scan with pinned `gitleaks` and `trivy`, and require pinned `DEPLOY_SSH_KNOWN_HOSTS` (no runtime `ssh-keyscan` TOFU).
- **Secrets management:** Never commit `.env` files, API tokens, signing secrets, database passwords, kubeconfigs, or local `.db` files. Use strong random values for `AGENT_VAULT_TOKEN`, `AGENT_VAULT_SIGNING_SECRET`, and `POSTGRES_PASSWORD`.
- **Network exposure:** Always terminate TLS (HTTPS) in front of the server for remote clients, restrict `AGENT_VAULT_ALLOWED_HOSTS` to your production hostname, keep PostgreSQL isolated behind `NetworkPolicy`/private Docker network, and keep the Kubernetes API port (`:6443`) closed when deploying via SSH transport.
