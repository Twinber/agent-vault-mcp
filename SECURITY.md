# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.4.x` | Yes       |
| `< 0.4` | No        |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately using **GitHub Security Advisories**:

1. Open the repository's **Security** tab on GitHub.
2. Select **Advisories** -> **Report a vulnerability**.
3. Include a clear description, affected version, reproduction steps, and potential impact.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Security Defaults & Operational Guidelines

- **Safe asset delivery:** Signed download URLs (`GET /assets/signed/{token}`) send `X-Content-Type-Options: nosniff` and force `Content-Disposition: attachment` for active content types (`.html`, `.htm`, `.svg`, `.js`, `.mjs`, `.xml`, `.xhtml`) to prevent same-origin XSS.
- **Bounded uploads:** Both HTTP multipart uploads (`POST /assets/upload`, default `50 MiB` via `AGENT_VAULT_MAX_UPLOAD_BYTES`) and pure-MCP uploads (`asset_upload`, default `10 MiB` via `AGENT_VAULT_MAX_MCP_UPLOAD_BYTES`) enforce configurable size caps.
- **Non-root container:** The published Docker image runs as non-root `USER vault` (UID `10001`). Runtime files under `/app` are world-readable/executable (`a+rX`) so deployments matching host volume ownership (for example, UID `1000`) can also run without root privileges.
- **Secrets management:** Never commit `.env` files, API tokens, signing secrets, database passwords, kubeconfigs, or local `.db` files. Use strong random values for `AGENT_VAULT_TOKEN`, `AGENT_VAULT_SIGNING_SECRET`, and `POSTGRES_PASSWORD`.
- **Network exposure:** Always terminate TLS (HTTPS) in front of the server for remote clients, restrict `AGENT_VAULT_ALLOWED_HOSTS` to your production hostname, and keep the Kubernetes API port (`:6443`) closed when deploying via SSH transport.
