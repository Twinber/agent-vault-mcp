## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Feature / enhancement
- [ ] Bug fix
- [ ] Documentation / plan
- [ ] CI/CD / deployment / security
- [ ] Addon (`addons/antigravity/agent-vault/`)

## Checklist

- [ ] Scope is documented in `plan/` (for new features or milestones)
- [ ] `CHANGELOG.md` updated under `[Unreleased]` (or `## [X.Y.Z]` on release)
- [ ] `README.md`, `.env.example`, and `plan/ROADMAP.md` synced if version, tools, CLI, routes, or env vars changed
- [ ] Dual-backend parity verified (SQLite **and** PostgreSQL + `pgvector`) if data/schema/search changed
- [ ] Tests pass locally (`uv run pytest -v`; note if PostgreSQL integration tests were skipped)
- [ ] Modified Python modules compile cleanly (`python3 -m py_compile ...`)
- [ ] Zero personal references, hardcoded hosts/IPs, home paths, tokens, `.env`, or `.db` files
- [ ] Safe upload/download bounds and headers preserved for any asset-serving changes
- [ ] If addon changed: `ui/dist/` rebuilt (`npm run build`), `plugin.json`/`mcp_config.json` validated, and stdio JSON-RPC smoke test passed
