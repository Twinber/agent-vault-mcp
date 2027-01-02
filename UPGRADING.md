# Upgrading & Breaking Changes

Always take a verified backup **before** upgrading `agent-vault-mcp`:

```bash
uv run agent-vault backup --out ./backups --include-assets
```

## Upgrading to `v0.6.5` (from `v0.6.4`)

- **Irreversible schema migration (`collection` removed):** On startup, `v0.6.5` automatically executes:
  - SQLite: drops `idx_asset_collection`, rebuilds `asset_fts` over `(title, description)`, and runs `ALTER TABLE asset_entry DROP COLUMN collection`.
  - PostgreSQL: drops `idx_pg_asset_collection` and runs `ALTER TABLE asset_entry DROP COLUMN collection`.
- **Values in `asset_entry.collection` are not auto-converted to tags.** If you need to preserve legacy collection names as tags, export them before upgrading and apply them via `user_tag` / asset tags.
- **Rollback caveat:** Because `collection` is dropped on startup, rolling back to `<= v0.6.4` via `kubectl rollout undo` alone will fail unless you also restore the pre-upgrade database backup.
- Existing files under legacy nested paths (`assets/<owner>/<old_sub>/<file>`) remain readable without moving them.

## Upgrading to `v0.6.4` (from `<= v0.6.3`)

- **Per-user strict scopes and tags (`user_scope` / `user_tag`):**
  - `_ensure_owner_scopes()` seeds only the 4 default scopes (`journal`, `technical`, `project`, `personal`) per owner. It does **not** auto-import legacy scopes or tags from `memory`, `memory_tag`, `asset_tag`, or `tag_vocab`.
  - Writes using previously existing custom scopes or tags will fail with `ValueError` until you create them explicitly:
    ```bash
    uv run agent-vault scopes create <name> --description "..." --owner <slug>
    uv run agent-vault tags create <tag> --description "..." --owner <slug>
    ```
- **API / CLI / Env var removals:**
  - `memory_append` now requires an explicit `scope`.
  - Removed `is_private`, `exclude_private`, `colpub`, and global `tag_vocab` in favor of unified `visibility` (`private` | `shared` | `public`).
  - Removed environment variables: `AGENT_VAULT_ALLOWED_SCOPES`, `AGENT_VAULT_SCOPE_POLICY`, `AGENT_VAULT_TAG_POLICY`, `AGENT_VAULT_PRIVATE_MEMORY_SCOPES`, and `AGENT_VAULT_PRIVATE_COLLECTIONS`.
  - Removed CLI subcommands: `backfill-asset-origins`, `tags audit`, and `tags alias`.
  - Optional cleanup commands after upgrading:
    ```bash
    uv run agent-vault normalize-ts --dry-run
    uv run agent-vault purge-asset-origins --dry-run
    ```
