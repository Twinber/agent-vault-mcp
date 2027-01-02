---
name: agent-vault
description: Persistent episodic memory, per-user strict scopes and tags, visibility-aware multimedia asset vault, and interactive viewer via the Agent Vault MCP plugin. Use whenever storing, searching, revising, linking, uploading, downloading, or reviewing long-term memories and assets, or when opening the Agent Vault viewer.
---

# Agent Vault

Use the **Agent Vault** MCP tools exposed by this plugin for all long-term episodic memory and cataloged asset workflows. By default, calls route through the active connection profile in the Agent Vault viewer. In multi-profile installations, pass optional `profile="<label or id>"` on any memory, taxonomy, grant, or asset tool to target a specific saved vault without switching the viewer's active profile (unknown or ambiguous labels fail closed).

## 1. Token-Efficient Reading

Always start lightweight before pulling full entries:

1. `memory_digest(budget=400)` — compact startup pulse (1 older active memory + up to 3 recent active memories).
2. `memory_index(limit=30, scope=None, tag=None)` — low-token list of `uid | ts | scope | status | tags | title` without bodies.
3. `memory_search(query, limit=8, mode="relevant", scope=None, tag=None)` — hybrid FTS + vector RRF search (gracefully falls back to lexical when embeddings are unavailable).
4. `memory_get(uid)` — fetch the full body, version chain, tags, and linked assets only for entries you need.
5. `memory_around(uid, window=2)` / `memory_related(uid, limit=5)` — inspect chronological neighbors or semantically connected memories.

For assets: call `asset_list` or `asset_search` before `asset_get(uid)`.

## 2. Strict Per-User Scopes and Tags

Scopes and tags are **strictly enforced per user**:

- Call `vault_scopes()` before creating memories to see the user's allowed scopes and descriptions (default template: `journal`, `technical`, `project`, `personal`).
- Call `vault_tags(limit=50)` before tagging memories or assets to reuse existing tags. Counts include both memories (`memory_count`) and assets (`asset_count`).
- Unknown scopes or tags are rejected by the server (with close-match suggestions for tags).

> **CRITICAL HUMAN-CONFIRMATION RULE**
> **NEVER** call `vault_scope_manage` or `vault_tag_manage` autonomously.
> If a memory or asset does not fit an existing scope or tag, **stop and ask the user first**, proposing the exact name/description (or merge/delete target). Call `vault_scope_manage` or `vault_tag_manage` **only after explicit human confirmation**.

## 3. Writing and Revising Memories

- `memory_append(title, body, scope, ts=None, idempotency_key=None, tags=None, visibility="private")`:
  - `scope` is **required**.
  - Timestamps (`ts`) are normalized to UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
  - Use `idempotency_key` when retrying durable writes.
- `memory_supersede(target_uid, ...)`:
  - Revise an existing memory without overwriting history. Preserves lineage (`supersedes_uid` / `superseded_by_uid`), tags, grants, and linked assets.

## 4. Assets & Explicit N:M Memory Links

Standalone assets **do not** create synthetic `scope="asset"` origin memories. Link an asset to a real memory only when relevant via `memory_uid` on upload/register, or later with `memory_link_asset(memory_uid, asset_uid, role="attachment")` / `memory_unlink_asset(memory_uid, asset_uid)`.

- **Upload a local file (recommended for images, video, audio, binaries):**
  `asset_upload(file_path="/path/to/file", title="...", description="...", tags=[...], visibility="private")`
  Uploads via multipart HTTP `POST /assets/upload` and registers the asset in one call.
- **Upload small inline text or base64 content:**
  `asset_upload(filename="notes.md", content_text="...", title="...", tags=[...], visibility="private")`
  (Provide either `file_path`, `content_text`, or `content_base64`.)
- **Download with SHA-256 verification:**
  `asset_download(uid="...", dest_path="/path/to/out.png", media_index=0, public_only=False)`
  Verifies the file digest against the cataloged `sha256` and deletes the file if verification fails.

## 5. Privacy Model (`visibility`) & Sharing

`visibility` (`private` | `shared` | `public`) is the **sole** privacy model across both memories and assets:

- Default to `visibility="private"` unless the user requests sharing or public publication.
- **Public web exports:** Always pass `public_only=True` to `asset_download` or `asset_signed_url`. The server hard-blocks any asset whose `visibility` is not `"public"`.
- **Sharing with another principal:** Owners and admins can manage explicit `read` or `write` grants via `resource_grant(resource_type, resource_uid, principal_slug, permission="read")`, `resource_revoke`, and `resource_grants`.

## 6. Interactive Viewer & Connection Setup

Call `agent_vault_open(tab="memory" | "assets", query=None, uid=None)` whenever the user wants to visually browse memories, explore the 3D Semantic Constellation, inspect assets, switch vault profiles (Browser Sign-In, Pairing Code, or API Token), or manage scopes and tags in the **Taxonomy Manager** modal.
