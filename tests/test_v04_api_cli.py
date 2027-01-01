"""Unit and HTTP/MCP/CLI tests for v0.4.0 server and CLI features using contract-faithful mock stores."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from agent_vault_mcp import cli as cli_mod
from agent_vault_mcp import server as server_mod
from agent_vault_mcp.config import Settings


class FakeMemoryStore:
    """In-memory mock matching the clean MemoryStore / PostgresMemoryStore contract."""

    def __init__(self) -> None:
        self.embedder = None
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.entries: dict[str, dict[str, Any]] = {}
        self.by_idem: dict[str, str] = {}
        self.links: list[dict[str, Any]] = []
        self.user_scopes: dict[str, dict[str, str]] = {}
        self.user_tags: dict[str, dict[str, str]] = {}
        self._seq = 0

    def _ensure_scopes(self, owner_id: str) -> dict[str, str]:
        if owner_id not in self.user_scopes:
            self.user_scopes[owner_id] = {
                "journal": "Daily logs",
                "technical": "Technical guides",
                "project": "Projects",
                "personal": "Personal context",
            }
        return self.user_scopes[owner_id]

    def _next_uid(self) -> str:
        self._seq += 1
        return f"mem-{self._seq:04d}"

    def health_ping(self) -> bool:
        return True

    def integrity_check(self) -> bool:
        return True

    def list_scopes(self, owner_id: str = "default") -> dict[str, Any]:
        scopes = self._ensure_scopes(owner_id)
        items = [
            {"name": k, "description": v, "memory_count": 0, "created_at": "2026-06-01T00:00:00Z"}
            for k, v in sorted(scopes.items())
        ]
        return {"count": len(items), "scopes": items}

    def create_scope(self, owner_id: str, name: str, description: str = "") -> dict[str, Any]:
        scopes = self._ensure_scopes(owner_id)
        if name in scopes:
            raise ValueError(f"Scope '{name}' already exists")
        scopes[name] = description
        return {"created": True, "name": name, "description": description, "created_at": "2026-06-01T00:00:00Z"}

    def update_scope(self, owner_id: str, name: str, description: str) -> dict[str, Any]:
        scopes = self._ensure_scopes(owner_id)
        if name not in scopes:
            raise ValueError(f"Scope '{name}' not found")
        scopes[name] = description
        return {"updated": True, "name": name, "description": description}

    def merge_scope(self, owner_id: str, source_name: str, target_name: str) -> dict[str, Any]:
        scopes = self._ensure_scopes(owner_id)
        if target_name not in scopes:
            raise ValueError(f"Target scope '{target_name}' does not exist")
        updated = 0
        for e in self.entries.values():
            if e.get("owner_id") == owner_id and e["scope"] == source_name:
                e["scope"] = target_name
                updated += 1
        scopes.pop(source_name, None)
        return {"source_scope": source_name, "target_scope": target_name, "memories_updated": updated}

    def delete_scope(self, owner_id: str, name: str) -> dict[str, Any]:
        scopes = self._ensure_scopes(owner_id)
        if any(e.get("owner_id") == owner_id and e["scope"] == name for e in self.entries.values()):
            raise ValueError(f"Cannot delete scope '{name}'")
        scopes.pop(name, None)
        return {"deleted": True, "name": name}

    def validate_tags(self, raw_tags: list[str] | None, *, owner_id: str = "default") -> list[str]:
        if not raw_tags:
            return []
        allowed = self.user_tags.get(owner_id, {})
        missing = [t for t in raw_tags if t not in allowed]
        if missing:
            raise ValueError(f"Unknown tag(s): {missing}")
        return list(raw_tags)

    def create_tag(self, owner_id: str, tag: str, description: str = "") -> dict[str, Any]:
        tags = self.user_tags.setdefault(owner_id, {})
        if tag in tags:
            raise ValueError(f"Tag '{tag}' already exists")
        tags[tag] = description
        return {"created": True, "tag": tag, "description": description, "created_at": "2026-06-01T00:00:00Z"}

    def update_tag(self, owner_id: str, tag: str, description: str) -> dict[str, Any]:
        tags = self.user_tags.setdefault(owner_id, {})
        if tag not in tags:
            raise ValueError(f"Tag '{tag}' not found")
        tags[tag] = description
        return {"updated": True, "tag": tag, "description": description}

    def append(
        self,
        title: str,
        body: str,
        scope: str = "journal",
        ts: str | None = None,
        idempotency_key: str | None = None,
        src: str = "mcp",
        dedup_threshold: float | None = None,
        on_duplicate: str = "warn",
        tags: list[str] | None = None,
        owner_id: str = "legacy",
        visibility: str = "private",
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "append",
                {
                    "title": title,
                    "body": body,
                    "scope": scope,
                    "ts": ts,
                    "idempotency_key": idempotency_key,
                    "src": src,
                    "dedup_threshold": dedup_threshold,
                    "on_duplicate": on_duplicate,
                    "tags": tags,
                },
            )
        )
        if idempotency_key and idempotency_key in self.by_idem:
            uid = self.by_idem[idempotency_key]
            existing = self.entries[uid]
            return {"created": False, "reason": "idempotency_key", "uid": uid, "ts": existing["ts"], "scope": scope}
        uid = self._next_uid()
        entry = {
            "uid": uid,
            "ts": ts or "2026-06-01T00:00:00Z",
            "scope": scope,
            "owner_id": owner_id,
            "visibility": visibility,
            "title": title,
            "body": body,
            "src": src,
            "status": "active",
            "supersedes_uid": None,
            "superseded_by_uid": None,
            "tags": list(tags or []),
            "created_at": "2026-06-01T00:00:00Z",
        }
        self.entries[uid] = entry
        if idempotency_key:
            self.by_idem[idempotency_key] = uid
        return {"created": True, "uid": uid, "ts": entry["ts"], "scope": scope, "tags": entry["tags"]}

    def supersede(
        self,
        target_uid: str,
        title: str | None = None,
        body: str | None = None,
        scope: str | None = None,
        ts: str | None = None,
        tags: list[str] | None = None,
        attach_asset_uids: list[str] | None = None,
        detach_asset_uids: list[str] | None = None,
        replace_assets: bool = False,
        src: str = "mcp",
        visibility: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "supersede",
                {
                    "target_uid": target_uid,
                    "title": title,
                    "body": body,
                    "scope": scope,
                    "ts": ts,
                    "tags": tags,
                    "attach_asset_uids": attach_asset_uids,
                    "detach_asset_uids": detach_asset_uids,
                    "replace_assets": replace_assets,
                    "src": src,
                },
            )
        )
        old = self.entries[target_uid]
        new_uid = self._next_uid()
        old["status"] = "superseded"
        old["superseded_by_uid"] = new_uid
        new_entry = {
            **old,
            "uid": new_uid,
            "title": title if title is not None else old["title"],
            "body": body if body is not None else old["body"],
            "scope": scope if scope is not None else old["scope"],
            "ts": ts if ts is not None else old["ts"],
            "tags": list(tags) if tags is not None else list(old["tags"]),
            "status": "active",
            "supersedes_uid": target_uid,
            "superseded_by_uid": None,
            "src": src,
        }
        self.entries[new_uid] = new_entry
        return {"created": True, "uid": new_uid, "supersedes_uid": target_uid, "scope": new_entry["scope"]}

    def index(
        self,
        limit: int = 30,
        offset: int = 0,
        scope: str | None = None,
        include_superseded: bool = False,
        tag: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "index",
                {
                    "limit": limit,
                    "offset": offset,
                    "scope": scope,
                    "include_superseded": include_superseded,
                    "tag": tag,
                },
            )
        )
        rows = [
            e
            for e in self.entries.values()
            if (include_superseded or e["status"] == "active")
            and (scope is None or e["scope"] == scope)
            and (tag is None or tag in e["tags"])
        ]
        return {"total": len(rows), "entries": rows[offset : offset + limit], "scopes": {}}

    def digest(
        self,
        budget: int = 400,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(("digest", {"budget": budget}))
        return {"count": 0, "digest": []}

    def search(
        self,
        query: str,
        limit: int = 8,
        mode: str = "relevant",
        scope: str | None = None,
        include_superseded: bool = False,
        tag: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "search",
                {
                    "query": query,
                    "limit": limit,
                    "mode": mode,
                    "scope": scope,
                    "include_superseded": include_superseded,
                    "tag": tag,
                },
            )
        )
        return {"query": query, "mode": mode, "count": 0, "results": []}

    def get(
        self,
        uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        if uid not in self.entries:
            raise KeyError(f"Unknown memory uid: {uid}")
        e = dict(self.entries[uid])
        e["asset_links"] = [
            {"asset_uid": lk["asset_uid"], "role": lk["role"], "created_at": lk["created_at"]}
            for lk in self.links
            if lk["memory_uid"] == uid
        ]
        return e

    def around(
        self,
        uid: str,
        window: int = 2,
        include_superseded: bool = False,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(("around", {"uid": uid, "window": window, "include_superseded": include_superseded}))
        return {"uid": uid, "entries": [self.entries[uid]] if uid in self.entries else []}

    def related(
        self,
        uid: str,
        limit: int = 5,
        min_similarity: float = 0.35,
        include_superseded: bool = False,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "related",
                {
                    "uid": uid,
                    "limit": limit,
                    "min_similarity": min_similarity,
                    "include_superseded": include_superseded,
                },
            )
        )
        return {"uid": uid, "count": 0, "results": []}

    def link_asset(
        self,
        memory_uid: str,
        asset_uid: str,
        role: str = "attachment",
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(("link_asset", {"memory_uid": memory_uid, "asset_uid": asset_uid, "role": role}))
        if memory_uid not in self.entries:
            raise KeyError(f"Unknown memory uid: {memory_uid}")
        for lk in self.links:
            if lk["memory_uid"] == memory_uid and lk["asset_uid"] == asset_uid:
                lk["role"] = role
                return {"linked": True, "memory_uid": memory_uid, "asset_uid": asset_uid, "role": role}
        rec = {
            "memory_uid": memory_uid,
            "asset_uid": asset_uid,
            "role": role,
            "created_at": "2026-06-01T00:00:00Z",
        }
        self.links.append(rec)
        return {"linked": True, "memory_uid": memory_uid, "asset_uid": asset_uid, "role": role}

    def unlink_asset(
        self,
        memory_uid: str,
        asset_uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(("unlink_asset", {"memory_uid": memory_uid, "asset_uid": asset_uid}))
        before = len(self.links)
        self.links = [lk for lk in self.links if not (lk["memory_uid"] == memory_uid and lk["asset_uid"] == asset_uid)]
        return {"removed": before - len(self.links), "memory_uid": memory_uid, "asset_uid": asset_uid}

    def get_memory_links_for_asset(
        self,
        asset_uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for lk in self.links:
            if lk["asset_uid"] == asset_uid and lk["memory_uid"] in self.entries:
                e = self.entries[lk["memory_uid"]]
                out.append(
                    {
                        "uid": e["uid"],
                        "scope": e["scope"],
                        "title": e["title"],
                        "ts": e["ts"],
                        "role": lk["role"],
                        "status": e["status"],
                    }
                )
        return out

    def get_linked_asset_uids(self) -> set[str]:
        return {lk["asset_uid"] for lk in self.links}

    def list_tags(
        self,
        limit: int = 50,
        *,
        owner_id: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
        extra_tag_counts: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        self.calls.append(("list_tags", {"limit": limit, "owner_id": owner_id, "extra_tag_counts": extra_tag_counts}))
        tags = self.user_tags.get(owner_id or "default", {})
        all_names = sorted(set(tags.keys()) | set((extra_tag_counts or {}).keys()))
        items = [
            {
                "tag": t,
                "description": tags.get(t, ""),
                "memory_count": sum(1 for e in self.entries.values() if t in e["tags"]),
                "asset_count": (extra_tag_counts or {}).get(t, 0),
                "total_count": sum(1 for e in self.entries.values() if t in e["tags"])
                + (extra_tag_counts or {}).get(t, 0),
                "created_at": "2026-06-01T00:00:00Z",
            }
            for t in all_names
        ]
        return {"count": len(items[:limit]), "tags": items[:limit]}

    def merge_tag(self, owner_id: str, old_tag: str, new_tag: str) -> dict[str, Any]:
        self.calls.append(("merge_tag", {"owner_id": owner_id, "old_tag": old_tag, "new_tag": new_tag}))
        tags = self.user_tags.setdefault(owner_id, {})
        if new_tag not in tags:
            raise ValueError(f"Target tag '{new_tag}' does not exist")
        tags.pop(old_tag, None)
        return {"old_tag": old_tag, "new_tag": new_tag, "memories_updated": 1}

    def delete_tag(self, owner_id: str, tag: str) -> dict[str, Any]:
        self.calls.append(("delete_tag", {"owner_id": owner_id, "tag": tag}))
        self.user_tags.get(owner_id, {}).pop(tag, None)
        return {"tag": tag, "memories_updated": 1}

    def normalize_timestamps(self, *, dry_run: bool = False) -> dict[str, int]:
        return {"scanned": len(self.entries), "updated": 0, "pending": 0}

    def purge_asset_origin_memories(self, *, dry_run: bool = False) -> dict[str, int]:
        matched = [u for u, e in self.entries.items() if e.get("src") == "asset-origin" or e.get("scope") == "asset"]
        if not dry_run:
            for u in matched:
                self.entries.pop(u, None)
        return {"matched": len(matched), "deleted": 0 if dry_run else len(matched)}


class FakeAssetStore:
    """In-memory mock matching the frozen v0.4.0 AssetStore / PostgresAssetStore contract."""

    def __init__(self, tmp_dir: Path) -> None:
        self.root = tmp_dir
        self.root.mkdir(parents=True, exist_ok=True)
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.entries: dict[str, dict[str, Any]] = {}
        self.tokens: dict[str, tuple[Path, str]] = {}
        self._seq = 0

    def _next_uid(self) -> str:
        self._seq += 1
        return f"ast-{self._seq:04d}"

    def health_ping(self) -> bool:
        return True

    def integrity_check(self) -> bool:
        return True

    def save_upload(
        self,
        collection: str,
        filename: str,
        data: bytes,
        mime_type: str | None = None,
        *,
        owner_id: str = "default",
    ) -> dict[str, Any]:
        self.calls.append(
            ("save_upload", {"collection": collection, "filename": filename, "size": len(data), "mime_type": mime_type, "owner_id": owner_id})
        )
        rel = f"{owner_id}/{collection}/{filename}"
        full = self.root / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(data)
        resolved_mime = mime_type or ("text/plain" if filename.endswith(".txt") else "application/octet-stream")
        return {
            "rel_path": rel,
            "mime_type": resolved_mime,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
        }

    def register(
        self,
        title: str,
        collection: str,
        media_items: list[dict[str, Any]],
        description: str = "",
        tags: list[str] | None = None,
        ts: str | None = None,
        kind: str | None = None,
        owner_id: str = "legacy",
        visibility: str = "private",
        *,
        is_admin: bool = False,
        allow_collection_mismatch: bool = False,
        cleanup_on_error: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "register",
                {
                    "title": title,
                    "collection": collection,
                    "media_items": media_items,
                    "description": description,
                    "tags": tags,
                    "ts": ts,
                    "kind": kind,
                },
            )
        )
        uid = self._next_uid()
        resolved_kind = kind or ("code" if media_items and media_items[0].get("rel_path", "").endswith(".py") else "document")
        entry = {
            "uid": uid,
            "collection": collection,
            "kind": resolved_kind,
            "title": title,
            "description": description,
            "ts": ts or "2026-06-01T00:00:00Z",
            "tags": list(tags or []),
            "media_count": len(media_items),
            "media": [
                {
                    "media_id": i + 1,
                    "rel_path": m["rel_path"],
                    "mime_type": m.get("mime_type", "application/octet-stream"),
                    "role": m.get("role", "file"),
                }
                for i, m in enumerate(media_items)
            ],
        }
        self.entries[uid] = entry
        return {
            "uid": uid,
            "collection": collection,
            "kind": resolved_kind,
            "owner_id": owner_id,
            "visibility": visibility,
            "title": title,
            "ts": entry["ts"],
            "media_count": len(media_items),
            "tags": list(entry["tags"]),
        }

    def list_entries(
        self,
        collection: str | None = None,
        tag: str | None = None,
        kind: str | None = None,
        limit: int = 20,
        offset: int = 0,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(
            ("list_entries", {"collection": collection, "tag": tag, "kind": kind, "limit": limit, "offset": offset})
        )
        rows = [
            e
            for e in self.entries.values()
            if (collection is None or e["collection"] == collection)
            and (tag is None or tag in e["tags"])
            and (kind is None or e["kind"] == kind)
        ]
        return {
            "total": len(rows),
            "count": len(rows[offset : offset + limit]),
            "limit": limit,
            "offset": offset,
            "collections": {},
            "kinds": {},
            "entries": rows[offset : offset + limit],
        }

    def search(
        self,
        query: str,
        collection: str | None = None,
        kind: str | None = None,
        tag: str | None = None,
        limit: int = 10,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(
            ("search", {"query": query, "collection": collection, "kind": kind, "tag": tag, "limit": limit})
        )
        return {"query": query, "count": 0, "results": []}

    def get(
        self,
        uid: str,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        if uid not in self.entries:
            raise KeyError(f"Unknown asset uid: {uid}")
        return dict(self.entries[uid])

    def get_summaries_by_uids(
        self,
        uids: list[str],
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for uid in uids:
            if uid in self.entries:
                e = self.entries[uid]
                primary = e["media"][0] if e["media"] else {}
                out[uid] = {
                    "uid": e["uid"],
                    "collection": e["collection"],
                    "title": e["title"],
                    "kind": e["kind"],
                    "ts": e["ts"],
                    "media_count": e["media_count"],
                    "primary_media_id": primary.get("media_id"),
                    "primary_mime_type": primary.get("mime_type"),
                    "primary_rel_path": primary.get("rel_path"),
                }
        return out

    def list_all_minimal(self) -> list[dict[str, Any]]:
        return [
            {
                "uid": e["uid"],
                "collection": e["collection"],
                "title": e["title"],
                "description": e["description"],
                "kind": e["kind"],
                "ts": e["ts"],
            }
            for e in self.entries.values()
        ]

    def tag_counts(
        self,
        *,
        owner_id: str | None = None,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, int]:
        counts: dict[str, int] = {}
        for e in self.entries.values():
            for t in e["tags"]:
                counts[t] = counts.get(t, 0) + 1
        return counts

    def rename_tag(self, old_tag: str, new_tag: str, *, owner_id: str | None = None) -> int:
        self.calls.append(("rename_tag", {"old_tag": old_tag, "new_tag": new_tag, "owner_id": owner_id}))
        updated = 0
        for e in self.entries.values():
            if old_tag in e["tags"]:
                e["tags"] = sorted({new_tag if t == old_tag else t for t in e["tags"]})
                updated += 1
        return updated

    def delete_tag(self, tag: str, *, owner_id: str | None = None) -> int:
        self.calls.append(("delete_tag", {"tag": tag, "owner_id": owner_id}))
        updated = 0
        for e in self.entries.values():
            if tag in e["tags"]:
                e["tags"] = [t for t in e["tags"] if t != tag]
                updated += 1
        return updated

    def normalize_timestamps(self, *, dry_run: bool = False) -> dict[str, int]:
        return {"scanned": len(self.entries), "updated": 0, "pending": 0}

    def create_signed_token(
        self,
        media_id: int,
        public_only: bool = False,
        ttl: int | None = None,
        *,
        principal_id: str | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        return {"token": f"tok-{media_id}", "media_id": media_id, "expires_at": int(time.time()) + (ttl or 300)}

    def verify_signed_token(self, token: str) -> tuple[Path, str]:
        if token not in self.tokens:
            raise ValueError("Invalid token")
        return self.tokens[token]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _parse_sse_or_json(resp: httpx.Response) -> dict[str, Any]:
    ctype = resp.headers.get("content-type", "")
    if "application/json" in ctype:
        return resp.json()
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    raise AssertionError(f"Unexpected MCP response payload: {resp.text!r}")


def _mcp_call(client: httpx.Client, headers: dict[str, str], req_id: int, name: str, args: dict[str, Any]) -> dict[str, Any]:
    resp = client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}},
    )
    assert resp.status_code == 200
    return _parse_sse_or_json(resp)["result"]


def _start_test_server(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    max_upload_bytes: int = 2048,
    max_mcp_upload_bytes: int = 1024,
) -> tuple[uvicorn.Server, threading.Thread, str, str, FakeMemoryStore, FakeAssetStore]:
    port = _free_port()
    token = "v04-test-token"
    mem = FakeMemoryStore()
    ast = FakeAssetStore(tmp_path / "assets_root")
    monkeypatch.setattr(server_mod, "build_stores", lambda _settings, pool=None: (mem, ast, "mock"))
    settings = Settings(
        token=token,
        data_dir=tmp_path / "data",
        public_url=f"http://127.0.0.1:{port}",
        allowed_hosts=["127.0.0.1:*", "localhost:*"],
        host="127.0.0.1",
        port=port,
        max_upload_bytes=max_upload_bytes,
        max_mcp_upload_bytes=max_mcp_upload_bytes,
    )
    app = server_mod.build_app(settings)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(40):
        try:
            if httpx.get(f"{base}/healthz", timeout=1.0).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    else:
        raise RuntimeError("Test server failed to start")
    return server, thread, base, token, mem, ast


def _init_mcp_session(client: httpx.Client, token: str) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    init_resp = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "0.4"},
            },
        },
    )
    assert init_resp.status_code == 200
    mcp_headers = {**headers, "mcp-session-id": init_resp.headers["mcp-session-id"]}
    notif = client.post("/mcp", headers=mcp_headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert notif.status_code == 202
    return mcp_headers


def test_build_stores_passes_max_tags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class DummyMem:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            captured["args"] = args
            captured["kwargs"] = kwargs

    class DummyAst:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

    monkeypatch.setattr(server_mod, "MemoryStore", DummyMem)
    monkeypatch.setattr(server_mod, "AssetStore", DummyAst)
    monkeypatch.setattr(server_mod, "PostgresMemoryStore", DummyMem)
    monkeypatch.setattr(server_mod, "PostgresAssetStore", DummyAst)

    settings_sq = Settings(token="t", data_dir=tmp_path, max_tags=5)
    _, _, backend_sq = server_mod.build_stores(settings_sq)
    assert backend_sq == "sqlite"
    assert captured["kwargs"]["max_tags"] == 5

    captured.clear()
    settings_pg = Settings(
        token="t",
        data_dir=tmp_path,
        database_url="postgresql://user:pass@localhost/db",
        max_tags=12,
    )
    _, _, backend_pg = server_mod.build_stores(settings_pg)
    assert backend_pg == "postgres"
    assert captured["kwargs"]["max_tags"] == 12


def test_mcp_tools_per_user_scopes_tags_and_no_synthetic_assets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server, thread, base, token, mem, ast = _start_test_server(
        tmp_path,
        monkeypatch,
        max_mcp_upload_bytes=1024,
    )
    try:
        with httpx.Client(base_url=base, timeout=10.0) as client:
            health = client.get("/healthz").json()
            assert health == {"status": "ok"}

            mcp_headers = _init_mcp_session(client, token)

            # tools/list exposes all 24 tools (including vault_scopes, vault_scope_manage, vault_tag_manage)
            list_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            tools = _parse_sse_or_json(list_resp)["result"]["tools"]
            by_name = {t["name"]: t for t in tools}
            assert len(by_name) == 24
            assert "vault_scopes" in by_name
            assert "vault_scope_manage" in by_name
            assert "vault_tag_manage" in by_name
            assert "scope" in by_name["memory_append"]["inputSchema"]["required"]

            # Create allowed tags via vault_tag_manage
            tm_res = _mcp_call(client, mcp_headers, 25, "vault_tag_manage", {"action": "create", "tag": "design"})
            assert not tm_res.get("isError")
            tm_res2 = _mcp_call(client, mcp_headers, 26, "vault_tag_manage", {"action": "create", "tag": "spec"})
            assert not tm_res2.get("isError")

            # Standalone asset_upload does NOT create a synthetic origin memory
            up_res = _mcp_call(
                client,
                mcp_headers,
                3,
                "asset_upload",
                {
                    "filename": "notes.md",
                    "collection": "public",
                    "title": "Design Notes",
                    "description": "Draft spec",
                    "tags": ["design"],
                    "content_text": "# Hello clean vault\n",
                },
            )
            assert not up_res.get("isError")
            up_payload = json.loads(up_res["content"][0]["text"])
            assert up_payload["linked_memory_uid"] is None
            assert len(mem.entries) == 0
            assert up_payload["rel_path"] == "admin/public/notes.md"
            assert up_payload["size_bytes"] == len(b"# Hello clean vault\n")

            # asset_upload with unknown tag fails BEFORE saving file
            bad_tag_up = _mcp_call(
                client,
                mcp_headers,
                27,
                "asset_upload",
                {
                    "filename": "should-not-exist.md",
                    "collection": "public",
                    "tags": ["unknown-tag"],
                    "content_text": "nope",
                },
            )
            assert bad_tag_up.get("isError") is True
            assert not (tmp_path / "assets_root" / "admin" / "public" / "should-not-exist.md").exists()

            # asset_upload with multiline base64 & explicit memory_uid links cleanly
            explicit_mem = mem.append("Explicit Parent", "Parent body", scope="project", tags=["spec"])
            b64_data = base64.b64encode(b"print('ok')\n").decode("ascii")
            b64_multiline = b64_data[:6] + "\n" + b64_data[6:]
            up2 = _mcp_call(
                client,
                mcp_headers,
                4,
                "asset_upload",
                {
                    "filename": "run.py",
                    "collection": "public",
                    "memory_uid": explicit_mem["uid"],
                    "content_base64": b64_multiline,
                },
            )
            up2_payload = json.loads(up2["content"][0]["text"])
            assert up2_payload["linked_memory_uid"] == explicit_mem["uid"]
            assert up2_payload["kind"] == "code"

            # asset_upload validation errors
            for req_id, bad_args in [
                (5, {"filename": "a.txt"}),
                (6, {"filename": "a.txt", "content_text": "hi", "content_base64": "aGk="}),
                (7, {"filename": "a.txt", "content_base64": "not!valid!b64"}),
                (8, {"filename": "a.txt", "content_text": ""}),
                (9, {"filename": "big.txt", "content_text": "x" * 1025}),
            ]:
                err = _mcp_call(client, mcp_headers, req_id, "asset_upload", bad_args)
                assert err.get("isError") is True

            # memory_get enriches linked assets and skips missing deleted assets
            mem.link_asset(explicit_mem["uid"], "deleted-ghost-uid", role="reference")
            mg = _mcp_call(client, mcp_headers, 10, "memory_get", {"uid": explicit_mem["uid"]})
            mg_payload = json.loads(mg["content"][0]["text"])
            assert len(mg_payload["assets"]) == 1
            assert mg_payload["assets"][0]["uid"] == up2_payload["uid"]
            assert mg_payload["assets"][0]["role"] == "attachment"

            # asset_get enriches linked memories
            ag = _mcp_call(client, mcp_headers, 11, "asset_get", {"uid": up2_payload["uid"]})
            ag_payload = json.loads(ag["content"][0]["text"])
            assert len(ag_payload["memories"]) == 1
            assert ag_payload["memories"][0]["uid"] == explicit_mem["uid"]

            # asset_register does NOT create a synthetic memory when memory_uid omitted
            reg = _mcp_call(
                client,
                mcp_headers,
                12,
                "asset_register",
                {
                    "title": "Registered Item",
                    "collection": "public",
                    "media_items": [{"rel_path": "public/notes.md"}],
                    "kind": "document",
                },
            )
            reg_payload = json.loads(reg["content"][0]["text"])
            assert reg_payload["linked_memory_uid"] is None

            # memory_supersede forwards arguments cleanly
            sup = _mcp_call(
                client,
                mcp_headers,
                13,
                "memory_supersede",
                {
                    "target_uid": explicit_mem["uid"],
                    "body": "Revised body",
                    "tags": ["spec", "v2"],
                    "attach_asset_uids": [reg_payload["uid"]],
                },
            )
            sup_payload = json.loads(sup["content"][0]["text"])
            assert sup_payload["supersedes_uid"] == explicit_mem["uid"]

            # memory_link_asset verifies asset existence first
            bad_link = _mcp_call(
                client,
                mcp_headers,
                14,
                "memory_link_asset",
                {"memory_uid": sup_payload["uid"], "asset_uid": "nonexistent"},
            )
            assert bad_link.get("isError") is True

            ok_link = _mcp_call(
                client,
                mcp_headers,
                15,
                "memory_link_asset",
                {"memory_uid": sup_payload["uid"], "asset_uid": up_payload["uid"], "role": "attachment"},
            )
            assert not ok_link.get("isError")
            unlink = _mcp_call(
                client,
                mcp_headers,
                16,
                "memory_unlink_asset",
                {"memory_uid": sup_payload["uid"], "asset_uid": up_payload["uid"]},
            )
            assert json.loads(unlink["content"][0]["text"])["removed"] == 1

            # vault_scopes & vault_tags (includes asset_count!)
            vs = _mcp_call(client, mcp_headers, 28, "vault_scopes", {})
            assert json.loads(vs["content"][0]["text"])["count"] == 4
            vt = _mcp_call(client, mcp_headers, 17, "vault_tags", {"limit": 10})
            vt_payload = json.loads(vt["content"][0]["text"])
            assert vt_payload["count"] >= 1
            by_tag = {t["tag"]: t for t in vt_payload["tags"]}
            assert by_tag["design"]["asset_count"] == 1

            _mcp_call(client, mcp_headers, 18, "memory_index", {"include_superseded": True, "tag": "spec"})
            _mcp_call(client, mcp_headers, 19, "memory_search", {"query": "x", "include_superseded": True, "tag": "spec"})
            _mcp_call(client, mcp_headers, 20, "memory_around", {"uid": sup_payload["uid"], "include_superseded": True})
            _mcp_call(client, mcp_headers, 21, "memory_related", {"uid": sup_payload["uid"], "include_superseded": True})
            _mcp_call(client, mcp_headers, 22, "asset_list", {"kind": "code", "tag": "design"})
            _mcp_call(client, mcp_headers, 23, "asset_search", {"query": "run", "kind": "code", "tag": "design"})
    finally:
        server.should_exit = True
        thread.join(timeout=3)


def test_http_upload_limits_and_signed_download_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server, thread, base, token, _mem, ast = _start_test_server(
        tmp_path,
        monkeypatch,
        max_upload_bytes=1200,
    )
    try:
        # Prepare active & safe preview files for signed download tests
        html_file = tmp_path / "page.html"
        html_file.write_text("<script>alert(1)</script>", encoding="utf-8")
        svg_file = tmp_path / "icon.svg"
        svg_file.write_text("<svg xmlns='http://www.w3.org/2000/svg'/>", encoding="utf-8")
        png_file = tmp_path / "pic.png"
        png_file.write_bytes(b"\x89PNG\r\n\x1a\n")
        ast.tokens["tok-html"] = (html_file, "text/html")
        ast.tokens["tok-svg"] = (svg_file, "image/svg+xml")
        ast.tokens["tok-png"] = (png_file, "image/png")

        with httpx.Client(base_url=base, timeout=10.0) as client:
            auth = {"Authorization": f"Bearer {token}"}

            # Early Content-Length rejection -> 413
            r_early = client.post(
                "/assets/upload",
                headers=auth,
                data={"collection": "public"},
                files={"file": ("big.bin", b"A" * 1500, "application/octet-stream")},
            )
            assert r_early.status_code == 413
            assert r_early.json() == {"error": "payload_too_large", "max_bytes": 1200}

            # Post-read size rejection (via small spoofed Content-Length? Use ASGI TestClient for exact body check)
            r_html = client.get("/assets/signed/tok-html")
            assert r_html.status_code == 200
            assert r_html.headers["x-content-type-options"] == "nosniff"
            assert r_html.headers["cache-control"] == "private, no-store"
            assert r_html.headers["content-disposition"].startswith("attachment")
            assert r_html.headers["content-type"].startswith("application/octet-stream")
            assert r_html.headers["content-security-policy"] == "default-src 'none'; sandbox"

            r_svg = client.get("/assets/signed/tok-svg")
            assert r_svg.status_code == 200
            assert r_svg.headers["x-content-type-options"] == "nosniff"
            assert r_svg.headers["content-disposition"].startswith("attachment")
            assert r_svg.headers["content-type"].startswith("application/octet-stream")
            assert r_svg.headers["content-security-policy"] == "default-src 'none'; sandbox"

            r_png = client.get("/assets/signed/tok-png")
            assert r_png.status_code == 200
            assert r_png.headers["x-content-type-options"] == "nosniff"
            assert r_png.headers["cache-control"] == "private, no-store"
            assert r_png.headers["content-disposition"].startswith("inline")
            assert r_png.headers["content-security-policy"] == "default-src 'none'; sandbox"

            # memory_append requires explicit scope
            mcp_headers = _init_mcp_session(client, token)
            list_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            tools = {t["name"]: t for t in _parse_sse_or_json(list_resp)["result"]["tools"]}
            assert "scope" in tools["memory_append"]["inputSchema"]["required"]
    finally:
        server.should_exit = True
        thread.join(timeout=3)


def test_http_upload_post_read_limit_413(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify post-read body length check returns 413 even when Content-Length header is absent."""
    from starlette.testclient import TestClient

    mem = FakeMemoryStore()
    ast = FakeAssetStore(tmp_path / "assets_root")
    monkeypatch.setattr(server_mod, "build_stores", lambda _settings, pool=None: (mem, ast, "mock"))
    settings = Settings(token="tok", data_dir=tmp_path / "data", max_upload_bytes=1024, allowed_hosts=["127.0.0.1:*", "localhost:*"])
    app = server_mod.build_app(settings)

    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.post(
            "/assets/upload",
            headers={"Authorization": "Bearer tok"},
            data={"collection": "public"},
            files={"file": ("over.bin", b"Z" * 1025, "application/octet-stream")},
        )
        assert resp.status_code == 413
        assert resp.json() == {"error": "payload_too_large", "max_bytes": 1024}


def test_cli_scopes_tags_and_cleanup_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mem = FakeMemoryStore()
    ast = FakeAssetStore(tmp_path / "assets_root")

    monkeypatch.setattr(cli_mod, "build_stores", lambda _s, pool=None: (mem, ast, "sqlite"))

    # 1. scopes list / create / update / merge / delete
    assert cli_mod.main(["scopes", "list"]) == 0
    assert json.loads(capsys.readouterr().out)["count"] == 4
    assert cli_mod.main(["scopes", "create", "research", "--description", "Deep studies"]) == 0
    assert json.loads(capsys.readouterr().out)["created"] is True
    assert cli_mod.main(["scopes", "update", "research", "--description", "Updated studies"]) == 0
    assert json.loads(capsys.readouterr().out)["updated"] is True
    assert cli_mod.main(["scopes", "merge", "research", "technical"]) == 0
    assert json.loads(capsys.readouterr().out)["target_scope"] == "technical"

    # 2. tags create / list / merge / delete
    assert cli_mod.main(["tags", "create", "legacy-tag"]) == 0
    capsys.readouterr()
    assert cli_mod.main(["tags", "create", "modern-tag"]) == 0
    capsys.readouterr()
    ast.register(title="Asset", collection="public", media_items=[{"rel_path": "public/a.png"}], tags=["legacy-tag"])
    mem.append("Mem", "Body", scope="journal", tags=["legacy-tag"], owner_id="default")

    assert cli_mod.main(["tags", "list"]) == 0
    tags_list = json.loads(capsys.readouterr().out)
    assert tags_list["tags"][0]["asset_count"] == 1
    assert tags_list["tags"][0]["memory_count"] == 1

    assert cli_mod.main(["tags", "merge", "legacy-tag", "modern-tag"]) == 0
    merge_report = json.loads(capsys.readouterr().out)
    assert merge_report["assets_updated"] == 1

    assert cli_mod.main(["tags", "delete", "modern-tag"]) == 0
    del_report = json.loads(capsys.readouterr().out)
    assert del_report["assets_updated"] == 1

    # 3. purge-asset-origins & normalize-ts
    mem.append("Syn", "Synthetic", scope="asset", src="asset-origin")
    assert cli_mod.main(["purge-asset-origins", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["matched"] == 1
    assert cli_mod.main(["purge-asset-origins"]) == 0
    assert json.loads(capsys.readouterr().out)["deleted"] == 1
    assert cli_mod.main(["normalize-ts", "--dry-run"]) == 0
    assert "memory" in json.loads(capsys.readouterr().out)


def test_cli_migrate_sqlite_to_pg_legacy_and_v04_schemas(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from agent_vault_mcp.pg_asset_store import PostgresAssetStore
    from agent_vault_mcp.pg_memory_store import PostgresMemoryStore

    captured_rows: list[list[dict[str, Any]]] = []

    class FakePgMem(PostgresMemoryStore):
        def __init__(self) -> None:
            pass

        def import_rows(self, rows: list[dict[str, Any]]) -> dict[str, Any]:
            captured_rows.append(rows)
            return {"imported": len(rows)}

        def import_metadata(self, metadata: dict[str, Any]) -> dict[str, int]:
            return {}

        def backfill_embeddings(self, force: bool = False) -> int:
            return 0

        def stats(self) -> dict[str, Any]:
            return {"total": 1}

    class FakePgAst(PostgresAssetStore):
        def __init__(self) -> None:
            pass

        def import_entries(self, entries: list[dict[str, Any]]) -> dict[str, Any]:
            return {"imported": len(entries)}

        def backfill_embeddings(self, force: bool = False) -> int:
            return 0

        def stats(self) -> dict[str, Any]:
            return {"total": 0}

    monkeypatch.setenv("AGENT_VAULT_DATABASE_URL", "postgresql://u:p@localhost/db")
    monkeypatch.setattr(cli_mod, "build_stores", lambda _s, pool=None: (FakePgMem(), FakePgAst(), "postgres"))
    monkeypatch.setattr(cli_mod, "build_auth_store", lambda _s, pool=None: object())
    monkeypatch.setattr(cli_mod, "_import_pg_auth_tables", lambda _url, _payload: {})

    def _seed_sqlite(db_dir: Path, include_v04_cols: bool) -> None:
        db_dir.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(db_dir / "memory.db") as con:
            extra = ", status TEXT, supersedes_uid TEXT, superseded_by_uid TEXT" if include_v04_cols else ""
            con.execute(
                f"CREATE TABLE memory (id INTEGER PRIMARY KEY, uid TEXT, ts TEXT, scope TEXT, title TEXT, body TEXT, sha256 TEXT, idempotency_key TEXT, src TEXT, created_at TEXT{extra})"
            )
            if include_v04_cols:
                con.execute(
                    "INSERT INTO memory VALUES (1, 'u1', '2026-01-01', 'note', 'T', 'B', 'h', NULL, 'mcp', '2026-01-01T00:00:00Z', 'superseded', NULL, 'u2')"
                )
            else:
                con.execute(
                    "INSERT INTO memory VALUES (1, 'u0', '2026-01-01', 'note', 'T0', 'B0', 'h0', NULL, 'mcp', '2026-01-01T00:00:00Z')"
                )
        with sqlite3.connect(db_dir / "assets.db") as con:
            con.execute("CREATE TABLE asset_entry (id INTEGER PRIMARY KEY, uid TEXT, collection TEXT, title TEXT, description TEXT, ts TEXT, created_at TEXT)")
            con.execute("CREATE TABLE asset_media (id INTEGER PRIMARY KEY, entry_id INTEGER, role TEXT, label TEXT, rel_path TEXT, mime_type TEXT, sha256 TEXT, size_bytes INTEGER)")
            con.execute("CREATE TABLE asset_tag (entry_id INTEGER, tag TEXT)")

    legacy_dir = tmp_path / "legacy"
    _seed_sqlite(legacy_dir, include_v04_cols=False)
    assert cli_mod.main(["migrate-sqlite-to-pg", "--sqlite-dir", str(legacy_dir)]) == 0
    capsys.readouterr()
    assert "status" not in captured_rows[0][0]
    assert captured_rows[0][0]["uid"] == "u0"

    v04_dir = tmp_path / "v04"
    _seed_sqlite(v04_dir, include_v04_cols=True)
    assert cli_mod.main(["migrate-sqlite-to-pg", "--sqlite-dir", str(v04_dir)]) == 0
    capsys.readouterr()
    assert captured_rows[1][0]["status"] == "superseded"
    assert captured_rows[1][0]["superseded_by_uid"] == "u2"


def test_cmd_serve_disables_uvicorn_server_header(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import secrets

    captured: dict[str, Any] = {}
    monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENT_VAULT_TOKEN", secrets.token_urlsafe(12))
    monkeypatch.setenv("AGENT_VAULT_SIGNING_SECRET", secrets.token_urlsafe(12))
    monkeypatch.delenv("AGENT_VAULT_DATABASE_URL", raising=False)
    monkeypatch.setattr(cli_mod, "build_app", lambda _settings: object())
    monkeypatch.setattr(cli_mod.uvicorn, "run", lambda _app, **kwargs: captured.update(kwargs))

    assert cli_mod.main(["serve"]) == 0
    assert captured.get("server_header") is False
