"""Dialect-neutral domain helpers shared by SQLite and PostgreSQL memory stores."""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from typing import Any

from .embeddings import EmbeddingProvider, normalize_vector
from .multiuser import DEFAULT_OWNER_ID, can_read, can_write
from .taxonomy import normalize_tag, suggest_similar_tags

SEARCH_MODES = ("relevant", "recent", "lexical", "semantic", "hybrid")
DUPLICATE_POLICIES = ("warn", "skip", "allow")


def escape_like(value: str) -> str:
    """Escape SQL LIKE wildcards (%, _, \\) using backslash as the ESCAPE character."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def snippet(text: str, max_words: int = 28) -> str:
    words = text.split()
    if len(words) <= max_words:
        return " ".join(words)
    return " ".join(words[:max_words]) + "..."


def embedding_text(title: str, body: str) -> str:
    return f"{title}\n\n{body}"


def build_unknown_scope_error(clean_scope: str, allowed_rows: Sequence[Mapping[str, Any]]) -> ValueError:
    allowed_desc = "; ".join(
        f"{r['name']} ({r['description']})" if r["description"] else str(r["name"])
        for r in allowed_rows
    )
    return ValueError(
        f"Unknown scope '{clean_scope}'. Allowed scopes for this account: {allowed_desc}. "
        "Ask the user for confirmation before creating a new scope."
    )


def validate_tags_against_allowed(
    normalized: list[str],
    allowed_list: list[str],
) -> None:
    """Raise ValueError with close-match suggestions if any normalized tag is not allowed."""
    allowed_set = set(allowed_list)
    missing = [t for t in normalized if t not in allowed_set]
    if not missing:
        return
    details: list[str] = []
    for t in missing:
        sugg = suggest_similar_tags(t, allowed_list, limit=3)
        if sugg:
            details.append(f"'{t}' (did you mean: {', '.join(sugg)}?)")
        else:
            details.append(f"'{t}'")
    sample = ", ".join(allowed_list[:20]) if allowed_list else "(none yet)"
    raise ValueError(
        f"Unknown tag(s): {'; '.join(details)}. "
        f"Allowed tags for this account: {sample}. "
        "Ask the user for confirmation before creating a new tag."
    )


def check_memory_read_access(
    row: Any,
    principal_id: str | None,
    grants: Mapping[str, str],
    *,
    is_admin: bool,
) -> None:
    if is_admin or not principal_id:
        return
    if not can_read(
        str(row["owner_id"]),
        str(row["visibility"]),
        principal_id,
        dict(grants),
        is_admin=is_admin,
    ):
        raise PermissionError("Access denied to memory")


def check_memory_write_access(
    row: Any,
    principal_id: str | None,
    grants: Mapping[str, str],
    *,
    is_admin: bool,
) -> None:
    if is_admin or not principal_id:
        return
    if not can_write(
        str(row["owner_id"]),
        str(row["visibility"]),
        principal_id,
        dict(grants),
        is_admin=is_admin,
    ):
        raise PermissionError("Write access denied to memory")


def safe_embed_one(
    embedder: EmbeddingProvider | None,
    text: str,
    logger: logging.Logger,
    context_label: str = "memory write",
) -> list[float] | None:
    if embedder is None:
        return None
    try:
        raw = embedder.embed_documents([text])[0]
        return normalize_vector(raw)
    except Exception as exc:
        logger.warning("Embedding unavailable during %s: %s", context_label, exc)
        return None


def build_memory_result_item(
    row: Mapping[str, Any],
    tags: Sequence[str] | None = None,
) -> dict[str, Any]:
    return {
        "uid": row["uid"],
        "ts": row["ts"],
        "scope": row["scope"],
        "status": row["status"] if "status" in row.keys() else "active",
        "owner_id": row["owner_id"] if "owner_id" in row.keys() else DEFAULT_OWNER_ID,
        "visibility": row["visibility"] if "visibility" in row.keys() else "private",
        "title": row["title"],
        "snippet": snippet(row["body"]),
        "tags": list(tags) if tags is not None else [],
    }


def shape_digest_payload(
    *,
    recent_rows: Sequence[Any],
    serendipity_row: Any | None,
    tags_map: Mapping[str, list[str]],
    clamped_budget: int,
) -> dict[str, Any]:
    char_limit = clamped_budget * 4
    items: list[dict[str, Any]] = []
    used_chars = 0

    def _append_item(row: Mapping[str, Any], role: str) -> None:
        nonlocal used_chars
        text = snippet(row["body"], max_words=35)
        entry = {
            "role": role,
            "uid": row["uid"],
            "ts": row["ts"],
            "scope": row["scope"],
            "owner_id": row["owner_id"],
            "visibility": row["visibility"],
            "title": row["title"],
            "snippet": text,
            "tags": tags_map.get(str(row["uid"]), []),
        }
        cost = len(row["title"]) + len(text) + 32
        if not items or used_chars + cost <= char_limit:
            items.append(entry)
            used_chars += cost

    if serendipity_row is not None:
        _append_item(serendipity_row, "serendipity")
    for row in recent_rows:
        _append_item(row, "recent")

    return {"budget": clamped_budget, "count": len(items), "digest": items}


def shape_graph_edges(
    link_rows: Sequence[Any],
    uid_by_id: Mapping[int, str],
    clamped_per_node: int,
) -> list[dict[str, Any]]:
    per_src_count: dict[int, int] = {}
    edge_map: dict[tuple[str, str], float] = {}
    for lr in link_rows:
        src_id = int(lr["src_id"])
        dst_id = int(lr["dst_id"])
        if src_id == dst_id:
            continue
        cnt = per_src_count.get(src_id, 0)
        if cnt >= clamped_per_node:
            continue
        per_src_count[src_id] = cnt + 1
        u = uid_by_id.get(src_id)
        v = uid_by_id.get(dst_id)
        if not u or not v:
            continue
        pair = (u, v) if u < v else (v, u)
        sim = round(float(lr["similarity"] or 0.0), 4)
        if sim > edge_map.get(pair, 0.0):
            edge_map[pair] = sim
    return [
        {"source": a, "target": b, "similarity": sim}
        for (a, b), sim in sorted(edge_map.items(), key=lambda kv: -kv[1])
    ]


def merge_tag_list_counts(
    *,
    tag_rows: Sequence[Any],
    mem_counts: Mapping[str, int],
    extra_tag_counts: Mapping[str, int] | None,
    limit: int,
) -> dict[str, Any]:
    asset_counts: dict[str, int] = {}
    for raw_t, cnt in (extra_tag_counts or {}).items():
        nt = normalize_tag(raw_t)
        if nt:
            asset_counts[nt] = asset_counts.get(nt, 0) + int(cnt)

    by_tag: dict[str, dict[str, Any]] = {}
    for r in tag_rows:
        t = str(r["tag"])
        mc = mem_counts.get(t, 0)
        ac = asset_counts.get(t, 0)
        by_tag[t] = {
            "tag": t,
            "description": str(r["description"]),
            "memory_count": mc,
            "asset_count": ac,
            "total_count": mc + ac,
            "created_at": str(r["created_at"]),
        }
    for t in set(mem_counts.keys()) | set(asset_counts.keys()):
        if t not in by_tag:
            mc = mem_counts.get(t, 0)
            ac = asset_counts.get(t, 0)
            by_tag[t] = {
                "tag": t,
                "description": "",
                "memory_count": mc,
                "asset_count": ac,
                "total_count": mc + ac,
                "created_at": "",
            }

    items = list(by_tag.values())
    items.sort(key=lambda item: (-int(item["total_count"]), str(item["tag"])))
    items = items[:limit]
    return {"count": len(items), "tags": items}
