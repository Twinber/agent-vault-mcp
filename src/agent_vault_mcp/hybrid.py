"""Reciprocal Rank Fusion (RRF) helper for hybrid lexical + vector search."""

from __future__ import annotations

from typing import Any


def fuse_rrf(
    lexical_rows: list[dict[str, Any]],
    vector_rows: list[dict[str, Any]],
    limit: int,
    k: int = 60,
    key: str = "uid",
) -> list[dict[str, Any]]:
    """Fuse ranked lexical and vector result lists using Reciprocal Rank Fusion."""
    merged: dict[str, dict[str, Any]] = {}

    for rank, row in enumerate(lexical_rows, start=1):
        uid = str(row[key])
        item = merged.setdefault(uid, dict(row))
        item["_rrf"] = float(item.get("_rrf", 0.0)) + 1.0 / (k + rank)
        item.setdefault("_matched", []).append("lexical")

    for rank, row in enumerate(vector_rows, start=1):
        uid = str(row[key])
        item = merged.setdefault(uid, dict(row))
        item["_rrf"] = float(item.get("_rrf", 0.0)) + 1.0 / (k + rank)
        item.setdefault("_matched", []).append("vector")
        if "vector_similarity" in row:
            item["vector_similarity"] = row["vector_similarity"]

    ranked = sorted(
        merged.values(),
        key=lambda r: (r["_rrf"], str(r.get("ts", ""))),
        reverse=True,
    )[:limit]

    results: list[dict[str, Any]] = []
    for row in ranked:
        row["score"] = round(float(row.pop("_rrf")), 6)
        row["matched_by"] = row.pop("_matched")
        results.append(row)
    return results
