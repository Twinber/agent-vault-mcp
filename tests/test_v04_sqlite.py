"""Comprehensive unit tests for v0.4.0 SQLite MemoryStore and AssetStore contracts."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest

from agent_vault_mcp.asset_store import AssetStore
from agent_vault_mcp.embeddings import EmbeddingError
from agent_vault_mcp.memory_store import MemoryStore


class FakeEmbedder:
    """Deterministic concept-axis embedder for offline semantic and graph tests."""

    dim = 4

    def __init__(self, model_name: str = "fake-v04") -> None:
        self.model_name = model_name

    @staticmethod
    def _vec(text: str) -> list[float]:
        low = text.lower()
        v = [0.05, 0.05, 0.05, 0.05]
        if any(w in low for w in ("deploy", "rollout", "release")):
            v[0] += 1.0
        if any(w in low for w in ("database", "sqlite", "postgres", "schema")):
            v[1] += 1.0
        if any(w in low for w in ("asset", "image", "video", "archive")):
            v[2] += 1.0
        if any(w in low for w in ("garden", "plant", "water")):
            v[3] += 1.0
        return v

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._vec(text)


class DownEmbedder:
    model_name = "down-v04"
    dim = 4

    def embed_documents(self, _texts: list[str]) -> list[list[float]]:
        raise EmbeddingError("offline")

    def embed_query(self, _text: str) -> list[float]:
        raise EmbeddingError("offline")


def _write_asset_file(
    root: Path, collection: str, name: str, data: bytes, owner_id: str = "default"
) -> dict[str, object]:
    dest = root / owner_id / collection / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return {
        "rel_path": f"{owner_id}/{collection}/{name}",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
    }


def test_memory_v03_migration_is_idempotent_and_preserves_fts(tmp_path: Path) -> None:
    db = tmp_path / "memory.db"
    # Simulate an existing v0.3.0 schema without status/supersedes_uid/superseded_by_uid
    with sqlite3.connect(str(db)) as con:
        con.executescript(
            """
            CREATE TABLE memory (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                uid             TEXT UNIQUE NOT NULL,
                ts              TEXT NOT NULL,
                scope           TEXT NOT NULL,
                title           TEXT NOT NULL,
                body            TEXT NOT NULL,
                sha256          TEXT UNIQUE NOT NULL,
                idempotency_key TEXT UNIQUE,
                src             TEXT NOT NULL DEFAULT 'mcp',
                created_at      TEXT NOT NULL
            );
            CREATE VIRTUAL TABLE memory_fts USING fts5(
                title, body, content='memory', content_rowid='id', tokenize='unicode61'
            );
            CREATE TRIGGER memory_ai AFTER INSERT ON memory BEGIN
                INSERT INTO memory_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
            END;
            CREATE TRIGGER memory_ad AFTER DELETE ON memory BEGIN
                INSERT INTO memory_fts(memory_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
            END;
            CREATE TRIGGER memory_au AFTER UPDATE ON memory BEGIN
                INSERT INTO memory_fts(memory_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
                INSERT INTO memory_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
            END;
            INSERT INTO memory (uid, ts, scope, title, body, sha256, src, created_at)
            VALUES ('legacy0001', '2026-01-10', 'note', 'Legacy Entry', 'Existing v03 searchable content.', 'hash-legacy-1', 'mcp', '2026-01-10T00:00:00+00:00');
            """
        )

    store1 = MemoryStore(db)
    store2 = MemoryStore(db)  # second init must be idempotent

    got = store2.get("legacy0001")
    assert got["status"] == "active"
    assert got["supersedes_uid"] is None
    assert got["superseded_by_uid"] is None
    assert got["tags"] == []
    assert got["asset_links"] == []

    # Existing row remains searchable via FTS5
    found = store2.search("searchable", mode="lexical")
    assert found["count"] == 1
    assert found["results"][0]["uid"] == "legacy0001"
    assert found["results"][0]["status"] == "active"

    # New inserts continue triggering FTS5 properly
    added = store1.append("Fresh Entry", "Brand new indexed term.", scope="journal")
    assert store2.search("indexed", mode="lexical")["results"][0]["uid"] == added["uid"]


def test_asset_v03_migration_backfills_kinds_idempotently(tmp_path: Path) -> None:
    db = tmp_path / "assets.db"
    root = tmp_path / "assets"
    root.mkdir()

    samples = [
        ("a000000001", "public", "diagram.png", "image/png", "image"),
        ("a000000002", "public", "clip.mp4", "video/mp4", "video"),
        ("a000000003", "public", "script.py", "text/x-python", "code"),
        ("a000000004", "public", "spec.pdf", "application/pdf", "document"),
        ("a000000005", "public", "bundle.zip", "application/zip", "archive"),
        ("a000000006", "public", "opaque.bin", "application/octet-stream", "other"),
    ]
    with sqlite3.connect(str(db)) as con:
        con.executescript(
            """
            CREATE TABLE asset_entry (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                uid         TEXT UNIQUE NOT NULL,
                collection  TEXT NOT NULL,
                title       TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                ts          TEXT NOT NULL,
                created_at  TEXT NOT NULL
            );
            CREATE TABLE asset_media (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                entry_id   INTEGER NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
                role       TEXT NOT NULL DEFAULT 'file',
                label      TEXT NOT NULL DEFAULT '',
                rel_path   TEXT NOT NULL,
                mime_type  TEXT NOT NULL,
                sha256     TEXT NOT NULL,
                size_bytes INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE asset_tag (
                entry_id INTEGER NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
                tag      TEXT NOT NULL,
                PRIMARY KEY (entry_id, tag)
            );
            CREATE VIRTUAL TABLE asset_fts USING fts5(
                title, description, collection, content='asset_entry', content_rowid='id', tokenize='unicode61'
            );
            CREATE TRIGGER asset_ai AFTER INSERT ON asset_entry BEGIN
                INSERT INTO asset_fts(rowid, title, description, collection)
                VALUES (new.id, new.title, new.description, new.collection);
            END;
            CREATE TRIGGER asset_ad AFTER DELETE ON asset_entry BEGIN
                INSERT INTO asset_fts(asset_fts, rowid, title, description, collection)
                VALUES('delete', old.id, old.title, old.description, old.collection);
            END;
            CREATE TRIGGER asset_au AFTER UPDATE ON asset_entry BEGIN
                INSERT INTO asset_fts(asset_fts, rowid, title, description, collection)
                VALUES('delete', old.id, old.title, old.description, old.collection);
                INSERT INTO asset_fts(rowid, title, description, collection)
                VALUES (new.id, new.title, new.description, new.collection);
            END;
            """
        )
        for uid, col, name, mime, _expected in samples:
            cur = con.execute(
                "INSERT INTO asset_entry (uid, collection, title, description, ts, created_at) VALUES (?, ?, ?, '', '2026-01-05', '2026-01-05T00:00:00+00:00')",
                (uid, col, name),
            )
            con.execute(
                "INSERT INTO asset_media (entry_id, role, label, rel_path, mime_type, sha256, size_bytes) VALUES (?, 'file', '', ?, ?, 'sha', 4)",
                (cur.lastrowid, f"{col}/{name}", mime),
            )

    AssetStore(db, root, "secret")
    store = AssetStore(db, root, "secret")

    for uid, _col, _name, _mime, expected in samples:
        assert store.get(uid)["kind"] == expected

    # Existing rows stay searchable via FTS5 after migration
    assert store.search("diagram", kind="image")["count"] == 1


def test_per_owner_strict_scopes_tags_and_utc_timestamps(tmp_path: Path) -> None:
    db = tmp_path / "memory.db"
    store = MemoryStore(db, max_tags=3)

    # Default scopes are lazily seeded per owner in English
    default_scopes = store.list_scopes("alice")
    assert [s["name"] for s in default_scopes["scopes"]] == ["journal", "personal", "project", "technical"]

    # Creating a scope for alice does not leak to bob
    store.create_scope("alice", "research", "Deep technical studies")
    assert "research" in {s["name"] for s in store.list_scopes("alice")["scopes"]}
    assert "research" not in {s["name"] for s in store.list_scopes("bob")["scopes"]}

    # Strict scope enforcement rejects unknown scopes
    with pytest.raises(ValueError, match="Unknown scope"):
        store.append("Bad scope", "Body.", scope="unknown", owner_id="alice")
    with pytest.raises(ValueError, match="Unknown scope"):
        store.append("Cross owner", "Body.", scope="research", owner_id="bob")

    # Cannot delete a scope in use; must merge first
    r_res = store.append("Study", "Notes.", scope="research", ts="2026-06-15T14:30:00+02:00", owner_id="alice")
    assert r_res["ts"] == "2026-06-15T12:30:00Z"
    with pytest.raises(ValueError, match="still reference it"):
        store.delete_scope("alice", "research")
    merged_sc = store.merge_scope("alice", "research", "technical")
    assert merged_sc["memories_updated"] == 1
    assert store.get(r_res["uid"])["scope"] == "technical"

    # Per-owner strict tags with suggestions and truncation
    store.create_tag("alice", "my-tag", "Sample tag")
    store.create_tag("alice", "api-v2", "API tag")
    store.create_tag("alice", "database", "DB tag")
    store.create_tag("alice", "extra", "Extra tag")

    r1 = store.append(
        "Tagged",
        "Body one.",
        scope="journal",
        ts="2026-06-16",
        tags=["  #My Tag ", "my-tag", "API_v2", "Database", "Extra"],
        owner_id="alice",
    )
    assert r1["ts"] == "2026-06-16T00:00:00Z"
    assert r1["tags"] == ["my-tag", "api-v2", "database"]
    assert r1["tags_truncated"] is True

    with pytest.raises(ValueError, match="database"):
        store.append("Typo tag", "Body.", scope="journal", tags=["databas"], owner_id="alice")
    # Bob cannot use Alice's tags
    with pytest.raises(ValueError, match="Unknown tag"):
        store.append("Cross tag", "Body.", scope="journal", tags=["database"], owner_id="bob")

    # Invalid timestamps are rejected
    with pytest.raises(ValueError, match="Invalid ISO-8601"):
        store.append("Bad ts", "Body.", scope="journal", ts="not-a-date", owner_id="alice")


def test_supersede_chain_asset_inheritance_and_active_filtering(tmp_path: Path) -> None:
    store = MemoryStore(
        tmp_path / "memory.db",
        embedder=FakeEmbedder(),
        dedup_threshold=0.90,
    )
    store.create_tag("default", "release")
    store.create_tag("default", "alpha")
    store.create_tag("default", "final")
    store.create_tag("default", "garden")

    v1 = store.append(
        title="Rollout plan v1",
        body="Initial deploy rollout window on Tuesday.",
        scope="technical",
        ts="2026-03-01",
        tags=["release", "alpha"],
    )
    store.append(
        title="Garden log",
        body="Water plants on the terrace.",
        scope="journal",
        ts="2026-03-02",
        tags=["garden"],
    )
    store.link_asset(v1["uid"], "asset_origin_1", role="origin")
    store.link_asset(v1["uid"], "asset_drop_2", role="reference")

    # Supersede with inherited defaults, updated tags, and asset diff
    v2 = store.supersede(
        v1["uid"],
        body="Updated deploy rollout window moved to Wednesday.",
        tags=None,
        attach_asset_uids=["asset_new_3"],
        detach_asset_uids=["asset_drop_2"],
    )
    assert v2["created"] is True
    assert v2["supersedes_uid"] == v1["uid"]
    assert v2["ts"] == "2026-03-01T00:00:00Z"
    assert v2["scope"] == "technical"
    assert v2["title"] == "Rollout plan v1"
    assert v2["tags"] == ["alpha", "release"]
    assert v2["asset_uids"] == ["asset_new_3", "asset_origin_1"]

    old = store.get(v1["uid"])
    assert old["status"] == "superseded"
    assert old["superseded_by_uid"] == v2["uid"]
    assert [lk["asset_uid"] for lk in store.get_asset_links(v2["uid"])] == ["asset_new_3", "asset_origin_1"]
    # Origin role preserved on inherited asset link
    roles = {lk["asset_uid"]: lk["role"] for lk in store.get_asset_links(v2["uid"])}
    assert roles["asset_origin_1"] == "origin"
    assert roles["asset_new_3"] == "attachment"

    # Reject superseding an already superseded memory
    with pytest.raises(ValueError, match=v2["uid"]):
        store.supersede(v1["uid"], body="Branch attempt")

    # Supersede with identical (scope, title, body) changing only tags & replacing assets
    v3 = store.supersede(
        v2["uid"],
        tags=["release", "final"],
        attach_asset_uids=["asset_only_4"],
        replace_assets=True,
    )
    assert v3["created"] is True
    assert v3["asset_uids"] == ["asset_only_4"]
    assert v3["tags"] == ["release", "final"]
    assert v3["sha256"] != v2["sha256"]

    # Clearing tags explicitly with tags=[]
    v4 = store.supersede(v3["uid"], body="Deploy rollout complete.", tags=[])
    assert v4["tags"] == []

    # Default search, index, digest, and around exclude superseded memories
    lex = store.search("rollout", mode="lexical")
    assert [r["uid"] for r in lex["results"]] == [v4["uid"]]
    lex_all = store.search("rollout", mode="lexical", include_superseded=True)
    assert {r["uid"] for r in lex_all["results"]} == {v1["uid"], v2["uid"], v3["uid"], v4["uid"]}

    sem = store.search("deploy", mode="semantic")
    assert sem["results"][0]["uid"] == v4["uid"]
    assert {v1["uid"], v2["uid"], v3["uid"]}.isdisjoint({r["uid"] for r in sem["results"]})
    hyb = store.search("deploy", mode="hybrid")
    assert hyb["results"][0]["uid"] == v4["uid"]
    assert {v1["uid"], v2["uid"], v3["uid"]}.isdisjoint({r["uid"] for r in hyb["results"]})

    idx = store.index()
    assert idx["total"] == 2
    assert {e["uid"] for e in idx["entries"]} == {v4["uid"], idx["entries"][0]["uid"]}
    assert all(e["status"] == "active" for e in idx["entries"])

    idx_all = store.index(include_superseded=True)
    assert idx_all["total"] == 5

    dig = store.digest(budget=400)
    assert all(item["uid"] not in {v1["uid"], v2["uid"], v3["uid"]} for item in dig["digest"])

    # around() always keeps target even if target is superseded, but omits other superseded rows
    around_v1 = store.around(v1["uid"], window=3, include_superseded=False)
    around_uids = [e["uid"] for e in around_v1["entries"]]
    assert v1["uid"] in around_uids
    assert v2["uid"] not in around_uids
    assert v4["uid"] in around_uids

    # stats() reports lifecycle and asset_link counts
    st = store.stats()
    assert st["total"] == 5
    assert st["active"] == 2
    assert st["superseded"] == 3
    assert st["asset_links"] == 6


def test_semantic_dedup_weave_and_related_ignore_superseded(tmp_path: Path) -> None:
    store = MemoryStore(
        tmp_path / "memory.db",
        embedder=FakeEmbedder(),
        dedup_threshold=0.90,
    )
    m1 = store.append("SQLite schema v1", "Database migration draft.", scope="technical")
    m1_new = store.supersede(m1["uid"], title="Garden journal", body="Water the plants daily.", scope="journal")
    # Now there is NO active database memory — semantic dedup skip must NOT trigger against m1
    m2 = store.append(
        "SQLite schema v2",
        "Database table design.",
        scope="technical",
        on_duplicate="skip",
    )
    assert m2["created"] is True

    m3 = store.append(
        "Postgres schema",
        "Database indexing plan.",
        scope="technical",
        on_duplicate="allow",
    )
    assert m3["created"] is True

    woven = store.weave(top_k=5, min_similarity=0.80)
    assert woven["memories_scanned"] == 3  # m1_new, m2, m3 (m1 excluded)

    rel = store.related(m2["uid"], limit=5, min_similarity=0.80)
    rel_uids = {r["uid"] for r in rel["related"]}
    assert m3["uid"] in rel_uids
    assert m1["uid"] not in rel_uids
    assert m1_new["uid"] not in rel_uids

    # DownEmbedder supersede still commits cleanly
    down_store = MemoryStore(tmp_path / "memory.db", embedder=DownEmbedder())
    m4 = down_store.supersede(m3["uid"], body="Postgres schema finalized.")
    assert m4["created"] is True
    assert m4["embedded"] is False


def test_asset_links_index_top_tags_and_tag_governance(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    store.create_tag("default", "python")
    store.create_tag("default", "pythn")
    store.create_tag("default", "shared")
    store.create_tag("default", "secret-only")
    store.create_tag("default", "sql")

    a = store.append("Alpha note", "Alpha content.", scope="journal", tags=["python", "pythn", "shared"])
    b = store.append("Beta note", "Beta content.", scope="personal", visibility="private", tags=["python", "secret-only"])
    store.append("Gamma note", "Gamma content.", scope="journal", tags=["sql"])

    idx_other = store.index(principal_id="other-user")
    other_top = {item["tag"]: item["count"] for item in idx_other["top_tags"]}
    assert "secret-only" not in other_top

    idx_all = store.index(tag="PYTHON")
    assert idx_all["count"] == 2
    assert {e["uid"] for e in idx_all["entries"]} == {a["uid"], b["uid"]}

    s_tag = store.search("content", mode="lexical", tag=" #Shared ")
    assert [r["uid"] for r in s_tag["results"]] == [a["uid"]]

    link_res = store.link_asset(a["uid"], "asset_1", role="reference")
    assert link_res["linked"] is True
    assert link_res["role"] == "reference"
    store.link_asset(b["uid"], "asset_1", role="attachment")
    with pytest.raises(ValueError, match="role"):
        store.link_asset(a["uid"], "asset_2", role="invalid")

    assert store.get_linked_asset_uids() == {"asset_1"}
    rev = store.get_memory_links_for_asset("asset_1")
    assert len(rev) == 2
    by_uid = {item["uid"]: item for item in rev}
    assert by_uid[b["uid"]]["visibility"] == "private"
    assert "is_private" not in by_uid[b["uid"]]
    assert by_uid[a["uid"]]["role"] == "reference"

    assert store.unlink_asset(a["uid"], "asset_1")["unlinked"] is True
    assert store.unlink_asset(a["uid"], "asset_1")["unlinked"] is False
    assert store.get_asset_links(a["uid"]) == []

    # Tag governance: list_tags (combined memory + asset counts), merge_tag, delete_tag
    listed = store.list_tags(owner_id="default", extra_tag_counts={"python": 2, "docs": 1})
    by_tag = {item["tag"]: item for item in listed["tags"]}
    assert by_tag["python"]["memory_count"] == 2
    assert by_tag["python"]["asset_count"] == 2
    assert by_tag["python"]["total_count"] == 4
    assert by_tag["docs"]["asset_count"] == 1

    merged = store.merge_tag("default", "pythn", "python")
    assert merged["memories_updated"] == 1
    assert store.get(a["uid"])["tags"] == ["python", "shared"]

    deleted = store.delete_tag("default", "sql")
    assert deleted["memories_updated"] == 1
    assert "sql" not in {t["tag"] for t in store.list_tags(owner_id="default")["tags"]}

    # purge_asset_origin_memories dry-run and live
    store.create_scope("default", "asset", "Legacy synthetic origin")
    syn = store.append("Legacy photo", "Synthetic origin", scope="asset", src="asset-origin")
    dry = store.purge_asset_origin_memories(dry_run=True)
    assert dry == {"matched": 1, "deleted": 0}
    purged = store.purge_asset_origin_memories(dry_run=False)
    assert purged == {"matched": 1, "deleted": 1}
    with pytest.raises(ValueError, match="not found"):
        store.get(syn["uid"])


def test_asset_store_v04_kinds_tags_pagination_and_helpers(tmp_path: Path) -> None:
    root = tmp_path / "assets"
    store = AssetStore(tmp_path / "assets.db", root, "signing-secret")

    img_meta = _write_asset_file(root, "public", "photo.png", b"\x89PNG\r\n\x1a\n")
    doc_meta = _write_asset_file(root, "private", "notes.md", b"# Private Notes\n")
    code_meta = _write_asset_file(root, "public", "tool.py", b"print('hi')\n")

    a1 = store.register(
        title="Sample Photo",
        collection="public",
        media_items=[img_meta],
        description="A reference image.",
        tags=["#Photo Shot", "photo-shot", "UI_Asset"],
        ts="2026-04-01",
    )
    assert a1["kind"] == "image"
    assert a1["tags"] == ["photo-shot", "ui-asset"]

    # Same-second identical upload must not collide on uid
    a1_dup = store.register(
        title="Sample Photo",
        collection="public",
        media_items=[img_meta],
        tags=["photo-shot"],
        ts="2026-04-01",
    )
    assert a1_dup["uid"] != a1["uid"]

    a2 = store.register(
        title="Design Spec",
        collection="private",
        media_items=[doc_meta],
        description="Internal markdown spec.",
        tags=["docs", "photo-shot"],
        ts="2026-04-02",
    )
    assert a2["kind"] == "document"

    a3 = store.register(
        title="Helper Script",
        collection="public",
        media_items=[code_meta],
        description="Python automation script.",
        tags=["scripts"],
        ts="2026-04-03",
        kind="code",
    )
    assert a3["kind"] == "code"

    with pytest.raises(ValueError, match="Invalid asset kind"):
        store.register(
            title="Bad Kind",
            collection="public",
            media_items=[code_meta],
            kind="hologram",
        )

    # list_entries returns unfiltered collections/kinds, filtered total, and cap up to 100
    lst = store.list_entries(kind="image", limit=200)
    assert lst["limit"] == 100
    assert lst["total"] == 2
    assert lst["count"] == 2
    assert lst["collections"]["public"] == 3
    assert lst["collections"]["private"] == 1
    assert lst["kinds"]["image"] == 2
    assert all(e["kind"] == "image" for e in lst["entries"])
    assert "photo-shot" in lst["entries"][0]["tags"]

    lst_tag = store.list_entries(tag="#Photo Shot")
    assert lst_tag["total"] == 3

    # search filters by kind and tag
    srch = store.search("spec", kind=a2["kind"], tag="docs")
    assert srch["count"] == 1
    assert srch["results"][0]["uid"] == a2["uid"]
    assert srch["results"][0]["tags"] == ["docs", "photo-shot"]

    # get_summaries_by_uids
    summaries = store.get_summaries_by_uids([a1["uid"], a2["uid"], "missing"])
    assert set(summaries.keys()) == {a1["uid"], a2["uid"]}
    assert summaries[a1["uid"]]["kind"] == "image"
    assert summaries[a1["uid"]]["primary_media_id"] is not None
    assert "is_private" not in summaries[a2["uid"]]

    # list_all_minimal ordered chronologically
    minimal = store.list_all_minimal()
    assert len(minimal) == 4
    assert minimal[0]["ts"] == "2026-04-01T00:00:00Z"
    assert minimal[-1]["uid"] == a3["uid"]

    # tag_counts & rename_tag avoiding PK conflicts
    assert store.tag_counts()["photo-shot"] == 3
    affected = store.rename_tag("photo-shot", "ui-asset")
    assert affected == 3
    assert "photo-shot" not in store.tag_counts()
    assert store.tag_counts()["ui-asset"] == 3
