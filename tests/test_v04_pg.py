"""PostgreSQL + pgvector parity tests for the v0.4.0 controlled taxonomy, supersede & asset-link contract."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import psycopg
import pytest

from agent_vault_mcp.pg_asset_store import PostgresAssetStore
from agent_vault_mcp.pg_memory_store import PostgresMemoryStore

TEST_DB_URL = os.environ.get("AGENT_VAULT_TEST_DATABASE_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not TEST_DB_URL,
    reason="AGENT_VAULT_TEST_DATABASE_URL is not set",
)


class FakeEmbedder:
    """Deterministic concept-axis embedder for offline pgvector parity tests."""

    dim = 4

    def __init__(self, model_name: str = "fake-pg-v1") -> None:
        self.model_name = model_name

    @staticmethod
    def _vec(text: str) -> list[float]:
        low = text.lower()
        v = [0.05, 0.05, 0.05, 0.05]
        if any(w in low for w in ("deploy", "release", "rollout", "pipeline")):
            v[0] += 1.0
        if any(w in low for w in ("database", "postgres", "sql", "schema")):
            v[1] += 1.0
        if any(w in low for w in ("audio", "song", "melody", "voice")):
            v[2] += 1.0
        if any(w in low for w in ("image", "diagram", "render", "chart")):
            v[3] += 1.0
        return v

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._vec(text)


class DownEmbedder:
    """Stub embedder simulating an unreachable embedding service."""

    model_name = "down-pg-v1"
    dim = 4

    def embed_documents(self, _texts: list[str]) -> list[list[float]]:
        raise RuntimeError("embedding endpoint down")

    def embed_query(self, _text: str) -> list[float]:
        raise RuntimeError("embedding endpoint down")


def _schema_url(base_url: str, schema: str) -> str:
    parsed = urlparse(base_url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    params["options"] = f"-csearch_path={schema},public"
    return urlunparse(parsed._replace(query=urlencode(params)))


@pytest.fixture()
def pg_schema_url() -> Iterator[str]:
    schema = f"avm_v04_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute("CREATE EXTENSION IF NOT EXISTS vector")
        con.execute(f'CREATE SCHEMA "{schema}"')
    try:
        yield _schema_url(TEST_DB_URL, schema)
    finally:
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def _make_asset_file(
    root: Path, col: str, name: str, data: bytes, mime: str | None = None, owner_id: str = "default"
) -> dict:
    store_dir = root / owner_id / col
    store_dir.mkdir(parents=True, exist_ok=True)
    path = store_dir / name
    path.write_bytes(data)
    rel = path.relative_to(root).as_posix()
    item: dict = {"rel_path": rel, "role": "file", "label": name}
    if mime:
        item["mime_type"] = mime
    return item


def test_memory_schema_migration_from_v03_is_idempotent(pg_schema_url: str) -> None:
    with psycopg.connect(pg_schema_url, autocommit=True) as con:
        con.execute(
            """
            CREATE TABLE memory (
                id              BIGSERIAL PRIMARY KEY,
                uid             TEXT UNIQUE NOT NULL,
                ts              TEXT NOT NULL,
                scope           TEXT NOT NULL,
                title           TEXT NOT NULL,
                body            TEXT NOT NULL,
                sha256          TEXT UNIQUE NOT NULL,
                idempotency_key TEXT UNIQUE,
                src             TEXT NOT NULL DEFAULT 'mcp',
                created_at      TEXT NOT NULL,
                tsv             TSVECTOR GENERATED ALWAYS AS (
                    setweight(to_tsvector('simple', coalesce(title, '')), 'A') ||
                    setweight(to_tsvector('simple', coalesce(body, '')), 'B')
                ) STORED,
                embedding       vector(4),
                embedding_model TEXT
            );
            """
        )
        con.execute(
            """
            INSERT INTO memory (uid, ts, scope, title, body, sha256, src, created_at)
            VALUES ('legacy0001', '2026-01-01', 'note', 'Legacy note', 'Old v03 record.', 'sha-legacy-1', 'mcp', '2026-01-01T00:00:00+00:00')
            """
        )

    store = PostgresMemoryStore(pg_schema_url, embedding_dim=4)
    # Re-initializing must be completely idempotent
    store2 = PostgresMemoryStore(pg_schema_url, embedding_dim=4)

    got = store2.get("legacy0001")
    assert got["status"] == "active"
    assert got["supersedes_uid"] is None
    assert got["superseded_by_uid"] is None
    assert got["tags"] == []
    assert got["asset_links"] == []

    stats = store.stats()
    assert stats["total"] == 1
    assert stats["active"] == 1
    assert stats["superseded"] == 0
    assert stats["asset_links"] == 0


def test_memory_scope_and_tag_policies(pg_schema_url: str) -> None:
    guided = PostgresMemoryStore(
        pg_schema_url,
        embedding_dim=4,
        allowed_scopes={"note", "decision"},
        scope_policy="guided",
        tag_policy="guided",
        max_tags=3,
    )
    res = guided.append(
        title="Custom scope memory",
        body="Testing guided taxonomy warnings.",
        scope="experimental",
        tags=["#Release Notes", "release-notes", "CI/CD", "Extra Tag", "Overflow"],
    )
    assert res["created"] is True
    assert res["scope"] == "experimental"
    assert "scope_warning" in res
    assert res["tags"] == ["release-notes", "ci-cd", "extra-tag"]
    assert res["tags_truncated"] is True
    assert res.get("tag_warnings")

    # Strict scope rejects unknown scope
    strict_scope = PostgresMemoryStore(
        pg_schema_url,
        embedding_dim=4,
        allowed_scopes={"note", "decision"},
        scope_policy="strict",
        tag_policy="guided",
    )
    with pytest.raises(ValueError, match="Invalid scope"):
        strict_scope.append(title="Bad scope", body="Should fail.", scope="unknown")

    # Alias rewriting & strict tag policy suggestions
    guided.alias_tag("rn", "release-notes")
    resolved = guided.resolve_tags(["#RN", "release-notes"], persist=True)
    assert resolved["tags"] == ["release-notes"]
    assert resolved["warnings"] == []

    strict_tags = PostgresMemoryStore(
        pg_schema_url,
        embedding_dim=4,
        allowed_scopes={"note", "decision"},
        scope_policy="strict",
        tag_policy="strict",
    )
    with pytest.raises(ValueError, match="release-notes"):
        strict_tags.append(
            title="Typo tag",
            body="Should reject unknown tag with suggestion.",
            scope="note",
            tags=["release-note"],
        )

    # Known canonical tag passes under strict policy
    ok = strict_tags.append(
        title="Valid strict memory",
        body="Uses existing canonical tag.",
        scope="decision",
        tags=["rn"],
    )
    assert ok["created"] is True
    assert ok["tags"] == ["release-notes"]


def test_supersede_chain_assets_search_and_graph(pg_schema_url: str) -> None:
    store = PostgresMemoryStore(
        pg_schema_url,
        embedder=FakeEmbedder(),
        dedup_threshold=0.99,
    )
    m1 = store.append(
        title="Deploy plan v1",
        body="Initial rollout strategy for release pipeline.",
        scope="project",
        ts="2026-02-01",
        tags=["deployment", "alpha"],
    )
    m_other = store.append(
        title="Pipeline release checklist",
        body="Verify rollout artifacts before release.",
        scope="project",
        ts="2026-02-02",
        tags=["deployment"],
    )
    store.link_asset(m1["uid"], "asset_keep", role="origin")
    store.link_asset(m1["uid"], "asset_drop", role="reference")

    # Supersede m1: change body, keep tags=None (inherit), detach asset_drop, attach asset_new
    m2 = store.supersede(
        m1["uid"],
        body="Updated rollout strategy with canary phase.",
        detach_asset_uids=["asset_drop"],
        attach_asset_uids=["asset_new"],
    )
    assert m2["created"] is True
    assert m2["supersedes_uid"] == m1["uid"]
    assert m2["status"] == "active"
    assert m2["tags"] == ["alpha", "deployment"]
    assert sorted(m2["asset_uids"]) == ["asset_keep", "asset_new"]

    # Inherited origin role preserved
    m2_full = store.get(m2["uid"])
    roles = {lk["asset_uid"]: lk["role"] for lk in m2_full["asset_links"]}
    assert roles == {"asset_keep": "origin", "asset_new": "attachment"}
    assert m2_full["supersedes_uid"] == m1["uid"]

    m1_full = store.get(m1["uid"])
    assert m1_full["status"] == "superseded"
    assert m1_full["superseded_by_uid"] == m2["uid"]

    # Cannot supersede an already-superseded memory
    with pytest.raises(ValueError, match=m2["uid"]):
        store.supersede(m1["uid"], body="Branching attempt")

    # Superseding with identical scope/title/body (e.g. changing only tags) salts sha256 safely
    m3 = store.supersede(m2["uid"], tags=["deployment", "canary"])
    assert m3["created"] is True
    assert m3["supersedes_uid"] == m2["uid"]
    assert m3["tags"] == ["deployment", "canary"]
    assert m3["sha256"] != m2["sha256"]

    # Default search, index, digest, around, weave, related exclude superseded
    idx_active = store.index()
    assert idx_active["total"] == 2
    assert all(e["status"] == "active" for e in idx_active["entries"])
    assert any(t["tag"] == "deployment" and t["count"] == 2 for t in idx_active["top_tags"])

    idx_all = store.index(include_superseded=True)
    assert idx_all["total"] == 3 + 1  # m1, m2, m3, m_other

    idx_canary = store.index(tag="canary")
    assert len(idx_canary["entries"]) == 1
    assert idx_canary["entries"][0]["uid"] == m3["uid"]

    search_active = store.search("canary rollout", mode="hybrid")
    assert all(r["status"] == "active" for r in search_active["results"])
    assert all("tags" in r for r in search_active["results"])

    search_all = store.search("Initial rollout", mode="lexical", include_superseded=True)
    assert any(r["uid"] == m1["uid"] and r["status"] == "superseded" for r in search_all["results"])

    search_hidden = store.search("Initial rollout", mode="lexical", include_superseded=False)
    assert all(r["uid"] != m1["uid"] for r in search_hidden["results"])

    search_tagged = store.search("rollout", mode="hybrid", tag="canary")
    assert search_tagged["count"] == 1
    assert search_tagged["results"][0]["uid"] == m3["uid"]

    dig = store.digest()
    assert all(item["uid"] not in (m1["uid"], m2["uid"]) for item in dig["digest"])
    assert all("tags" in item for item in dig["digest"])

    around_active = store.around(m_other["uid"], window=5, include_superseded=False)
    assert all(e["status"] == "active" for e in around_active["entries"])

    around_all = store.around(m_other["uid"], window=5, include_superseded=True)
    assert len(around_all["entries"]) == 4

    weave = store.weave(top_k=5, min_similarity=0.5)
    assert weave["memories_scanned"] == 2  # only active m_other and m3
    rel = store.related(m_other["uid"], limit=5, min_similarity=0.3)
    assert all(r["status"] == "active" for r in rel["related"])
    assert any(r["uid"] == m3["uid"] for r in rel["related"])
    assert all(r["uid"] not in (m1["uid"], m2["uid"]) for r in rel["related"])

    # Semantic dedup ignores superseded rows
    dedup_res = store.append(
        title="Deploy plan v1",
        body="Initial rollout strategy for release pipeline.",
        scope="project",
        on_duplicate="skip",
    )
    # Exact sha256 match against superseded row still behaves idempotently
    assert dedup_res["created"] is False
    assert dedup_res["reason"] == "sha256"

    # Link queries & unlink
    assert store.get_linked_asset_uids() == {"asset_keep", "asset_drop", "asset_new"}
    links_for_keep = store.get_memory_links_for_asset("asset_keep")
    assert {lk["uid"] for lk in links_for_keep} == {m1["uid"], m2["uid"], m3["uid"]}
    assert store.unlink_asset(m3["uid"], "asset_new")["unlinked"] is True
    assert store.unlink_asset(m3["uid"], "asset_new")["unlinked"] is False

    stats = store.stats()
    assert stats["total"] == 4
    assert stats["active"] == 2
    assert stats["superseded"] == 2


def test_supersede_is_non_blocking_when_embedder_down(pg_schema_url: str) -> None:
    store = PostgresMemoryStore(pg_schema_url, embedder=DownEmbedder())
    orig = store.append(title="Postgres config", body="Primary database tuning notes.", scope="technical")
    assert orig["created"] is True
    assert orig["embedded"] is False

    sup = store.supersede(orig["uid"], body="Updated database tuning notes with larger shared buffers.")
    assert sup["created"] is True
    assert sup["embedded"] is False
    assert store.get(orig["uid"])["status"] == "superseded"
    assert store.get(sup["uid"])["status"] == "active"

    degraded = store.search("buffers", mode="hybrid")
    assert degraded["count"] == 1
    assert "degraded" in degraded


def test_tag_governance_and_export_import_parity(pg_schema_url: str) -> None:
    store = PostgresMemoryStore(pg_schema_url, embedding_dim=4)
    a = store.append(title="Note A", body="Body A", tags=["deploy-ops", "deploy-op"])
    b = store.append(title="Note B", body="Body B", tags=["deploy-ops", "unique-tag"])
    store.link_asset(a["uid"], "asset-1", role="origin")

    listed = store.list_tags()
    assert listed["count"] == 3
    proposed = store.list_tags(status="proposed")
    assert proposed["count"] == 3

    audit = store.audit_tags(extra_tag_counts={"deploy-ops": 2, "asset-only": 1})
    assert audit["total_tags"] == 4
    assert isinstance(audit["singletons"], list)
    assert "asset-only" in audit["singletons"]
    assert any(
        {p["tag_a"], p["tag_b"]} == {"deploy-ops", "deploy-op"} for p in audit["similar_pairs"]
    )

    merged = store.merge_tag("deploy-op", "deploy-ops")
    assert merged["old_tag"] == "deploy-op"
    assert merged["new_tag"] == "deploy-ops"
    assert merged["memories_updated"] == 1
    assert store.get(a["uid"])["tags"] == ["deploy-ops"]

    # Export snapshot stays list[dict] with v0.4 fields; export_metadata exports relations & vocab
    snapshot = store.export_snapshot()
    assert isinstance(snapshot, list)
    assert len(snapshot) == 2
    by_uid = {r["uid"]: r for r in snapshot}
    assert by_uid[a["uid"]]["status"] == "active"
    assert by_uid[a["uid"]]["tags"] == ["deploy-ops"]
    assert len(by_uid[a["uid"]]["asset_links"]) == 1
    assert by_uid[b["uid"]]["tags"] == ["deploy-ops", "unique-tag"]

    meta = store.export_metadata()
    assert len(meta["memory_asset"]) == 1
    assert any(v["tag"] == "deploy-op" and v["status"] == "alias" for v in meta["tag_vocab"])

    # Import into fresh schema preserves status, chain, and tags
    fresh_schema = f"avm_imp_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute(f'CREATE SCHEMA "{fresh_schema}"')
    try:
        fresh = PostgresMemoryStore(_schema_url(TEST_DB_URL, fresh_schema), embedding_dim=4)
        imp = fresh.import_rows(snapshot)
        assert imp["inserted"] == 2
        assert fresh.get(b["uid"])["tags"] == ["deploy-ops", "unique-tag"]
    finally:
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{fresh_schema}" CASCADE')


def test_asset_store_v04_parity_and_backfill(pg_schema_url: str, tmp_path: Path) -> None:
    # Seed a legacy v0.3 asset_entry without kind column
    with psycopg.connect(pg_schema_url, autocommit=True) as con:
        con.execute(
            """
            CREATE TABLE asset_entry (
                id              BIGSERIAL PRIMARY KEY,
                uid             TEXT UNIQUE NOT NULL,
                collection      TEXT NOT NULL,
                title           TEXT NOT NULL,
                description     TEXT NOT NULL DEFAULT '',
                tags_text       TEXT NOT NULL DEFAULT '',
                ts              TEXT NOT NULL,
                created_at      TEXT NOT NULL,
                tsv             TSVECTOR GENERATED ALWAYS AS (
                    setweight(to_tsvector('simple', coalesce(title, '')), 'A') ||
                    setweight(to_tsvector('simple', coalesce(tags_text, '')), 'B') ||
                    setweight(to_tsvector('simple', coalesce(description, '')), 'C')
                ) STORED,
                embedding       vector(4),
                embedding_model TEXT
            );
            CREATE TABLE asset_media (
                id         BIGSERIAL PRIMARY KEY,
                entry_id   BIGINT NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
                role       TEXT NOT NULL DEFAULT 'file',
                label      TEXT NOT NULL DEFAULT '',
                rel_path   TEXT NOT NULL,
                mime_type  TEXT NOT NULL,
                sha256     TEXT NOT NULL,
                size_bytes BIGINT NOT NULL DEFAULT 0,
                UNIQUE(entry_id, rel_path)
            );
            CREATE TABLE asset_tag (
                entry_id BIGINT NOT NULL REFERENCES asset_entry(id) ON DELETE CASCADE,
                tag      TEXT NOT NULL,
                PRIMARY KEY (entry_id, tag)
            );
            INSERT INTO asset_entry (uid, collection, title, description, tags_text, ts, created_at)
            VALUES ('legacya001', 'public', 'Legacy PDF', 'Old doc', 'docs', '2026-01-10', '2026-01-10T00:00:00+00:00');
            INSERT INTO asset_media (entry_id, role, label, rel_path, mime_type, sha256, size_bytes)
            VALUES (1, 'file', 'manual.pdf', 'public/manual.pdf', 'application/pdf', 'deadbeef', 10);
            INSERT INTO asset_tag (entry_id, tag) VALUES (1, 'docs');
            """
        )

    store = PostgresAssetStore(
        pg_schema_url,
        assets_root=tmp_path / "assets",
        private_collections={"private"},
        signing_secret="test-secret",
        embedder=FakeEmbedder(),
    )
    legacy = store.get("legacya001")
    assert legacy["kind"] == "document"

    img_item = _make_asset_file(tmp_path / "assets", "public", "diagram.png", b"\x89PNG\r\n", "image/png")
    code_item = _make_asset_file(tmp_path / "assets", "private", "script.py", b"print('hi')\n", "text/x-python")
    # Register same image twice in same second to verify uid collision handling
    r_img1 = store.register(
        title="Architecture diagram",
        collection="public",
        media_items=[img_item],
        description="System diagram image",
        tags=["#Diagrams", "SQL Schema", "diagrams"],
        ts="2026-03-01",
    )
    r_img2 = store.register(
        title="Architecture diagram",
        collection="public",
        media_items=[img_item],
        description="Duplicate upload same second",
        tags=["diagrams"],
        ts="2026-03-01",
    )
    assert r_img1["uid"] != r_img2["uid"]
    assert r_img1["kind"] == "image"
    assert r_img1["tags"] == ["diagrams", "sql-schema"]

    r_code = store.register(
        title="Migration script",
        collection="private",
        media_items=[code_item],
        description="Postgres schema helper",
        tags=["sql-schema", "old-tag"],
        ts="2026-03-02",
        kind="code",
    )
    assert r_code["kind"] == "code"

    with pytest.raises(ValueError, match="Invalid asset kind"):
        store.register(title="Bad kind", collection="public", media_items=[img_item], kind="hologram")

    # list_entries cap=100, full breakdowns, filtered total
    listed_all = store.list_entries(limit=100)
    assert listed_all["total"] == 4
    assert listed_all["count"] == 4
    assert listed_all["limit"] == 100
    assert listed_all["collections"] == {"public": 3, "private": 1}
    assert listed_all["kinds"] == {"image": 2, "document": 1, "code": 1}
    assert all("kind" in e and "tags" in e for e in listed_all["entries"])

    listed_code = store.list_entries(kind="code", tag="SQL Schema")
    assert listed_code["total"] == 1
    assert listed_code["entries"][0]["uid"] == r_code["uid"]
    # Breakdowns remain full across all entries
    assert listed_code["collections"] == {"public": 3, "private": 1}
    assert listed_code["kinds"] == {"image": 2, "document": 1, "code": 1}

    # search with kind & tag filters
    s_res = store.search("schema", kind="code", tag="old-tag")
    assert s_res["count"] == 1
    assert s_res["results"][0]["uid"] == r_code["uid"]
    assert s_res["results"][0]["kind"] == "code"
    assert "old-tag" in s_res["results"][0]["tags"]
    assert "id" not in s_res["results"][0]

    # get_summaries_by_uids & list_all_minimal
    summaries = store.get_summaries_by_uids([r_img1["uid"], r_code["uid"], "missing"])
    assert set(summaries.keys()) == {r_img1["uid"], r_code["uid"]}
    assert summaries[r_img1["uid"]]["kind"] == "image"
    assert summaries[r_img1["uid"]]["primary_mime_type"] == "image/png"
    assert summaries[r_code["uid"]]["is_private"] is True

    minimal = store.list_all_minimal()
    assert len(minimal) == 4
    assert minimal[0]["uid"] == "legacya001"
    assert minimal[-1]["uid"] == r_code["uid"]

    # tag_counts & rename_tag (avoiding PK collision)
    assert store.tag_counts()["diagrams"] == 2
    moved = store.rename_tag("old-tag", "sql-schema")
    assert moved == 1
    assert store.get(r_code["uid"])["tags"] == ["sql-schema"]
    assert "old-tag" not in store.tag_counts()

    # Export / import round-trip preserves kind & tags
    snap = store.export_snapshot()
    assert len(snap) == 4
    assert all("kind" in e for e in snap)

    fresh_schema = f"avm_aimp_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
        con.execute(f'CREATE SCHEMA "{fresh_schema}"')
    try:
        fresh = PostgresAssetStore(
            _schema_url(TEST_DB_URL, fresh_schema),
            assets_root=tmp_path / "assets2",
            private_collections={"private"},
            signing_secret="test-secret",
            embedding_dim=4,
        )
        imp = fresh.import_entries(snap)
        assert imp["inserted_entries"] == 4
        assert fresh.get(r_code["uid"])["kind"] == "code"
        assert fresh.get(r_img1["uid"])["kind"] == "image"
        assert fresh.get(r_code["uid"])["tags"] == ["sql-schema"]
    finally:
        with psycopg.connect(TEST_DB_URL, autocommit=True) as con:
            con.execute(f'DROP SCHEMA IF EXISTS "{fresh_schema}" CASCADE')
