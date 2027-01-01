"""Zero-network unit tests for SQLite hybrid search, resilience, dedup, kNN graph, and HTTP embedder."""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from agent_vault_mcp.cli import main as cli_main
from agent_vault_mcp.config import Settings
from agent_vault_mcp.embeddings import (
    EmbeddingError,
    OpenAICompatibleEmbeddingProvider,
)
from agent_vault_mcp.memory_store import MemoryStore


class FakeEmbedder:
    """Deterministic concept-axis embedder for fast offline semantic tests."""

    dim = 4

    def __init__(self, model_name: str = "fake-concepts-v1") -> None:
        self.model_name = model_name

    @staticmethod
    def _vec(text: str) -> list[float]:
        low = text.lower()
        # Axes: [deployment, outage, recipe, gardening]
        v = [0.05, 0.05, 0.05, 0.05]
        if any(w in low for w in ("deploy", "despliegue", "rollout", "release", "lanzamiento")):
            v[0] += 1.0
        if any(w in low for w in ("outage", "caída", "caido", "cayó", "servidor", "crash")):
            v[1] += 1.0
        if any(w in low for w in ("receta", "tortilla", "cocina", "cebolla")):
            v[2] += 1.0
        if any(w in low for w in ("jardin", "jardín", "suculenta", "riego", "planta")):
            v[3] += 1.0
        return v

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._vec(text)


class DownEmbedder:
    """Stub embedder simulating a down HTTP endpoint."""

    model_name = "down-model-v1"
    dim = 4

    def embed_documents(self, _texts: list[str]) -> list[list[float]]:
        raise EmbeddingError("connection refused")

    def embed_query(self, _text: str) -> list[float]:
        raise EmbeddingError("connection refused")


def test_sqlite_hybrid_matches_synonyms_and_respects_scope_and_visibility(tmp_path: Path) -> None:
    store = MemoryStore(
        tmp_path / "memory.db",
        embedder=FakeEmbedder(),
        dedup_threshold=0.99,
    )
    store.create_scope("default", "ops", "Operations and deployments")
    store.create_scope("default", "kitchen", "Recipes")
    r_deploy = store.append(
        title="Rollout plan",
        body="Blue-green release scheduled for Friday afternoon.",
        scope="ops",
        ts="2026-05-01",
    )
    r_priv = store.append(
        title="Secret deployment key",
        body="Release rotation stored in vault.",
        scope="personal",
        ts="2026-05-02",
        visibility="private",
    )
    store.append(
        title="Receta tradicional",
        body="Tortilla con cebolla caramelizada.",
        scope="kitchen",
        ts="2026-05-03",
    )

    # Pure lexical fails on Spanish synonym "despliegue" for English "Rollout / release"
    assert store.search("despliegue", mode="lexical")["count"] == 0

    # Hybrid / relevant finds the semantic match
    hyb = store.search("despliegue", mode="relevant", scope="ops")
    assert hyb["count"] == 1
    assert hyb["results"][0]["uid"] == r_deploy["uid"]
    assert "vector" in hyb["results"][0]["matched_by"]

    # Private visibility hidden from other principals
    sem_owner = store.search("despliegue", mode="semantic", principal_id="default")
    sem_other = store.search("despliegue", mode="semantic", principal_id="other-user")
    assert any(r["uid"] == r_priv["uid"] for r in sem_owner["results"])
    assert all(r["uid"] != r_priv["uid"] for r in sem_other["results"])


def test_resilient_append_and_degraded_search_when_embedder_down(tmp_path: Path) -> None:
    db = tmp_path / "memory.db"
    down = MemoryStore(db, embedder=DownEmbedder())
    down.create_scope("default", "ops", "Operations")
    res = down.append(
        title="Caída de producción",
        body="El servidor principal quedó sin servicio diez minutos.",
        scope="ops",
    )
    assert res["created"] is True
    assert res["embedded"] is False
    assert down.pending_embeddings() == 1

    # Hybrid search falls back cleanly to lexical with "degraded" notice
    hyb = down.search("producción", mode="hybrid")
    assert hyb["count"] == 1
    assert "degraded" in hyb

    # Explicit semantic-only search raises EmbeddingError
    with pytest.raises(EmbeddingError):
        down.search("producción", mode="semantic")

    # Real HTTP provider against a closed port fails gracefully in append without losing write
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]

    http_down = OpenAICompatibleEmbeddingProvider(
        base_url=f"http://127.0.0.1:{closed_port}/v1/embeddings",
        api_key="",
        model_name="bge-m3",
        timeout=0.5,
    )
    store_http = MemoryStore(db, embedder=http_down)
    res2 = store_http.append("Incidente puerto", "Prueba contra puerto cerrado.", scope="ops")
    assert res2["created"] is True
    assert res2["embedded"] is False


def test_reindex_fills_missing_switches_model_and_stops_on_error(tmp_path: Path) -> None:
    db = tmp_path / "memory.db"
    plain = MemoryStore(db)
    plain.create_scope("default", "ops", "Operations")
    plain.create_scope("default", "garden", "Garden logs")
    r_dep = plain.append("Rollout window", "Release cut at midnight.", scope="ops")
    plain.append("Outage report", "Server crash after traffic spike.", scope="ops")
    plain.append("Garden log", "Watered succulents on terrace.", scope="garden")

    assert plain.pending_embeddings() == 3

    store_v1 = MemoryStore(db, embedder=FakeEmbedder("fake-concepts-v1"))
    report1 = store_v1.reindex(batch_size=2)
    assert report1 == {"model": "fake-concepts-v1", "embedded": 3, "pending": 0}
    assert store_v1.search("despliegue", mode="semantic")["results"][0]["uid"] == r_dep["uid"]
    assert store_v1.reindex()["embedded"] == 0

    # Switching models detects stale vectors without --force
    store_v2 = MemoryStore(db, embedder=FakeEmbedder("fake-concepts-v2"))
    assert store_v2.pending_embeddings() == 3
    report2 = store_v2.reindex(batch_size=2)
    assert report2 == {"model": "fake-concepts-v2", "embedded": 3, "pending": 0}

    # Failing endpoint stops cleanly and leaves pending count accurate
    failing = MemoryStore(db, embedder=DownEmbedder())
    failed = failing.reindex()
    assert failed["embedded"] == 0
    assert failed["pending"] == 3
    assert "error" in failed


def test_semantic_duplicate_warn_skip_and_knn_graph(tmp_path: Path) -> None:
    store = MemoryStore(
        tmp_path / "memory.db",
        embedder=FakeEmbedder(),
        dedup_threshold=0.90,
    )
    store.create_scope("default", "ops", "Operations")
    store.create_scope("default", "kitchen", "Recipes")
    r1 = store.append("Lanzamiento v1", "Despliegue inicial del sistema en viernes.", scope="ops")
    r2 = store.append("Receta tortilla", "Cocinar patatas con cebolla.", scope="kitchen")

    # Near duplicate with warn still inserts and warns
    r_warn = store.append(
        "Rollout viernes",
        "Deployment release scheduled.",
        scope="ops",
        on_duplicate="warn",
    )
    assert r_warn["created"] is True
    assert len(r_warn["similar_memories"]) >= 1
    assert r_warn["similar_memories"][0]["uid"] == r1["uid"]

    # Near duplicate with skip returns created=False without inserting
    r_skip = store.append(
        "Otro despliegue",
        "Release rollout window.",
        scope="ops",
        on_duplicate="skip",
    )
    assert r_skip["created"] is False
    assert r_skip["reason"] == "semantic_duplicate"

    # Weave & related graph traversal
    woven = store.weave(top_k=3, min_similarity=0.80)
    assert woven["memories_scanned"] == 3
    assert woven["links_total"] >= 2

    rel = store.related(r1["uid"], limit=3, min_similarity=0.80)
    assert rel["source"] == "graph"
    assert rel["count"] >= 1
    rel_uids = {item["uid"] for item in rel["related"]}
    assert r_warn["uid"] in rel_uids
    assert r2["uid"] not in rel_uids


def test_unknown_mode_and_settings_aliases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    with pytest.raises(ValueError):
        store.search("anything", mode="invented")
    with pytest.raises(ValueError):
        store.search("anything", mode="semantic")
    with pytest.raises(ValueError):
        store.search("anything", mode="hybrid")

    monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(tmp_path / "cli_data"))
    monkeypatch.delenv("AGENT_VAULT_DATABASE_URL", raising=False)
    monkeypatch.delenv("AGENT_VAULT_EMBEDDING_PROVIDER", raising=False)
    monkeypatch.delenv("AGENT_VAULT_EMBEDDING_BASE_URL", raising=False)
    monkeypatch.delenv("AGENT_VAULT_EMBEDDINGS_URL", raising=False)
    assert cli_main(["reindex"]) == 2

    # Plural aliases from PR #1 configure OpenAI provider seamlessly
    monkeypatch.setenv("AGENT_VAULT_EMBEDDINGS_URL", "http://127.0.0.1:11434/v1/embeddings")
    monkeypatch.setenv("AGENT_VAULT_EMBEDDINGS_MODEL", "bge-m3")
    monkeypatch.setenv("AGENT_VAULT_EMBEDDINGS_API_KEY", "sk-alias")
    monkeypatch.setenv("AGENT_VAULT_EMBEDDINGS_TIMEOUT", "12")
    settings = Settings.from_env(require_token=False)
    assert settings.embedding_provider == "openai"
    assert settings.embedding_model == "bge-m3"
    assert settings.embedding_base_url == "http://127.0.0.1:11434/v1/embeddings"
    assert settings.embedding_api_key == "sk-alias"
    assert settings.embedding_timeout == 12.0


def test_openai_http_embedder_respects_index_order_and_auth() -> None:
    seen: dict[str, Any] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            seen["auth"] = self.headers.get("Authorization")
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            n = len(seen["body"]["input"])
            data = [{"index": i, "embedding": [float(i), 1.0]} for i in reversed(range(n))]
            payload = json.dumps({"object": "list", "data": data}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args: Any) -> None:
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{httpd.server_port}/v1/embeddings"
        provider = OpenAICompatibleEmbeddingProvider(
            base_url=url,
            api_key="sk-test",
            model_name="bge-m3",
        )
        vectors = provider.embed_documents(["a", "b"])
    finally:
        httpd.shutdown()

    assert vectors == [[0.0, 1.0], [1.0, 1.0]]
    assert seen["body"] == {"model": "bge-m3", "input": ["a", "b"]}
    assert seen["auth"] == "Bearer sk-test"
