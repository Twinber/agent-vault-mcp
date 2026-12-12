"""Tests for the optional semantic / hybrid memory search (no network: fake embedders)."""

from __future__ import annotations

import json
import re
import socket
import threading
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from agent_vault_mcp.cli import main as cli_main
from agent_vault_mcp.config import Settings
from agent_vault_mcp.embeddings import EmbeddingError, HttpEmbedder, rrf_fuse
from agent_vault_mcp.memory_store import MemoryStore

# Each concept is one dimension; words in the same group are "synonyms" for the fake model.
CONCEPTS: dict[str, set[str]] = {
    "deploy": {"deploy", "deployed", "despliegue", "desplegamos", "release", "rollout"},
    "outage": {"caída", "cayó", "outage", "down", "incidente", "servidor", "producción"},
    "garden": {"jardín", "garden", "plantas", "succulents", "terraza"},
    "audio": {"audio", "loudness", "lufs", "sonido"},
}


class FakeEmbedder:
    """Deterministic bag-of-concepts embedder: synonyms land on the same dimension."""

    def __init__(self, model: str = "fake-concepts-v1") -> None:
        self.model = model
        self.calls = 0

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        self.calls += 1
        out = []
        for text in texts:
            words = set(re.findall(r"[^\W_]+", text.lower()))
            vec = [float(len(words & group)) for group in CONCEPTS.values()]
            vec.append(0.01)  # avoid zero vectors for unrelated text
            out.append(vec)
        return out


class DownEmbedder:
    model = "fake-concepts-v1"

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        raise EmbeddingError("connection refused")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _seed(store: MemoryStore) -> dict[str, str]:
    uids = {}
    uids["deploy"] = store.append(
        "Deploy de la API v2",
        "Hicimos deploy a las 18:00 con rollout gradual y sin incidencias.",
        scope="tech",
        ts="2026-03-01",
    )["uid"]
    uids["outage"] = store.append(
        "Caída de producción",
        "La base de datos dejó de responder durante veinte minutos.",
        scope="tech",
        ts="2026-03-02",
    )["uid"]
    uids["garden"] = store.append(
        "Terraza",
        "Planté succulents resistentes en la terraza.",
        scope="note",
        ts="2026-03-03",
    )["uid"]
    return uids


def test_hybrid_finds_synonyms_that_bm25_misses(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db", embedder=FakeEmbedder())
    uids = _seed(store)

    # BM25 alone has no shared tokens with these queries.
    assert store.search("despliegue", mode="lexical")["count"] == 0
    assert store.search("se cayó el servidor", mode="lexical")["count"] == 0

    hybrid = store.search("despliegue")  # default 'relevant' -> hybrid when embeddings exist
    assert hybrid["strategy"] == "hybrid"
    assert hybrid["results"][0]["uid"] == uids["deploy"]

    outage = store.search("se cayó el servidor", mode="hybrid")
    assert outage["results"][0]["uid"] == uids["outage"]

    semantic = store.search("despliegue", mode="semantic", limit=1)
    assert [r["uid"] for r in semantic["results"]] == [uids["deploy"]]

    # Exact lexical matches still rank first in hybrid mode.
    exact = store.search("succulents", mode="hybrid")
    assert exact["results"][0]["uid"] == uids["garden"]


def test_scope_filter_applies_to_semantic_branch(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db", embedder=FakeEmbedder())
    uids = _seed(store)

    only_notes = store.search("despliegue", mode="semantic", scope="note")
    assert uids["deploy"] not in {r["uid"] for r in only_notes["results"]}
    assert {r["scope"] for r in only_notes["results"]} <= {"note"}

    only_notes_hybrid = store.search("despliegue", mode="hybrid", scope="note")
    assert {r["scope"] for r in only_notes_hybrid["results"]} <= {"note"}


def test_append_survives_embeddings_endpoint_down(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db", embedder=DownEmbedder())
    res = store.append("Deploy de la API v2", "Hicimos deploy con rollout gradual.", scope="tech")
    assert res["created"] is True
    assert res["embedded"] is False
    assert store.get(res["uid"])["title"] == "Deploy de la API v2"
    assert store.pending_embeddings() == 1

    # Hybrid degrades to lexical instead of failing; semantic-only reports the error.
    hybrid = store.search("rollout", mode="hybrid")
    assert hybrid["count"] == 1
    assert "degraded" in hybrid
    with pytest.raises(EmbeddingError):
        store.search("rollout", mode="semantic")


def test_append_survives_real_http_client_with_unreachable_endpoint(tmp_path: Path) -> None:
    dead_url = f"http://127.0.0.1:{_free_port()}/v1/embeddings"
    store = MemoryStore(tmp_path / "memory.db", embedder=HttpEmbedder(dead_url, "bge-m3", timeout=2))
    res = store.append("Nota", "El endpoint de embeddings no responde.")
    assert res["created"] is True
    assert res["embedded"] is False


def test_reindex_fills_missing_and_other_model_vectors(tmp_path: Path) -> None:
    db = tmp_path / "memory.db"
    uids = _seed(MemoryStore(db, embedder=DownEmbedder()))
    assert MemoryStore(db).pending_embeddings() == 3

    store = MemoryStore(db, embedder=FakeEmbedder())
    report = store.reindex(batch_size=2)
    assert report == {"model": "fake-concepts-v1", "embedded": 3, "pending": 0}
    assert store.search("despliegue", mode="semantic")["results"][0]["uid"] == uids["deploy"]

    # Nothing left to do on a second run.
    assert store.reindex()["embedded"] == 0

    # Switching models re-embeds everything with the new one.
    other = MemoryStore(db, embedder=FakeEmbedder(model="fake-concepts-v2"))
    assert other.pending_embeddings() == 3
    assert other.reindex()["embedded"] == 3

    # A failing endpoint stops the run and reports what is left.
    down = MemoryStore(db, embedder=type("Down3", (DownEmbedder,), {"model": "v3"})())
    failed = down.reindex()
    assert failed["embedded"] == 0
    assert failed["pending"] == 3
    assert "error" in failed


def test_without_embeddings_everything_behaves_as_before(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("AGENT_VAULT_EMBEDDINGS_URL", "AGENT_VAULT_EMBEDDINGS_MODEL", "AGENT_VAULT_EMBEDDINGS_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    settings = Settings.from_env(require_token=False)
    assert settings.embeddings_enabled is False
    assert settings.build_embedder() is None

    store = MemoryStore(tmp_path / "memory.db", embedder=settings.build_embedder())
    res = store.append("Deploy checkpoint", "Verified Streamable HTTP transport.", scope="milestone")
    assert set(res) == {"created", "uid", "ts", "scope", "title", "sha256"}

    found = store.search("Streamable")
    assert set(found) == {"query", "mode", "count", "results"}
    assert found["mode"] == "relevant"
    assert set(found["results"][0]) == {"uid", "ts", "scope", "title", "snippet"}
    assert store.search("despliegue")["count"] == 0

    with pytest.raises(ValueError):
        store.search("despliegue", mode="semantic")
    with pytest.raises(ValueError):
        store.search("despliegue", mode="hybrid")
    with pytest.raises(ValueError):
        store.reindex()

    monkeypatch.setenv("AGENT_VAULT_DATA_DIR", str(tmp_path / "cli_data"))
    assert cli_main(["reindex"]) == 2


def test_settings_from_env_builds_http_embedder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_VAULT_EMBEDDINGS_URL", "http://127.0.0.1:11434/v1/embeddings")
    monkeypatch.setenv("AGENT_VAULT_EMBEDDINGS_MODEL", "bge-m3")
    settings = Settings.from_env(require_token=False)
    embedder = settings.build_embedder()
    assert isinstance(embedder, HttpEmbedder)
    assert embedder.model == "bge-m3"

    monkeypatch.delenv("AGENT_VAULT_EMBEDDINGS_MODEL")
    with pytest.raises(ValueError):
        Settings.from_env(require_token=False)


def test_http_embedder_speaks_openai_format() -> None:
    seen: dict[str, Any] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            seen["auth"] = self.headers.get("Authorization")
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            n = len(seen["body"]["input"])
            # Return items out of order to check that `index` is honoured.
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
        vectors = HttpEmbedder(url, "bge-m3", api_key="sk-test").embed(["a", "b"])
    finally:
        httpd.shutdown()
    assert vectors == [[0.0, 1.0], [1.0, 1.0]]
    assert seen["body"] == {"model": "bge-m3", "input": ["a", "b"]}
    assert seen["auth"] == "Bearer sk-test"


def test_rrf_orders_by_reciprocal_rank_sum() -> None:
    fused = rrf_fuse([["a", "b", "c"], ["c", "a", "d"]])
    assert [item for item, _ in fused] == ["a", "c", "b", "d"]
    scores = dict(fused)
    assert scores["a"] == pytest.approx(1 / 61 + 1 / 62)
    assert scores["c"] == pytest.approx(1 / 63 + 1 / 61)
    assert scores["d"] == pytest.approx(1 / 63)

    # An item ranked well by both lists beats one that tops only a single list.
    fused = rrf_fuse([["x", "both"], ["y", "both"]])
    assert fused[0][0] == "both"
    assert rrf_fuse([]) == []
