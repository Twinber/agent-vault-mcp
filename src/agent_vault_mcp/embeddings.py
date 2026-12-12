"""Optional text embeddings for semantic memory search (stdlib only, no extra deps)."""

from __future__ import annotations

import json
import math
import urllib.error
import urllib.request
from array import array
from collections.abc import Iterable, Sequence
from operator import mul
from typing import Protocol

RRF_K = 60


class EmbeddingError(RuntimeError):
    """Raised when an embeddings backend cannot produce vectors."""


class Embedder(Protocol):
    """Anything that turns texts into vectors. `model` is stored next to each vector."""

    model: str

    def embed(self, texts: Sequence[str]) -> list[list[float]]: ...


class HttpEmbedder:
    """Client for any OpenAI-compatible `/v1/embeddings` endpoint (Ollama, llama.cpp, vLLM, hosted APIs)."""

    def __init__(self, url: str, model: str, api_key: str = "", timeout: float = 30.0) -> None:
        if not url.strip():
            raise ValueError("embeddings url must not be empty")
        if not model.strip():
            raise ValueError("embeddings model must not be empty")
        self.url = url.strip()
        self.model = model.strip()
        self._api_key = api_key.strip()
        self._timeout = timeout

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        payload = json.dumps({"model": self.model, "input": list(texts)}).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        req = urllib.request.Request(self.url, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise EmbeddingError(f"embeddings request failed: {exc}") from exc

        try:
            items = sorted(data["data"], key=lambda d: d.get("index", 0))
            vectors = [[float(x) for x in item["embedding"]] for item in items]
        except (KeyError, TypeError, ValueError) as exc:
            raise EmbeddingError("embeddings response is not OpenAI-compatible") from exc
        if len(vectors) != len(texts):
            raise EmbeddingError(f"expected {len(texts)} embeddings, got {len(vectors)}")
        return vectors


def normalize(vec: Sequence[float]) -> list[float]:
    """Return the L2-normalized vector so cosine similarity becomes a plain dot product."""
    norm = math.sqrt(math.fsum(x * x for x in vec))
    if norm == 0.0:
        raise EmbeddingError("embedding vector has zero norm")
    return [x / norm for x in vec]


def pack_vector(vec: Sequence[float]) -> bytes:
    """Serialize a vector as a float32 BLOB."""
    return array("f", vec).tobytes()


def unpack_vector(blob: bytes) -> array:
    """Deserialize a float32 BLOB."""
    out = array("f")
    out.frombytes(blob)
    return out


def dot(a: Iterable[float], b: Iterable[float]) -> float:
    return sum(map(mul, a, b))


def rrf_fuse(rankings: Sequence[Sequence[str]], k: int = RRF_K) -> list[tuple[str, float]]:
    """Reciprocal Rank Fusion: score(d) = sum(1 / (k + rank)) over every ranking containing d.

    Ranks are 1-based. Ties keep the order in which items were first seen.
    """
    scores: dict[str, float] = {}
    for ranking in rankings:
        for rank, item in enumerate(ranking, start=1):
            scores[item] = scores.get(item, 0.0) + 1.0 / (k + rank)
    return sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
