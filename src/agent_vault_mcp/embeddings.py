"""Pluggable embedding providers (FastEmbed local ONNX or OpenAI-compatible HTTP)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Protocol

from .config import Settings


class EmbeddingProvider(Protocol):
    """Protocol implemented by text embedding backends."""

    model_name: str
    dim: int

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """Embed a batch of documents into normalized float vectors."""
        ...

    def embed_query(self, text: str) -> list[float]:
        """Embed a single search query into a normalized float vector."""
        ...


class FastEmbedProvider:
    """Thread-safe lazy local ONNX embedding provider powered by FastEmbed."""

    def __init__(self, model_name: str, cache_dir: Path, dim: int = 384, threads: int = 2) -> None:
        self.model_name = model_name
        self.cache_dir = Path(cache_dir)
        self.dim = int(dim)
        self.threads = int(threads)
        self._lock = threading.Lock()
        self._model = None

    def _get_model(self):
        if self._model is not None:
            return self._model
        with self._lock:
            if self._model is None:
                from fastembed import TextEmbedding

                self.cache_dir.mkdir(parents=True, exist_ok=True)
                self._model = TextEmbedding(
                    model_name=self.model_name,
                    cache_dir=str(self.cache_dir),
                    threads=self.threads,
                )
        return self._model

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        model = self._get_model()
        with self._lock:
            return [vec.tolist() for vec in model.embed(texts)]

    def embed_query(self, text: str) -> list[float]:
        model = self._get_model()
        with self._lock:
            vecs = list(model.query_embed(text))
        return vecs[0].tolist()


class OpenAICompatibleEmbeddingProvider:
    """HTTP /v1/embeddings client using Python stdlib urllib."""

    def __init__(self, base_url: str, api_key: str, model_name: str, dim: int) -> None:
        if not base_url:
            raise ValueError("AGENT_VAULT_EMBEDDING_BASE_URL is required for 'openai' provider")
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model_name = model_name
        self.dim = int(dim)

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        endpoint = f"{self.base_url}/embeddings" if self.base_url.endswith("/v1") else f"{self.base_url}/v1/embeddings"
        payload = json.dumps({"model": self.model_name, "input": texts}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Embedding HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}") from exc
        data = sorted(body["data"], key=lambda item: item["index"])
        return [[float(x) for x in item["embedding"]] for item in data]

    def embed_query(self, text: str) -> list[float]:
        return self.embed_documents([text])[0]


def build_embedding_provider(settings: Settings) -> EmbeddingProvider | None:
    """Instantiate the configured embedding provider, or None when disabled."""
    provider = settings.embedding_provider.strip().lower()
    if provider in ("", "none", "off", "disabled"):
        return None
    if provider == "fastembed":
        cache_dir = settings.model_cache_dir or (settings.data_dir / "models")
        return FastEmbedProvider(
            model_name=settings.embedding_model,
            cache_dir=cache_dir,
            dim=settings.embedding_dim,
        )
    if provider == "openai":
        return OpenAICompatibleEmbeddingProvider(
            base_url=settings.embedding_base_url,
            api_key=settings.embedding_api_key,
            model_name=settings.embedding_model,
            dim=settings.embedding_dim,
        )
    raise ValueError(f"Unsupported embedding provider: {settings.embedding_provider}")
