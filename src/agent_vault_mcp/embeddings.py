"""Pluggable embedding providers (ultra-low-RAM Model2Vec, optional FastEmbed ONNX, or OpenAI-compatible HTTP)."""

from __future__ import annotations

import gc
import json
import math
import os
import re
import sqlite3
import struct
import threading
import urllib.request
from array import array
from collections import OrderedDict
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Protocol

import httpx
import numpy as np

from .config import Settings

_PUNCT_RE = re.compile(r'([!"#$%&\'()*+,\-./:;<=>?@\[\\\]^_`{|}~])')


class EmbeddingError(RuntimeError):
    """Raised when an embedding backend fails to produce vectors."""


def normalize_vector(vec: Sequence[float]) -> list[float]:
    """Return the L2-normalized vector so cosine similarity becomes a dot product."""
    norm = math.sqrt(math.fsum(x * x for x in vec))
    if norm == 0.0:
        raise EmbeddingError("embedding vector has zero norm")
    return [float(x) / norm for x in vec]


def pack_vector(vec: Sequence[float]) -> bytes:
    """Serialize a float vector into a compact float32 BLOB."""
    return array("f", vec).tobytes()


def unpack_vector(blob: bytes) -> array:
    """Deserialize a float32 BLOB back into an array('f')."""
    out = array("f")
    out.frombytes(blob)
    return out


def dot_product(a: Iterable[float], b: Iterable[float]) -> float:
    """Compute dot product of two equal-length vectors; raises ValueError on mismatch."""
    if hasattr(a, "__len__") and hasattr(b, "__len__") and len(a) != len(b):  # type: ignore[arg-type]
        raise ValueError(f"vector dimension mismatch: {len(a)} != {len(b)}")  # type: ignore[arg-type]
    total = 0.0
    for x, y in zip(a, b, strict=True):
        total += x * y
    return float(total)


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


class Model2VecProvider:
    """Thread-safe, ultra-low-RAM (~35 MiB RSS) local static embedding provider for Model2Vec models.

    Uses a compiled read-only SQLite vocabulary table (2 MiB page cache) and direct ``os.pread``
    row reads into ``model.safetensors`` so only active tokens touch RAM instead of loading a
    250k-500k word matrix and Rust trie into memory.
    """

    def __init__(
        self,
        model_name: str,
        cache_dir: Path,
        dim: int = 256,
        max_chars: int = 4096,
        word_cache_size: int = 8192,
    ) -> None:
        self.model_name = model_name
        self.cache_dir = Path(cache_dir)
        self.dim = int(dim)
        self.max_chars = int(max_chars)
        self._word_cache_size = max(128, int(word_cache_size))
        self._lock = threading.Lock()
        self._read_cond = threading.Condition(self._lock)
        self._active_reads: int = 0
        self._con: sqlite3.Connection | None = None
        self._fd: int | None = None
        self._unk_id: int = 0
        self._max_len: int = 24
        self._rows: int = 0
        self._base_off: int = 0
        self._np_dtype: Any = np.float32
        self._row_bytes: int = self.dim * 4
        self._word_cache: OrderedDict[str, tuple[int, ...]] = OrderedDict()

    @property
    def _model_dir(self) -> Path:
        return self.cache_dir / self.model_name.replace("/", "--")

    def _download_file(self, filename: str, dest: Path) -> None:
        base = os.environ.get("HF_ENDPOINT", "https://huggingface.co").rstrip("/")
        url = f"{base}/{self.model_name}/resolve/main/{filename}"
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".tmp")
        req = urllib.request.Request(url, headers={"User-Agent": "agent-vault-mcp"})
        try:
            with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as out:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
            os.replace(tmp, dest)
        except Exception:
            if tmp.exists():
                tmp.unlink(missing_ok=True)
            raise

    def _ensure_files(self) -> tuple[Path, Path]:
        mdir = self._model_dir
        mdir.mkdir(parents=True, exist_ok=True)
        sf_path = mdir / "model.safetensors"
        vdb_path = mdir / "vocab.sqlite"
        tok_path = mdir / "tokenizer.json"

        if not sf_path.is_file():
            self._download_file("model.safetensors", sf_path)

        if not vdb_path.is_file():
            if not tok_path.is_file():
                self._download_file("tokenizer.json", tok_path)
            raw = json.loads(tok_path.read_text(encoding="utf-8"))
            vlist = raw["model"]["vocab"]
            unk_id = int(raw["model"].get("unk_id", 0))
            max_len = max((len(p) for p, _ in vlist), default=24)
            tmp_db = vdb_path.with_name("vocab.sqlite.tmp")
            tmp_db.unlink(missing_ok=True)
            con = sqlite3.connect(str(tmp_db))
            try:
                con.executescript(
                    "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; "
                    "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT); "
                    "CREATE TABLE vocab (piece TEXT PRIMARY KEY, id INTEGER NOT NULL, score REAL NOT NULL) WITHOUT ROWID;"
                )
                con.execute("INSERT INTO meta VALUES (?, ?)", ("unk_id", str(unk_id)))
                con.execute("INSERT INTO meta VALUES (?, ?)", ("max_len", str(max_len)))
                con.executemany(
                    "INSERT OR IGNORE INTO vocab VALUES (?, ?, ?)",
                    ((piece, idx, float(score)) for idx, (piece, score) in enumerate(vlist)),
                )
                con.commit()
            finally:
                con.close()
                del raw, vlist
                gc.collect()
            os.replace(tmp_db, vdb_path)

        return sf_path, vdb_path

    def _open_handles(self) -> None:
        if self._con is not None and self._fd is not None:
            return
        with self._read_cond:
            if self._con is not None and self._fd is not None:
                return
            self._open_handles_locked()

    @staticmethod
    def _viterbi_word(s: str, hits: dict[str, tuple[int, float]], unk_id: int, max_len: int) -> tuple[int, ...]:
        n = len(s)
        best_score = [-1e30] * (n + 1)
        best_prev = [0] * (n + 1)
        best_id = [unk_id] * (n + 1)
        best_score[0] = 0.0
        for i in range(n):
            sc_i = best_score[i]
            if sc_i <= -1e29:
                continue
            matched = False
            end_max = min(n, i + max_len)
            for j in range(i + 1, end_max + 1):
                hit = hits.get(s[i:j])
                if hit is not None:
                    matched = True
                    cand = sc_i + hit[1]
                    if cand > best_score[j]:
                        best_score[j] = cand
                        best_prev[j] = i
                        best_id[j] = hit[0]
            if not matched:
                cand = sc_i - 20.0
                if cand > best_score[i + 1]:
                    best_score[i + 1] = cand
                    best_prev[i + 1] = i
                    best_id[i + 1] = unk_id
        ids: list[int] = []
        pos = n
        while pos > 0:
            tid = best_id[pos]
            if tid != unk_id:
                ids.append(tid)
            pos = best_prev[pos]
        ids.reverse()
        return tuple(ids)

    def _tokenize_batch(self, texts: list[str]) -> list[list[int]]:
        assert self._con is not None
        tokenized_words: list[list[str]] = []
        missing: set[str] = set()
        batch_tokens: dict[str, tuple[int, ...]] = {}

        for text in texts:
            clipped = text[: self.max_chars] if self.max_chars > 0 else text
            spaced = _PUNCT_RE.sub(r" \1 ", clipped)
            words = [w for w in spaced.split() if w]
            tokenized_words.append(words)
            for w in words:
                cached = self._word_cache.get(w)
                if cached is not None:
                    self._word_cache.move_to_end(w)
                    batch_tokens[w] = cached
                else:
                    missing.add(w)

        if missing:
            cands: set[str] = set()
            prepared: dict[str, str] = {}
            for w in missing:
                s = "\u2581" + w
                prepared[w] = s
                n = len(s)
                for i in range(n):
                    end_max = min(n, i + self._max_len)
                    for j in range(i + 1, end_max + 1):
                        cands.add(s[i:j])

            hits: dict[str, tuple[int, float]] = {}
            cand_list = list(cands)
            for off in range(0, len(cand_list), 900):
                chunk = cand_list[off : off + 900]
                ph = ",".join("?" * len(chunk))
                for piece, tid, sc in self._con.execute(
                    f"SELECT piece, id, score FROM vocab WHERE piece IN ({ph})", chunk
                ):
                    hits[piece] = (int(tid), float(sc))

            for w, s in prepared.items():
                toks = self._viterbi_word(s, hits, self._unk_id, self._max_len)
                batch_tokens[w] = toks
                self._word_cache[w] = toks
                self._word_cache.move_to_end(w)
                while len(self._word_cache) > self._word_cache_size:
                    self._word_cache.popitem(last=False)

        result: list[list[int]] = []
        for words in tokenized_words:
            ids: list[int] = []
            for w in words:
                ids.extend(batch_tokens[w])
            result.append(ids)
        return result

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        self._open_handles()
        # Hold the lock only for SQLite tokenization/cache access and snapshot of fd metadata;
        # release it during thread-safe os.pread and NumPy math.
        with self._read_cond:
            if self._con is None or self._fd is None:
                self._open_handles_locked()
            assert self._fd is not None
            token_lists = self._tokenize_batch(texts)
            fd = self._fd
            rows = self._rows
            row_bytes = self._row_bytes
            base_off = self._base_off
            np_dtype = self._np_dtype
            dim = self.dim
            self._active_reads += 1

        try:
            unique_ids: list[int] = sorted({tid for ids in token_lists for tid in ids if 0 <= tid < rows})
            row_map: dict[int, np.ndarray] = {}
            for tid in unique_ids:
                raw = os.pread(fd, row_bytes, base_off + tid * row_bytes)
                row_map[tid] = np.frombuffer(raw, dtype=np_dtype).astype(np.float32)

            out: list[list[float]] = []
            for ids in token_lists:
                valid = [row_map[tid] for tid in ids if tid in row_map]
                if not valid:
                    out.append([0.0] * dim)
                    continue
                vec = np.mean(valid, axis=0)
                norm = float(np.linalg.norm(vec))
                if norm > 0.0:
                    vec = vec / norm
                out.append(vec.tolist())
            return out
        finally:
            with self._read_cond:
                self._active_reads -= 1
                if self._active_reads == 0:
                    self._read_cond.notify_all()

    def _open_handles_locked(self) -> None:
        sf_path, vdb_path = self._ensure_files()
        con = sqlite3.connect(f"file:{vdb_path}?mode=ro", uri=True, check_same_thread=False)
        con.execute("PRAGMA cache_size = -2000;")
        unk_row = con.execute("SELECT v FROM meta WHERE k='unk_id'").fetchone()
        max_row = con.execute("SELECT v FROM meta WHERE k='max_len'").fetchone()
        self._unk_id = int(unk_row[0]) if unk_row else 0
        raw_max = int(max_row[0]) if max_row else 24
        self._max_len = max(1, min(raw_max, 24))

        fd = os.open(str(sf_path), os.O_RDONLY)
        try:
            header_len = struct.unpack("<Q", os.pread(fd, 8, 0))[0]
            header = json.loads(os.pread(fd, header_len, 8).decode("utf-8"))
            meta = header.get("embeddings")
            if meta is None:
                for key, val in header.items():
                    if key != "__metadata__":
                        meta = val
                        break
            if meta is None:
                raise RuntimeError(f"No embedding tensor found in {sf_path}")
            rows, dim = meta["shape"]
            dtype_name = meta.get("dtype", "F32")
            np_dtype: Any
            if dtype_name == "F16":
                np_dtype = np.float16
                elem_bytes = 2
            elif dtype_name == "F32":
                np_dtype = np.float32
                elem_bytes = 4
            else:
                raise RuntimeError(f"Unsupported safetensors dtype '{dtype_name}' in {sf_path}")
            self._rows = int(rows)
            self.dim = int(dim)
            self._np_dtype = np_dtype
            self._row_bytes = self.dim * elem_bytes
            self._base_off = 8 + int(header_len) + int(meta["data_offsets"][0])
        except Exception:
            os.close(fd)
            con.close()
            raise

        self._con = con
        self._fd = fd

    def embed_query(self, text: str) -> list[float]:
        return self.embed_documents([text])[0]

    def close(self) -> None:
        with self._read_cond:
            while self._active_reads > 0:
                self._read_cond.wait()
            if self._con is not None:
                self._con.close()
                self._con = None
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None


class FastEmbedProvider:
    """Thread-safe lazy local ONNX embedding provider powered by optional FastEmbed."""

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
                try:
                    from fastembed import TextEmbedding
                except ImportError as exc:
                    raise RuntimeError(
                        "FastEmbed provider requires optional dependency: install 'agent-vault-mcp[fastembed]'"
                    ) from exc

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

    def close(self) -> None:
        with self._lock:
            self._model = None


class OpenAICompatibleEmbeddingProvider:
    """HTTP /v1/embeddings client using a persistent httpx.Client with keep-alive."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model_name: str,
        dim: int = 0,
        timeout: float = 30.0,
    ) -> None:
        if not base_url or not base_url.strip():
            raise ValueError("AGENT_VAULT_EMBEDDING_BASE_URL is required for 'openai' provider")
        if not model_name or not model_name.strip():
            raise ValueError("AGENT_VAULT_EMBEDDING_MODEL is required for 'openai' provider")
        self.base_url = base_url.strip().rstrip("/")
        self.api_key = api_key.strip()
        self.model_name = model_name.strip()
        self.dim = int(dim)
        self.timeout = float(timeout)
        self._lock = threading.Lock()
        self._client: httpx.Client | None = None

    def _get_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        with self._lock:
            if self._client is None:
                self._client = httpx.Client(
                    timeout=self.timeout,
                    limits=httpx.Limits(max_keepalive_connections=10, max_connections=20),
                )
            return self._client

    def close(self) -> None:
        with self._lock:
            if self._client is not None:
                self._client.close()
                self._client = None

    def __enter__(self) -> OpenAICompatibleEmbeddingProvider:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        if self.base_url.endswith("/embeddings"):
            endpoint = self.base_url
        elif self.base_url.endswith("/v1"):
            endpoint = f"{self.base_url}/embeddings"
        else:
            endpoint = f"{self.base_url}/v1/embeddings"
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        client = self._get_client()
        try:
            resp = client.post(
                endpoint,
                json={"model": self.model_name, "input": list(texts)},
                headers=headers,
            )
            if resp.status_code >= 400:
                raise EmbeddingError(f"Embedding HTTP {resp.status_code}: {resp.text}")
            body = resp.json()
        except EmbeddingError:
            raise
        except (httpx.HTTPError, TimeoutError, OSError, ValueError) as exc:
            raise EmbeddingError(f"Embeddings request failed: {exc}") from exc

        try:
            data = sorted(body["data"], key=lambda item: item.get("index", 0))
            vectors = [[float(x) for x in item["embedding"]] for item in data]
        except (KeyError, TypeError, ValueError) as exc:
            raise EmbeddingError("Embeddings response is not OpenAI-compatible") from exc
        if len(vectors) != len(texts):
            raise EmbeddingError(f"Expected {len(texts)} embeddings, got {len(vectors)}")
        return vectors

    def embed_query(self, text: str) -> list[float]:
        return self.embed_documents([text])[0]


def build_embedding_provider(settings: Settings) -> EmbeddingProvider | None:
    """Instantiate the configured embedding provider, or None when disabled."""
    provider = settings.embedding_provider.strip().lower()
    if provider in ("", "none", "off", "disabled"):
        return None
    cache_dir = settings.model_cache_dir or (settings.data_dir / "models")
    if provider == "model2vec":
        return Model2VecProvider(
            model_name=settings.embedding_model,
            cache_dir=cache_dir,
            dim=settings.embedding_dim,
        )
    if provider == "fastembed":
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
            timeout=settings.embedding_timeout,
        )
    raise ValueError(f"Unsupported embedding provider: {settings.embedding_provider}")
