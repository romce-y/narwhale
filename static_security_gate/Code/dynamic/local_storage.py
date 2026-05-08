"""本地 SQLite 运行记录 + 轻量向量检索实现。"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

from .llm_client import load_config_file
from .storage_interfaces import RunRecord, RunRepository, VectorContextProvider

try:
    import chromadb
except ImportError as exc:  # pragma: no cover - optional dependency
    chromadb = None  # type: ignore[assignment]
    _CHROMADB_IMPORT_ERROR = exc
else:  # pragma: no cover - optional dependency
    _CHROMADB_IMPORT_ERROR = None

try:
    from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
except ImportError:  # pragma: no cover - optional dependency
    Documents = list[str]  # type: ignore[misc,assignment]
    Embeddings = list[list[float]]  # type: ignore[misc,assignment]

    class EmbeddingFunction:  # type: ignore[override]
        pass

try:
    from openai import OpenAI
except ImportError as exc:  # pragma: no cover - optional dependency
    OpenAI = None  # type: ignore[assignment]
    _OPENAI_IMPORT_ERROR = exc
else:  # pragma: no cover - optional dependency
    _OPENAI_IMPORT_ERROR = None

_TOKEN_RE = re.compile(r"[\u4e00-\u9fff]+|[A-Za-z0-9_][A-Za-z0-9_\-\.]*")


def _resolve_code_dir(code_root: Optional[Path] = None) -> Path:
    if code_root is None:
        return Path(__file__).resolve().parent.parent

    base = Path(code_root).resolve()
    if base.name == "Code":
        return base

    candidate = base / "Code"
    if candidate.is_dir():
        return candidate
    return base


def default_runtime_dir(code_root: Optional[Path] = None) -> Path:
    """返回本地运行数据目录，并确保目录存在。"""
    runtime_dir = _resolve_code_dir(code_root) / "runtime_data"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    return runtime_dir


def default_knowledge_files(code_root: Optional[Path] = None) -> tuple[Path, ...]:
    """默认索引到向量库的项目说明文档。"""
    code_dir = _resolve_code_dir(code_root)
    project_dir = code_dir.parent
    workspace_dir = project_dir.parent

    candidates = [
        project_dir / "README.md",
        project_dir / "使用教程.md",
        project_dir / "next_step.md",
        code_dir / "dynamic" / "数据库和向量库相关.txt",
        workspace_dir / "legacy_project(白哥那边的旧文件）" / "README.md",
    ]
    candidates.extend(sorted((project_dir / "samples").glob("*.txt")))

    existing: list[Path] = []
    seen: set[str] = set()
    for path in candidates:
        if not path.is_file():
            continue
        key = str(path.resolve()).lower()
        if key in seen:
            continue
        seen.add(key)
        existing.append(path.resolve())
    return tuple(existing)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _load_json_dict(raw: str) -> dict[str, Any]:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _load_json_counter(raw: str) -> Counter[str]:
    data = _load_json_dict(raw)
    out: Counter[str] = Counter()
    for key, value in data.items():
        try:
            freq = int(value)
        except (TypeError, ValueError):
            continue
        if key and freq > 0:
            out[str(key)] = freq
    return out


def _load_text_file(path: Path) -> str:
    for encoding in ("utf-8", "utf-8-sig", "gb18030"):
        try:
            return path.read_text(encoding=encoding)
        except UnicodeDecodeError:
            continue
    return path.read_text(encoding="utf-8", errors="ignore")


def _chunk_text(text: str, *, chunk_chars: int = 900, overlap: int = 150) -> list[str]:
    cleaned = text.strip()
    if not cleaned:
        return []
    if len(cleaned) <= chunk_chars:
        return [cleaned]

    chunks: list[str] = []
    start = 0
    length = len(cleaned)
    while start < length:
        end = min(length, start + chunk_chars)
        piece = cleaned[start:end]

        if end < length:
            best_break = max(
                piece.rfind("\n\n"),
                piece.rfind("\n"),
                piece.rfind("。"),
                piece.rfind("！"),
                piece.rfind("？"),
                piece.rfind(". "),
            )
            if best_break >= chunk_chars // 2:
                end = start + best_break + 1
                piece = cleaned[start:end]

        piece = piece.strip()
        if piece:
            chunks.append(piece)

        if end >= length:
            break
        start = max(start + 1, end - overlap)

    return chunks


def _iter_tokens(text: str) -> Iterable[str]:
    lowered = text.lower()
    for match in _TOKEN_RE.finditer(lowered):
        token = match.group(0)
        if not token:
            continue
        yield token

        if re.fullmatch(r"[\u4e00-\u9fff]+", token):
            for size in (2, 3):
                if len(token) < size:
                    continue
                for idx in range(0, len(token) - size + 1):
                    yield token[idx : idx + size]
        elif "." in token or "_" in token or "-" in token:
            parts = [part for part in re.split(r"[._-]+", token) if part]
            for part in parts:
                if len(part) >= 2:
                    yield part


def _counter_from_text(text: str) -> Counter[str]:
    counts: Counter[str] = Counter()
    for token in _iter_tokens(text):
        if len(token) == 1 and not re.fullmatch(r"[\u4e00-\u9fff]", token):
            continue
        counts[token] += 1
    return counts


def _hash_slot(token: str, dimension: int) -> tuple[int, float]:
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
    value = int.from_bytes(digest, byteorder="little", signed=False)
    return value % dimension, -1.0 if value & 1 else 1.0


def _embed_counter(counts: Counter[str], dimension: int) -> list[float]:
    vector = [0.0] * dimension
    for token, freq in counts.items():
        slot, sign = _hash_slot(token, dimension)
        vector[slot] += sign * (1.0 + math.log1p(freq))

    norm = math.sqrt(sum(value * value for value in vector))
    if norm == 0.0:
        return vector
    return [value / norm for value in vector]


def _cosine_similarity(left: Sequence[float], right: Sequence[float]) -> float:
    if not left or not right or len(left) != len(right):
        return 0.0
    return max(0.0, sum(a * b for a, b in zip(left, right)))


def _lexical_overlap(query_counts: Counter[str], doc_counts: Counter[str]) -> float:
    base = sum(query_counts.values())
    if base <= 0:
        return 0.0
    shared = sum(min(freq, doc_counts.get(token, 0)) for token, freq in query_counts.items())
    return shared / base


@dataclass(frozen=True)
class VectorSearchHit:
    """内部搜索命中，便于 UI 或调试查看分数。"""

    content: str
    source: str
    score: float
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VectorStoreSettings:
    """向量库与 embedding 配置。"""

    backend: str
    embedding_provider: str
    persist_directory: Path
    collection_name: str
    distance_space: str = "cosine"
    chunk_chars: int = 900
    overlap: int = 150
    openai_model: str = "text-embedding-3-small"
    openai_api_key: Optional[str] = None
    openai_base_url: Optional[str] = None
    openai_dimensions: Optional[int] = None
    openai_batch_size: int = 32
    openai_timeout_s: float = 120.0
    requested_backend: str = "chroma"


def _safe_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _sanitize_collection_name(text: str) -> str:
    candidate = re.sub(r"[^a-z0-9_-]+", "-", text.lower()).strip("-_")
    if not candidate:
        candidate = "reflection-knowledge"
    if len(candidate) < 3:
        candidate = (candidate + "-kb")[:3]
    return candidate[:63]


def _resolve_runtime_path(raw: Optional[str], code_root: Optional[Path]) -> Path:
    if not raw:
        return default_runtime_dir(code_root) / "chroma"

    path = Path(raw)
    if path.is_absolute():
        return path
    return (_resolve_code_dir(code_root) / path).resolve()


def _normalize_choice(value: Any, *, allowed: set[str], default: str) -> str:
    text = str(value or "").strip().lower()
    return text if text in allowed else default


def _config_block(cfg: dict[str, Any], key: str) -> dict[str, Any]:
    block = cfg.get(key)
    return block if isinstance(block, dict) else {}


def load_vector_store_settings(code_root: Optional[Path] = None) -> VectorStoreSettings:
    """从 config.json 读取向量库设置；未配置时给出合理默认值。"""
    cfg = load_config_file()
    vector_cfg = _config_block(cfg, "vector_store")
    shared_openai = _config_block(cfg, "openai")
    vector_openai = _config_block(vector_cfg, "openai")

    requested_backend = _normalize_choice(
        vector_cfg.get("backend"),
        allowed={"chroma", "sqlite"},
        default="chroma",
    )
    backend = requested_backend if chromadb is not None else "sqlite"
    embedding_provider = _normalize_choice(
        vector_cfg.get("embedding_provider"),
        allowed={"openai", "hash"},
        default="openai",
    )

    model = str(
        vector_openai.get("model")
        or vector_cfg.get("embedding_model")
        or shared_openai.get("embedding_model")
        or "text-embedding-3-small"
    ).strip()
    api_key = str(
        vector_openai.get("api_key")
        or shared_openai.get("api_key")
        or os.environ.get("OPENAI_API_KEY")
        or ""
    ).strip() or None
    base_url = str(
        vector_openai.get("base_url")
        or shared_openai.get("base_url")
        or os.environ.get("OPENAI_BASE_URL")
        or ""
    ).strip() or None
    dimensions_raw = vector_openai.get("dimensions", vector_cfg.get("embedding_dimensions"))
    dimensions = _safe_int(dimensions_raw, 0) or None
    batch_size = max(1, min(_safe_int(vector_openai.get("batch_size"), 32), 256))
    timeout_s = max(10.0, _safe_float(vector_openai.get("timeout_s"), 120.0))

    collection_raw = str(vector_cfg.get("collection_name") or "").strip()
    if not collection_raw:
        model_part = re.sub(r"[^a-z0-9]+", "-", model.lower()).strip("-")
        dim_part = f"d{dimensions}" if dimensions else "dauto"
        provider_part = "openai" if embedding_provider == "openai" else "hash"
        collection_raw = f"reflection-knowledge-{provider_part}-{model_part or 'default'}-{dim_part}"

    return VectorStoreSettings(
        backend=backend,
        embedding_provider=embedding_provider,
        persist_directory=_resolve_runtime_path(vector_cfg.get("persist_directory"), code_root),
        collection_name=_sanitize_collection_name(collection_raw),
        distance_space=_normalize_choice(
            vector_cfg.get("distance"),
            allowed={"cosine", "l2", "ip"},
            default="cosine",
        ),
        chunk_chars=max(200, _safe_int(vector_cfg.get("chunk_chars"), 900)),
        overlap=max(0, _safe_int(vector_cfg.get("overlap"), 150)),
        openai_model=model or "text-embedding-3-small",
        openai_api_key=api_key,
        openai_base_url=base_url,
        openai_dimensions=dimensions,
        openai_batch_size=batch_size,
        openai_timeout_s=timeout_s,
        requested_backend=requested_backend,
    )


class SQLiteRunRepository(RunRepository):
    """将反思运行摘要落到本地 SQLite。"""

    def __init__(self, db_path: Optional[Path | str] = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_runtime_dir() / "reflection_runs.sqlite3"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save_run(self, record: RunRecord) -> None:
        now = _utc_now()
        payload_json = _json_dumps(record.payload)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (run_id, payload_json, created_at, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (record.run_id, payload_json, now, now),
            )
            conn.commit()

    def get_run(self, run_id: str) -> Optional[RunRecord]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT run_id, payload_json, created_at, updated_at FROM runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        if row is None:
            return None

        payload = _load_json_dict(row["payload_json"])
        payload.setdefault("_created_at", row["created_at"])
        payload.setdefault("_updated_at", row["updated_at"])
        return RunRecord(run_id=row["run_id"], payload=payload)

    def count_runs(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS count FROM runs").fetchone()
        return int(row["count"]) if row is not None else 0

    def list_runs(self, *, limit: int = 20) -> list[RunRecord]:
        safe_limit = max(1, min(int(limit), 200))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, payload_json, created_at, updated_at
                FROM runs
                ORDER BY updated_at DESC, created_at DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        records: list[RunRecord] = []
        for row in rows:
            payload = _load_json_dict(row["payload_json"])
            payload.setdefault("_created_at", row["created_at"])
            payload.setdefault("_updated_at", row["updated_at"])
            records.append(RunRecord(run_id=row["run_id"], payload=payload))
        return records


class SQLiteVectorContextProvider(VectorContextProvider):
    """本地 SQLite 持久化的轻量“向量库”实现。"""

    def __init__(
        self,
        db_path: Optional[Path | str] = None,
        *,
        dimension: int = 256,
        min_score: float = 0.08,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_runtime_dir() / "vector_context.sqlite3"
        self.dimension = max(32, int(dimension))
        self.min_score = max(0.0, float(min_score))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vector_documents (
                    doc_id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    content TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    token_counts_json TEXT NOT NULL,
                    embedding_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_vector_source_chunk "
                "ON vector_documents (source, chunk_index)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vector_source ON vector_documents (source)"
            )
            conn.commit()

    def doc_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS count FROM vector_documents").fetchone()
        return int(row["count"]) if row is not None else 0

    def index_text(
        self,
        text: str,
        *,
        source: str,
        metadata: Optional[dict[str, Any]] = None,
        chunk_chars: int = 900,
        overlap: int = 150,
    ) -> int:
        chunks = _chunk_text(text, chunk_chars=chunk_chars, overlap=overlap)
        prepared: list[tuple[int, str, dict[str, Any], Counter[str], list[float]]] = []
        total_chunks = len(chunks)
        base_meta = dict(metadata or {})

        for idx, chunk in enumerate(chunks):
            counts = _counter_from_text(chunk)
            prepared.append(
                (
                    idx,
                    chunk,
                    {
                        **base_meta,
                        "chunk_index": idx,
                        "chunk_count": total_chunks,
                    },
                    counts,
                    _embed_counter(counts, self.dimension),
                )
            )

        now = _utc_now()
        with self._connect() as conn:
            conn.execute("DELETE FROM vector_documents WHERE source = ?", (source,))
            for idx, chunk, chunk_meta, counts, embedding in prepared:
                doc_id = hashlib.sha256(f"{source}#{idx}".encode("utf-8")).hexdigest()
                conn.execute(
                    """
                    INSERT INTO vector_documents (
                        doc_id, source, chunk_index, content, metadata_json,
                        token_counts_json, embedding_json, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        doc_id,
                        source,
                        idx,
                        chunk,
                        _json_dumps(chunk_meta),
                        _json_dumps(dict(counts)),
                        _json_dumps(embedding),
                        now,
                        now,
                    ),
                )
            conn.commit()
        return len(prepared)

    def index_text_file(
        self,
        path: Path | str,
        *,
        source: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        chunk_chars: int = 900,
        overlap: int = 150,
    ) -> int:
        file_path = Path(path).resolve()
        text = _load_text_file(file_path)
        file_meta = dict(metadata or {})
        file_meta.setdefault("kind", "text_file")
        file_meta.setdefault("path", str(file_path))
        return self.index_text(
            text,
            source=source or f"file:{file_path}",
            metadata=file_meta,
            chunk_chars=chunk_chars,
            overlap=overlap,
        )

    def index_files(self, paths: Iterable[Path | str]) -> int:
        indexed = 0
        for raw_path in paths:
            path = Path(raw_path)
            if not path.is_file():
                continue
            indexed += self.index_text_file(path)
        return indexed

    def search(self, query: str, *, k: int = 8) -> list[VectorSearchHit]:
        clean_query = query.strip()
        if not clean_query:
            return []

        query_counts = _counter_from_text(clean_query)
        if not query_counts:
            return []
        query_embedding = _embed_counter(query_counts, self.dimension)

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT source, content, metadata_json, token_counts_json, embedding_json
                FROM vector_documents
                """
            ).fetchall()

        hits: list[VectorSearchHit] = []
        for row in rows:
            doc_counts = _load_json_counter(row["token_counts_json"])
            try:
                embedding = json.loads(row["embedding_json"])
            except json.JSONDecodeError:
                continue
            if not isinstance(embedding, list):
                continue

            cosine = _cosine_similarity(query_embedding, embedding)
            lexical = _lexical_overlap(query_counts, doc_counts)
            score = (0.7 * cosine) + (0.3 * lexical)
            if lexical == 0.0 and cosine < self.min_score:
                continue
            if score <= 0.0:
                continue

            hits.append(
                VectorSearchHit(
                    content=str(row["content"]).strip(),
                    source=str(row["source"]),
                    score=round(score, 6),
                    metadata=_load_json_dict(row["metadata_json"]),
                )
            )

        safe_k = max(1, min(int(k), 50))
        hits.sort(key=lambda item: (-item.score, item.source))
        return hits[:safe_k]

    def retrieve(self, query: str, k: int = 8) -> list[str]:
        return [hit.content for hit in self.search(query, k=k)]


class HashEmbeddingFunction(EmbeddingFunction):
    """供 Chroma 回退使用的轻量 embedding。"""

    def __init__(self, *, dimension: int = 256) -> None:
        self.dimension = max(32, int(dimension))

    def __call__(self, input: Documents) -> Embeddings:  # type: ignore[override]
        texts = [str(text or " ") for text in list(input)]
        return [_embed_counter(_counter_from_text(text), self.dimension) for text in texts]

    def name(self) -> str:
        return "hash_embedding"

    def get_config(self) -> dict[str, Any]:
        return {"dimension": self.dimension}


class OpenAICompatibleEmbeddingFunction(EmbeddingFunction):
    """通过 OpenAI 兼容 Embeddings API 生成真实向量。"""

    def __init__(
        self,
        *,
        api_key: str,
        model: str,
        base_url: Optional[str] = None,
        dimensions: Optional[int] = None,
        batch_size: int = 32,
        timeout_s: float = 120.0,
    ) -> None:
        self.api_key = api_key.strip()
        self.model = model.strip()
        self.base_url = base_url.strip() if base_url else None
        self.dimensions = dimensions
        self.batch_size = max(1, min(int(batch_size), 256))
        self.timeout_s = max(10.0, float(timeout_s))

        if OpenAI is None:
            raise RuntimeError(
                "openai 包未安装，无法启用真实 embedding。请先安装 requirements-static-ui.txt。"
            ) from _OPENAI_IMPORT_ERROR
        if not self.api_key:
            raise RuntimeError("未配置 OpenAI embedding API key。")

        self.client = OpenAI(
            api_key=self.api_key,
            base_url=self.base_url or None,
            timeout=self.timeout_s,
        )

    def __call__(self, input: Documents) -> Embeddings:  # type: ignore[override]
        texts = [str(text).strip() or " " for text in list(input)]
        vectors: list[list[float]] = []
        for start in range(0, len(texts), self.batch_size):
            batch = texts[start : start + self.batch_size]
            req: dict[str, Any] = {
                "input": batch,
                "model": self.model,
            }
            if self.dimensions is not None:
                req["dimensions"] = self.dimensions
            resp = self.client.embeddings.create(**req)
            vectors.extend([list(item.embedding) for item in resp.data])
        return vectors

    def name(self) -> str:
        return "openai_compatible_embedding"

    def get_config(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "base_url": self.base_url,
            "dimensions": self.dimensions,
            "batch_size": self.batch_size,
        }


def _distance_to_score(distance: Optional[float], space: str) -> float:
    if distance is None:
        return 0.0
    value = max(0.0, float(distance))
    if space == "ip":
        return round(value, 6)
    if space == "cosine":
        return round(max(0.0, 1.0 - (value / 2.0)), 6)
    return round(1.0 / (1.0 + value), 6)


class ChromaVectorContextProvider(VectorContextProvider):
    """基于 Chroma 的持久化向量库。"""

    def __init__(
        self,
        persist_directory: Path | str,
        *,
        collection_name: str,
        embedding_function: EmbeddingFunction,
        distance_space: str = "cosine",
        chunk_chars: int = 900,
        overlap: int = 150,
    ) -> None:
        if chromadb is None:
            raise RuntimeError(
                "chromadb 包未安装，无法启用 Chroma 向量库。"
            ) from _CHROMADB_IMPORT_ERROR

        self.persist_directory = Path(persist_directory)
        self.persist_directory.mkdir(parents=True, exist_ok=True)
        self.collection_name = collection_name
        self.embedding_function = embedding_function
        self.distance_space = distance_space
        self.chunk_chars = max(200, int(chunk_chars))
        self.overlap = max(0, int(overlap))
        self.client = chromadb.PersistentClient(path=str(self.persist_directory))
        self.collection = self._get_or_create_collection()

    def _get_or_create_collection(self):
        create_kwargs = {
            "name": self.collection_name,
            "embedding_function": self.embedding_function,
        }
        try:
            return self.client.get_or_create_collection(
                **create_kwargs,
                configuration={"hnsw": {"space": self.distance_space}},
            )
        except TypeError:
            try:
                return self.client.get_or_create_collection(
                    **create_kwargs,
                    metadata={"hnsw:space": self.distance_space},
                )
            except TypeError:
                return self.client.get_or_create_collection(**create_kwargs)

    def _batch_size(self) -> int:
        getter = getattr(self.client, "get_max_batch_size", None)
        if callable(getter):
            try:
                value = int(getter())
                if value > 0:
                    return value
            except Exception:
                pass
        return 100

    def _delete_by_source(self, source: str) -> None:
        try:
            self.collection.delete(where={"source": source})
            return
        except Exception:
            pass

        try:
            found = self.collection.get(where={"source": source}, include=[])
            ids = list(found.get("ids") or [])
            if ids:
                self.collection.delete(ids=ids)
        except Exception:
            return

    def doc_count(self) -> int:
        return int(self.collection.count())

    def index_text(
        self,
        text: str,
        *,
        source: str,
        metadata: Optional[dict[str, Any]] = None,
        chunk_chars: Optional[int] = None,
        overlap: Optional[int] = None,
    ) -> int:
        chunks = _chunk_text(
            text,
            chunk_chars=chunk_chars or self.chunk_chars,
            overlap=overlap if overlap is not None else self.overlap,
        )
        self._delete_by_source(source)
        if not chunks:
            return 0

        base_meta = dict(metadata or {})
        ids = [
            hashlib.sha256(f"{source}#{idx}".encode("utf-8")).hexdigest()
            for idx in range(len(chunks))
        ]
        metadatas = [
            {
                **base_meta,
                "source": source,
                "chunk_index": idx,
                "chunk_count": len(chunks),
            }
            for idx in range(len(chunks))
        ]

        batch_size = self._batch_size()
        for start in range(0, len(chunks), batch_size):
            end = start + batch_size
            self.collection.upsert(
                ids=ids[start:end],
                documents=chunks[start:end],
                metadatas=metadatas[start:end],
            )
        return len(chunks)

    def index_text_file(
        self,
        path: Path | str,
        *,
        source: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        chunk_chars: Optional[int] = None,
        overlap: Optional[int] = None,
    ) -> int:
        file_path = Path(path).resolve()
        text = _load_text_file(file_path)
        file_meta = dict(metadata or {})
        file_meta.setdefault("kind", "text_file")
        file_meta.setdefault("path", str(file_path))
        return self.index_text(
            text,
            source=source or f"file:{file_path}",
            metadata=file_meta,
            chunk_chars=chunk_chars,
            overlap=overlap,
        )

    def index_files(self, paths: Iterable[Path | str]) -> int:
        indexed = 0
        for raw_path in paths:
            path = Path(raw_path)
            if not path.is_file():
                continue
            indexed += self.index_text_file(path)
        return indexed

    def search(self, query: str, *, k: int = 8) -> list[VectorSearchHit]:
        clean_query = query.strip()
        if not clean_query:
            return []

        safe_k = max(1, min(int(k), 50))
        result = self.collection.query(
            query_texts=[clean_query],
            n_results=safe_k,
            include=["documents", "metadatas", "distances"],
        )

        docs = list((result.get("documents") or [[]])[0] or [])
        metas = list((result.get("metadatas") or [[]])[0] or [])
        distances = list((result.get("distances") or [[]])[0] or [])

        hits: list[VectorSearchHit] = []
        for idx, content in enumerate(docs):
            meta = metas[idx] if idx < len(metas) and isinstance(metas[idx], dict) else {}
            distance = distances[idx] if idx < len(distances) else None
            hits.append(
                VectorSearchHit(
                    content=str(content).strip(),
                    source=str(meta.get("source") or meta.get("path") or self.collection_name),
                    score=_distance_to_score(distance, self.distance_space),
                    metadata=dict(meta),
                )
            )
        return hits

    def retrieve(self, query: str, k: int = 8) -> list[str]:
        return [hit.content for hit in self.search(query, k=k)]


def seed_default_knowledge_base(
    vector_ctx: Any,
    *,
    code_root: Optional[Path] = None,
) -> int:
    """把项目内默认说明文档写入本地向量库。"""
    indexer = getattr(vector_ctx, "index_files", None)
    if not callable(indexer):
        return 0
    return int(indexer(default_knowledge_files(code_root)))


@dataclass(frozen=True)
class RuntimeStores:
    """默认应用入口可直接注入的一组本地依赖。"""

    runtime_dir: Path
    vector_ctx: Any
    run_repo: SQLiteRunRepository
    knowledge_files: tuple[Path, ...] = field(default_factory=tuple)
    vector_backend: str = "sqlite"
    embedding_provider: str = "hash"
    vector_store_path: Optional[Path] = None
    collection_name: Optional[str] = None
    fallback_reason: Optional[str] = None


def _build_vector_context(
    settings: VectorStoreSettings,
    runtime_dir: Path,
) -> tuple[Any, str, str, Optional[Path], Optional[str], Optional[str]]:
    fallback_reason: Optional[str] = None
    if settings.requested_backend == "chroma" and settings.backend != "chroma":
        fallback_reason = "chromadb 未安装，已回退到 SQLite 轻量检索。"

    if settings.backend == "chroma":
        embedding_provider = settings.embedding_provider
        try:
            if embedding_provider == "openai":
                embedding_function = OpenAICompatibleEmbeddingFunction(
                    api_key=settings.openai_api_key or "",
                    base_url=settings.openai_base_url,
                    model=settings.openai_model,
                    dimensions=settings.openai_dimensions,
                    batch_size=settings.openai_batch_size,
                    timeout_s=settings.openai_timeout_s,
                )
            else:
                embedding_function = HashEmbeddingFunction()
        except Exception as exc:
            embedding_provider = "hash"
            fallback_reason = f"embedding fallback: {exc}"
            embedding_function = HashEmbeddingFunction()

        try:
            provider = ChromaVectorContextProvider(
                settings.persist_directory,
                collection_name=settings.collection_name,
                embedding_function=embedding_function,
                distance_space=settings.distance_space,
                chunk_chars=settings.chunk_chars,
                overlap=settings.overlap,
            )
            return (
                provider,
                "chroma",
                embedding_provider,
                settings.persist_directory,
                settings.collection_name,
                fallback_reason,
            )
        except Exception as exc:
            fallback_reason = (
                f"{fallback_reason}; " if fallback_reason else ""
            ) + f"chroma unavailable: {exc}"

    sqlite_path = runtime_dir / "vector_context.sqlite3"
    return (
        SQLiteVectorContextProvider(sqlite_path),
        "sqlite",
        "hash",
        sqlite_path,
        None,
        fallback_reason,
    )


def build_default_runtime_stores(
    *,
    code_root: Optional[Path] = None,
    seed_if_empty: bool = True,
) -> RuntimeStores:
    """构造默认本地存储，并在向量库为空时自动索引说明文档。"""
    runtime_dir = default_runtime_dir(code_root)
    knowledge_files = default_knowledge_files(code_root)
    settings = load_vector_store_settings(code_root)
    vector_ctx, vector_backend, embedding_provider, vector_store_path, collection_name, fallback_reason = _build_vector_context(
        settings,
        runtime_dir,
    )
    if seed_if_empty and vector_ctx.doc_count() == 0 and knowledge_files:
        seed_default_knowledge_base(vector_ctx, code_root=code_root)
    run_repo = SQLiteRunRepository(runtime_dir / "reflection_runs.sqlite3")
    return RuntimeStores(
        runtime_dir=runtime_dir,
        vector_ctx=vector_ctx,
        run_repo=run_repo,
        knowledge_files=knowledge_files,
        vector_backend=vector_backend,
        embedding_provider=embedding_provider,
        vector_store_path=vector_store_path,
        collection_name=collection_name,
        fallback_reason=fallback_reason,
    )
