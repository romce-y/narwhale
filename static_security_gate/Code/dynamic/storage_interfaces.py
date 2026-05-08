"""向量检索与运行记录：Protocol 定义 + 空实现。

生产路径请使用 `local_storage` 中的 `SQLiteRunRepository`、
`SQLiteVectorContextProvider` / `ChromaVectorContextProvider` 等具体实现；
`NullVectorContextProvider` 与 `NoOpRunRepository` 仍用于无存储/无检索场景。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional, Protocol, runtime_checkable


@runtime_checkable
class VectorContextProvider(Protocol):
    """预留给 CWE/规范/修复示例 等 RAG 注入。"""

    def retrieve(self, query: str, k: int = 8) -> list[str]:
        ...


class NullVectorContextProvider:
    """恒返回空列表，调用方照常拼接 prompt。"""

    def retrieve(self, query: str, k: int = 8) -> list[str]:
        _ = (query, k)
        return []


@dataclass
class RunRecord:
    """单条运行记录：`SQLiteRunRepository` 将 `payload` 以 JSON 持久化。"""

    run_id: str
    payload: dict[str, Any]


@runtime_checkable
class RunRepository(Protocol):
    """运行记录读写（默认 SQLite 实现见 `local_storage.SQLiteRunRepository`）。"""

    def save_run(self, record: RunRecord) -> None:
        ...

    def get_run(self, run_id: str) -> Optional[RunRecord]:
        ...


class NoOpRunRepository:
    """不落库。"""

    def save_run(self, record: RunRecord) -> None:
        _ = record

    def get_run(self, run_id: str) -> Optional[RunRecord]:
        _ = run_id
        return None
