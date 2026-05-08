"""静态审计结果类型与动态层预留接口。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Protocol


@dataclass
class Finding:
    """单条发现：universal_pattern 或 vibe（语言规则）。"""

    rule_id: str
    message: str
    severity: str  # "info" | "warning" | "error"
    line_start: int
    line_end: int
    source: str  # "vibeguard" 等
    cwe: Optional[str] = None
    suggested_fix: Optional[str] = None
    needs_manual: bool = False


@dataclass
class StaticAuditReport:
    """一次完整静态审计输出。"""

    original_code: str
    fixed_code: str
    findings: list[Finding] = field(default_factory=list)
    detected_language: str = "unknown"


class DynamicAuditHook(Protocol):
    """预留：动态审计完成后可回调，将 LLM 结果与静态 findings 对齐（当前未实现）。"""

    def __call__(
        self,
        report: StaticAuditReport,
        context: dict[str, Any],
    ) -> Optional[StaticAuditReport]: ...
