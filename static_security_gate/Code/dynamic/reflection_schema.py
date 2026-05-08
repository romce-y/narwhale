"""反思模块：Pydantic 输入/输出与 Static + LiteDynamic 序列化。"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field

from static_audit.types import Finding, StaticAuditReport

from .stub import DynamicAuditReport


class ReflectionFindingModel(BaseModel):
    """与 Static Finding 对齐的 JSON 形态。"""

    rule_id: str
    message: str
    severity: str
    line_start: int
    line_end: int
    source: str = "vibeguard"
    cwe: Optional[str] = None
    suggested_fix: Optional[str] = None
    needs_manual: bool = False


class ReflectionInput(BaseModel):
    """送入大模型的结构化上下文（必选含 Lite 动态报告）。"""

    code: str = Field(description="待审源码全文或行窗口切片")
    detected_language: str = "unknown"
    static_findings: list[ReflectionFindingModel] = Field(default_factory=list)
    dynamic_report: dict[str, Any] = Field(
        default_factory=dict,
        description="DynamicAuditReport.to_dict()",
    )
    vibe_findings_block: str = Field(
        default="",
        description="prompt_extra(chk) 或等价 JSON 文本，供提示词拼接",
    )
    retrieved_context: list[str] = Field(
        default_factory=list,
        description="VectorContextProvider 预留检索片段，可为空",
    )

    def user_payload_json(self) -> str:
        """供 LLM user 消息附带的紧凑 JSON（不含 code 时可由调用方拆分）。"""
        body = self.model_dump(mode="json")
        return json.dumps(body, ensure_ascii=False, indent=2)


def _truncate_text(text: str, *, max_chars: int, label: str = "...<truncated>...") -> str:
    if max_chars <= 0 or len(text) <= max_chars:
        return text

    if max_chars <= len(label) + 8:
        return text[:max_chars]

    head = (max_chars - len(label)) // 2
    tail = max_chars - len(label) - head
    return f"{text[:head]}{label}{text[-tail:]}"


def _dedupe_texts(values: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        value = raw.strip()
        if not value or value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out


def _trim_dynamic_payload(payload: dict[str, Any], *, max_signals: int = 12) -> dict[str, Any]:
    data = json.loads(json.dumps(payload, ensure_ascii=False))
    signals = data.get("signals")
    if isinstance(signals, list) and len(signals) > max_signals:
        data["signals"] = signals[:max_signals]
        data["truncated_signal_count"] = len(signals) - max_signals

    next_steps = data.get("next_steps")
    if isinstance(next_steps, list) and len(next_steps) > 6:
        data["next_steps"] = next_steps[:6]
        data["truncated_next_steps"] = len(next_steps) - 6
    return data


def finding_to_model(f: Finding) -> ReflectionFindingModel:
    return ReflectionFindingModel(
        rule_id=f.rule_id,
        message=f.message,
        severity=f.severity,
        line_start=f.line_start,
        line_end=f.line_end,
        source=f.source,
        cwe=f.cwe,
        suggested_fix=f.suggested_fix,
        needs_manual=f.needs_manual,
    )


def static_report_to_findings_models(report: StaticAuditReport) -> list[ReflectionFindingModel]:
    return [finding_to_model(f) for f in report.findings]


def build_reflection_input(
    code: str,
    report: StaticAuditReport,
    dynamic_report: DynamicAuditReport,
    vibe_findings_block: str,
    *,
    line_window: Optional[int] = None,
    retrieved_context: Optional[list[str]] = None,
) -> ReflectionInput:
    """组装 ReflectionInput；可选按 findings 合并行窗口裁剪 code。"""
    windowed = code
    if line_window is not None and line_window > 0 and report.findings:
        lines = code.splitlines()
        n = len(lines)
        spans: list[tuple[int, int]] = []
        for f in report.findings:
            lo = max(1, f.line_start - line_window)
            hi = min(n, f.line_end + line_window)
            spans.append((lo, hi))
        spans.sort()
        merged: list[tuple[int, int]] = []
        for lo, hi in spans:
            if not merged or lo > merged[-1][1] + 1:
                merged.append((lo, hi))
            else:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        parts: list[str] = []
        for lo, hi in merged:
            block = "\n".join(f"L{i}|{lines[i - 1]}" for i in range(lo, hi + 1))
            parts.append(block)
        windowed = "\n\n--- window ---\n\n".join(parts) if parts else code

    compact_code = _truncate_text(windowed, max_chars=12000, label="\n...\n<code truncated>\n...\n")
    compact_vibe = _truncate_text(vibe_findings_block, max_chars=2400)
    compact_retrieved = [
        _truncate_text(text, max_chars=900, label="\n...\n<context truncated>\n...\n")
        for text in _dedupe_texts(retrieved_context or [])[:4]
    ]
    compact_findings = static_report_to_findings_models(report)[:12]
    compact_dynamic = _trim_dynamic_payload(dynamic_report.to_dict())

    return ReflectionInput(
        code=compact_code,
        detected_language=report.detected_language or "unknown",
        static_findings=compact_findings,
        dynamic_report=compact_dynamic,
        vibe_findings_block=compact_vibe,
        retrieved_context=compact_retrieved,
    )


class ReflectionResult(BaseModel):
    """模型结构化输出 + 本地元数据。"""

    model_config = ConfigDict(extra="ignore")

    verdict: str = Field(
        description="pass | concerns | fail | uncertain",
    )
    confidence: str = Field(default="medium", description="low | medium | high")
    rationale: str = ""
    suggested_patch: Optional[str] = Field(
        default=None,
        description="可选：完整替换文件或片段的补丁/改写建议",
    )
    references_cwe: list[str] = Field(default_factory=list)
    skipped_reason: Optional[str] = Field(
        default=None,
        description="未调用模型时填写原因",
    )
    model: Optional[str] = Field(default=None, description="实际使用的模型 id")
    raw_text: Optional[str] = Field(default=None, description="原始模型输出，便于排错")
    run_id: Optional[str] = Field(default=None, description="本次反思写入运行库后的 id")
    streamed: bool = Field(default=False, description="是否使用了流式返回")
    input_chars: int = Field(default=0, description="送入反思模型的 JSON 字符数")
    retrieval_query: Optional[str] = Field(default=None, description="向量检索查询串")
    retrieved_context_count: int = Field(default=0, description="实际拼入反思的检索片段数")
    retrieved_context: list[str] = Field(
        default_factory=list,
        description="反思阶段实际使用的完整检索片段",
    )
    retrieved_context_preview: list[str] = Field(
        default_factory=list,
        description="检索片段预览，便于页面排查上下文质量",
    )
    request_payload_json: Optional[str] = Field(
        default=None,
        description="送入模型的 JSON payload 文本",
    )
    system_prompt: Optional[str] = Field(default=None, description="反思 system prompt")
    user_prompt: Optional[str] = Field(default=None, description="反思 user prompt")

    @classmethod
    def skipped(cls, reason: str) -> ReflectionResult:
        return cls(
            verdict="skipped",
            confidence="low",
            rationale="",
            skipped_reason=reason,
        )

    @classmethod
    def from_llm_json(cls, text: str, *, model: Optional[str] = None) -> ReflectionResult:
        parsed = cls.model_validate_json(text)
        return parsed.model_copy(update={"model": model, "raw_text": text})
