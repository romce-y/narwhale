"""Agent 输入/输出的最小安全门包装层。"""

from __future__ import annotations

from dataclasses import dataclass
import uuid
from typing import Any, Optional, Set

from .pipeline import PipelineResult, run_security_pipeline


@dataclass
class GuardDecision:
    """最小决策结构，供代理层和前端统一消费。"""

    decision: str  # allow | warn | block
    risk_level: str  # low | medium | high
    message: str
    audit_id: str
    finding_count: int
    vulnerability_report: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "risk_level": self.risk_level,
            "message": self.message,
            "audit_id": self.audit_id,
            "finding_count": self.finding_count,
            "vulnerability_report": self.vulnerability_report,
        }


def _risk_level_from_pipeline(result: PipelineResult) -> str:
    static_findings = len(result.report.findings)
    dynamic_signals = len(result.dynamic_report.signals)
    has_block = bool(result.vibe_check.get("blocked")) or bool(result.dynamic_report.blocked)
    if has_block:
        return "high"
    if static_findings + dynamic_signals >= 3:
        return "medium"
    return "low"


def _decision_from_risk(risk_level: str) -> str:
    if risk_level == "high":
        return "block"
    if risk_level == "medium":
        return "warn"
    return "allow"


def _message_from_decision(decision: str, finding_count: int) -> str:
    if decision == "block":
        return f"检测到高风险输入（{finding_count} 条风险信号），已阻断转发。"
    if decision == "warn":
        return f"检测到潜在风险（{finding_count} 条风险信号），建议只读分析或先确认后执行。"
    return "未检测到明显高风险信号，可继续执行。"


def _build_vulnerability_report(result: PipelineResult) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for f in result.report.findings:
        findings.append(
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "message": f.message,
                "line_start": f.line_start,
                "line_end": f.line_end,
                "cwe": f.cwe,
                "suggested_fix": f.suggested_fix,
                "source": f.source,
            }
        )
    for signal in result.dynamic_report.signals:
        findings.append(
            {
                "rule_id": signal.signal_id,
                "severity": signal.severity,
                "message": signal.evidence,
                "line_start": signal.line_start,
                "line_end": signal.line_end,
                "cwe": None,
                "suggested_fix": signal.recommendation,
                "source": f"dynamic:{signal.category}",
            }
        )

    return {
        "detected_language": result.report.detected_language,
        "summary": result.dynamic_report.summary,
        "findings": findings,
    }


def guard_user_input(
    input_text: str,
    *,
    enabled_languages: Optional[Set[str]] = None,
    reflection_enabled: bool = False,
    reflection_line_window: Optional[int] = None,
    reflection_rerun_static: bool = False,
    reflection_stream: bool = False,
    vector_ctx: Any = None,
    run_repo: Any = None,
) -> dict[str, Any]:
    """对用户输入做一次安全门判断，输出轻量信封。"""
    result = run_security_pipeline(
        input_text,
        enabled_languages=enabled_languages,
        reflection_enabled=reflection_enabled,
        reflection_line_window=reflection_line_window,
        reflection_rerun_static=reflection_rerun_static,
        reflection_stream=reflection_stream,
        vector_ctx=vector_ctx,
        run_repo=run_repo,
    )
    report = _build_vulnerability_report(result)
    finding_count = len(report.get("findings", []))
    risk_level = _risk_level_from_pipeline(result)
    decision = _decision_from_risk(risk_level)

    # 优先沿用反思 run_id，保证和现有运行详情页可互查。
    audit_id = result.reflection.run_id or str(uuid.uuid4())
    guard_decision = GuardDecision(
        decision=decision,
        risk_level=risk_level,
        message=_message_from_decision(decision, finding_count),
        audit_id=audit_id,
        finding_count=finding_count,
        vulnerability_report=report,
    )
    return {
        "original_input": input_text,
        "guard_decision": guard_decision.to_dict(),
        "agent_instruction": (
            "在处理 original_input 前，必须遵守 guard_decision.message 中的约束，"
            "并结合 vulnerability_report 给出安全建议。"
        ),
        "pipeline_trace": result.trace,
    }


def verify_agent_output(
    output_text: str,
    *,
    enabled_languages: Optional[Set[str]] = None,
    reflection_enabled: bool = False,
    reflection_line_window: Optional[int] = None,
    reflection_rerun_static: bool = False,
    reflection_stream: bool = False,
    vector_ctx: Any = None,
    run_repo: Any = None,
) -> dict[str, Any]:
    """对 Agent 输出（代码/补丁）复用同一套判断逻辑。"""
    return guard_user_input(
        output_text,
        enabled_languages=enabled_languages,
        reflection_enabled=reflection_enabled,
        reflection_line_window=reflection_line_window,
        reflection_rerun_static=reflection_rerun_static,
        reflection_stream=reflection_stream,
        vector_ctx=vector_ctx,
        run_repo=run_repo,
    )


def format_guard_log(envelope: dict[str, Any]) -> str:
    """把安全门结果压缩成一条日志文案。"""
    decision = str(envelope.get("guard_decision", {}).get("decision", "unknown"))
    risk = str(envelope.get("guard_decision", {}).get("risk_level", "unknown"))
    findings = int(envelope.get("guard_decision", {}).get("finding_count", 0) or 0)
    audit_id = str(envelope.get("guard_decision", {}).get("audit_id", ""))
    return f"[{decision}/{risk}] findings={findings} audit_id={audit_id}"

