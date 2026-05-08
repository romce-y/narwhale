"""静态 → Vibe → LiteDynamic → Reflection → 可选静态回归。"""

from __future__ import annotations

from datetime import datetime, timezone
from dataclasses import dataclass, field
import uuid
from typing import Any, Callable, Optional, Set

from static_audit import run_static_audit
from static_audit.types import Finding
from static_audit.types import StaticAuditReport
from static_audit.vibe_checker import VibeChecker, prompt_extra

from .reflection import run_reflection_review
from .reflection_schema import ReflectionResult
from .storage_interfaces import RunRecord, RunRepository, VectorContextProvider
from .stub import DynamicAuditReport, run_dynamic_audit

PipelineTraceCallback = Callable[[dict[str, Any]], None]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _append_trace(
    trace: list[dict[str, Any]],
    callback: Optional[PipelineTraceCallback],
    *,
    stage: str,
    status: str,
    message: str,
    **details: Any,
) -> None:
    event = {
        "timestamp": _utc_now(),
        "stage": stage,
        "status": status,
        "message": message,
        "details": details,
    }
    trace.append(event)
    if callback is not None:
        try:
            callback(event)
        except Exception:
            return


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    return {
        "rule_id": finding.rule_id,
        "message": finding.message,
        "severity": finding.severity,
        "line_start": finding.line_start,
        "line_end": finding.line_end,
        "source": finding.source,
        "cwe": finding.cwe,
        "suggested_fix": finding.suggested_fix,
        "needs_manual": finding.needs_manual,
    }


def _static_report_to_dict(report: StaticAuditReport) -> dict[str, Any]:
    return {
        "detected_language": report.detected_language,
        "original_code": report.original_code,
        "fixed_code": report.fixed_code,
        "findings": [_finding_to_dict(f) for f in report.findings],
    }


def _rerun_report_to_dict(report: Optional[StaticAuditReport]) -> Optional[dict[str, Any]]:
    if report is None:
        return None
    return _static_report_to_dict(report)


def _persist_run_detail(
    *,
    run_repo: Optional[RunRepository],
    code: str,
    language: Optional[str],
    enabled_languages: Optional[Set[str]],
    reflection_enabled: bool,
    reflection_line_window: Optional[int],
    reflection_rerun_static: bool,
    reflection_stream: bool,
    report: StaticAuditReport,
    vibe_check: dict[str, Any],
    vibe_prompt: str,
    dynamic_report: DynamicAuditReport,
    reflection: ReflectionResult,
    rerun_report: Optional[StaticAuditReport],
    trace: list[dict[str, Any]],
    vector_ctx: Optional[VectorContextProvider],
) -> ReflectionResult:
    if run_repo is None:
        return reflection
    if not reflection_enabled and not reflection.run_id:
        return reflection

    run_id = reflection.run_id or str(uuid.uuid4())
    reflection_for_storage = reflection.model_copy(update={"run_id": run_id})
    payload = {
        "record_type": "reflection_run_detail",
        "schema_version": 1,
        "summary": {
            "verdict": reflection_for_storage.verdict,
            "confidence": reflection_for_storage.confidence,
            "skipped_reason": reflection_for_storage.skipped_reason,
            "model": reflection_for_storage.model,
            "detected_language": report.detected_language,
            "dynamic_risk": dynamic_report.risk_score,
            "references_cwe": reflection_for_storage.references_cwe,
            "streamed": reflection_for_storage.streamed,
            "input_chars": reflection_for_storage.input_chars,
            "retrieved_context_count": reflection_for_storage.retrieved_context_count,
        },
        "request": {
            "code": code,
            "language": language,
            "enabled_languages": sorted(enabled_languages or []),
            "reflection_enabled": reflection_enabled,
            "reflection_line_window": reflection_line_window,
            "reflection_rerun_static": reflection_rerun_static,
            "reflection_stream": reflection_stream,
        },
        "runtime": {
            "vector_context_provider": type(vector_ctx).__name__ if vector_ctx is not None else None,
            "run_repository": type(run_repo).__name__,
        },
        "artifacts": {
            "static_report": _static_report_to_dict(report),
            "vibe_check": vibe_check,
            "vibe_prompt": vibe_prompt,
            "dynamic_report": dynamic_report.to_dict(),
            "reflection": reflection_for_storage.model_dump(mode="json"),
            "rerun_report": _rerun_report_to_dict(rerun_report),
            "trace": trace,
        },
        "replay": {
            "code": code,
            "vg_languages": sorted(enabled_languages or []),
            "enable_reflection": reflection_enabled,
            "reflection_line_window": reflection_line_window,
            "reflection_stream": reflection_stream,
            "rerun_static_on_patch": reflection_rerun_static,
        },
        "verdict": reflection_for_storage.verdict,
        "confidence": reflection_for_storage.confidence,
        "model": reflection_for_storage.model,
        "detected_language": report.detected_language,
        "dynamic_risk": dynamic_report.risk_score,
        "references_cwe": reflection_for_storage.references_cwe,
        "static_rules": [f.rule_id for f in report.findings[:10]],
        "retrieved_context_count": reflection_for_storage.retrieved_context_count,
        "retrieved_context_preview": reflection_for_storage.retrieved_context_preview,
        "input_chars": reflection_for_storage.input_chars,
        "streamed": reflection_for_storage.streamed,
    }
    run_repo.save_run(RunRecord(run_id=run_id, payload=payload))
    return reflection_for_storage


@dataclass
class PipelineResult:
    """一次完整流水线输出（顺序：静态 → vibe → lite → 反思 → 可选回归）。"""

    report: StaticAuditReport
    vibe_check: dict[str, Any]
    dynamic_report: DynamicAuditReport
    reflection: ReflectionResult
    rerun_report: Optional[StaticAuditReport] = None
    vibe_prompt: str = field(default_factory=str)
    trace: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.vibe_prompt:
            self.vibe_prompt = prompt_extra(self.vibe_check)


def run_security_pipeline(
    code: str,
    *,
    language: Optional[str] = None,
    enabled_languages: Optional[Set[str]] = None,
    reflection_enabled: bool = False,
    reflection_line_window: Optional[int] = None,
    reflection_rerun_static: bool = False,
    vector_ctx: Optional[VectorContextProvider] = None,
    run_repo: Optional[RunRepository] = None,
    reflection_stream: bool = False,
    trace_callback: Optional[PipelineTraceCallback] = None,
    reflection_progress_callback: Optional[Callable[[str, dict[str, Any]], None]] = None,
) -> PipelineResult:
    """
    固定顺序：run_static_audit → VibeChecker.check → run_dynamic_audit → run_reflection_review（可 Gate 跳过）。
    reflection_rerun_static：若反思返回的 suggested_patch 非空，则对该字符串再跑静态。
    """
    trace: list[dict[str, Any]] = []

    _append_trace(
        trace,
        trace_callback,
        stage="static",
        status="running",
        message="开始静态审计",
    )
    report = run_static_audit(code, language=language)
    _append_trace(
        trace,
        trace_callback,
        stage="static",
        status="completed",
        message="静态审计完成",
        findings=len(report.findings),
        language=report.detected_language,
    )

    _append_trace(
        trace,
        trace_callback,
        stage="vibe",
        status="running",
        message="开始汇总 vibe 检查结果",
    )
    chk = VibeChecker(enabled=enabled_languages).check(code)
    _append_trace(
        trace,
        trace_callback,
        stage="vibe",
        status="completed",
        message="vibe 检查完成",
        blocked=bool(chk.get("blocked")),
        issue_count=len(chk.get("issues", []) or []),
    )

    _append_trace(
        trace,
        trace_callback,
        stage="dynamic",
        status="running",
        message="开始轻型动态检测",
    )
    dynamic_report = run_dynamic_audit(
        code,
        {
            "report": report,
            "vibe_check": chk,
            "detected_language": report.detected_language,
        },
    )
    _append_trace(
        trace,
        trace_callback,
        stage="dynamic",
        status="completed",
        message="轻型动态检测完成",
        risk_score=dynamic_report.risk_score,
        signals=len(dynamic_report.signals),
        blocked=dynamic_report.blocked,
    )
    vibe_prompt = prompt_extra(chk)
    rerun_report: Optional[StaticAuditReport] = None

    def _reflection_progress(event: str, payload: dict[str, Any]) -> None:
        if event != "llm_delta":
            detail = dict(payload)
            message = {
                "started": "反思阶段已启动",
                "retrieval_started": "开始检索反思上下文",
                "retrieval_completed": "反思上下文检索完成",
                "prompt_ready": "反思提示词已准备完成",
                "llm_started": "开始请求大模型反思",
                "llm_completed": "大模型反思返回完成",
                "saved": "反思结果已写入运行记录",
                "skipped": "反思阶段已跳过",
                "error": "反思阶段发生错误",
            }.get(event, f"反思事件：{event}")
            _append_trace(
                trace,
                trace_callback,
                stage="reflection",
                status=event,
                message=message,
                **detail,
            )
        if reflection_progress_callback is not None:
            try:
                reflection_progress_callback(event, payload)
            except Exception:
                return

    reflection = run_reflection_review(
        code,
        report,
        dynamic_report,
        vibe_prompt,
        enabled=reflection_enabled,
        line_window=reflection_line_window,
        vector_ctx=vector_ctx,
        run_repo=run_repo,
        stream=reflection_stream,
        progress_callback=_reflection_progress,
    )

    if (
        reflection_rerun_static
        and reflection.suggested_patch
        and reflection.suggested_patch.strip()
        and reflection.verdict not in {"skipped", "error"}
    ):
        _append_trace(
            trace,
            trace_callback,
            stage="rerun_static",
            status="running",
            message="开始对 suggested_patch 做静态回归",
        )
        rerun_report = run_static_audit(reflection.suggested_patch.strip(), language=language)
        _append_trace(
            trace,
            trace_callback,
            stage="rerun_static",
            status="completed",
            message="补丁静态回归完成",
            findings=len(rerun_report.findings),
        )
    else:
        _append_trace(
            trace,
            trace_callback,
            stage="rerun_static",
            status="skipped",
            message="补丁静态回归未执行",
            enabled=reflection_rerun_static,
            verdict=reflection.verdict,
            has_patch=bool(reflection.suggested_patch and reflection.suggested_patch.strip()),
        )

    reflection = _persist_run_detail(
        run_repo=run_repo,
        code=code,
        language=language,
        enabled_languages=enabled_languages,
        reflection_enabled=reflection_enabled,
        reflection_line_window=reflection_line_window,
        reflection_rerun_static=reflection_rerun_static,
        reflection_stream=reflection_stream,
        report=report,
        vibe_check=chk,
        vibe_prompt=vibe_prompt,
        dynamic_report=dynamic_report,
        reflection=reflection,
        rerun_report=rerun_report,
        trace=trace,
        vector_ctx=vector_ctx,
    )

    return PipelineResult(
        report=report,
        vibe_check=chk,
        dynamic_report=dynamic_report,
        reflection=reflection,
        rerun_report=rerun_report,
        vibe_prompt=vibe_prompt,
        trace=trace,
    )
