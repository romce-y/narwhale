"""
用于展示日志的前端页面的代码实现
运行：在 Code 目录执行  streamlit run streamlit_app.py
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path
from typing import Any

_CODE_ROOT = Path(__file__).resolve().parent
if str(_CODE_ROOT) not in sys.path:
    sys.path.insert(0, str(_CODE_ROOT))

import streamlit as st

from dynamic import (
    build_default_runtime_stores,
    run_security_pipeline,
    seed_default_knowledge_base,
)
from static_audit.win_git import (
    bash_status_text,
    find_git_bash,
    install_git_via_winget,
    open_git_download_page,
    winget_available,
)


def _lang_for_block(detected: str) -> str:
    m = {
        "python": "python",
        "c": "c",
        "cpp": "cpp",
        "javascript": "javascript",
        "typescript": "typescript",
        "go": "go",
        "rust": "rust",
        "java": "java",
    }
    return m.get(detected, "text")


@st.cache_resource(show_spinner=False)
def _runtime_stores():
    return build_default_runtime_stores(code_root=_CODE_ROOT)


def _format_trace_line(event: dict[str, object]) -> str:
    stage = str(event.get("stage", "unknown"))
    message = str(event.get("message", ""))
    status = str(event.get("status", ""))
    details = event.get("details")
    summary_bits: list[str] = []
    if isinstance(details, dict):
        for key in (
            "language",
            "findings",
            "signals",
            "risk_score",
            "blocked",
            "count",
            "input_chars",
            "run_id",
            "verdict",
        ):
            if key in details:
                summary_bits.append(f"{key}={details[key]}")
    suffix = f" ({', '.join(summary_bits)})" if summary_bits else ""
    return f"`{stage}` · `{status}` · {message}{suffix}"


def _trace_rows(trace: list[dict[str, object]]) -> list[dict[str, object]]:
    return [
        {
            "时间": _format_bj_time(event.get("timestamp", "")),
            "阶段": event.get("stage", ""),
            "状态": event.get("status", ""),
            "说明": event.get("message", ""),
            "细节": json.dumps(event.get("details", {}), ensure_ascii=False),
        }
        for event in trace
    ]


def _format_bj_time(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        normalized = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        bj_tz = timezone(timedelta(hours=8))
        return dt.astimezone(bj_tz).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return text


def _ensure_audit_defaults() -> None:
    defaults = {
        "audit_vg_langs": os.environ.get("VG_LANGUAGES", "python,rust,typescript,go"),
        "audit_code_input": "",
        "audit_enable_reflection": False,
        "audit_reflection_stream": True,
        "audit_reflection_line_window": 20,
        "audit_rerun_static_on_patch": False,
        "nav_page": "守卫日志",
    }
    for key, value in defaults.items():
        st.session_state.setdefault(key, value)


def _json_download_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, indent=2).encode("utf-8")


def _safe_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _safe_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _html(value: Any) -> str:
    return escape(str(value), quote=True)


def _apply_presentation_theme() -> None:
    st.markdown(
        """
<style>
:root {
  --sg-ink: #172033;
  --sg-muted: #64748b;
  --sg-line: #dbe3ef;
  --sg-panel: rgba(255, 255, 255, 0.78);
  --sg-blue: #2563eb;
  --sg-green: #059669;
  --sg-amber: #d97706;
  --sg-red: #dc2626;
  --sg-radius: 8px;
}

.stApp {
  background:
    linear-gradient(180deg, rgba(248, 250, 252, 0.96), rgba(241, 245, 249, 0.96)),
    linear-gradient(90deg, rgba(37, 99, 235, 0.045) 1px, transparent 1px),
    linear-gradient(rgba(5, 150, 105, 0.04) 1px, transparent 1px);
  background-size: auto, 36px 36px, 36px 36px;
}

[data-testid="stAppViewContainer"] > .main .block-container {
  max-width: 1280px;
  padding-top: 2rem;
  padding-bottom: 4rem;
}

[data-testid="stHeader"] {
  background: rgba(248, 250, 252, 0.78);
  backdrop-filter: blur(10px);
  border-bottom: 1px solid rgba(203, 213, 225, 0.55);
}

#MainMenu, footer {
  visibility: hidden;
}

[data-testid="stMetric"] {
  border: 1px solid var(--sg-line);
  border-radius: var(--sg-radius);
  padding: 0.95rem 1rem;
  background: var(--sg-panel);
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.05);
}

[data-testid="stMetric"] label,
[data-testid="stMetric"] [data-testid="stMetricLabel"] {
  color: var(--sg-muted) !important;
}

.stButton > button,
[data-testid="stDownloadButton"] button {
  border: 1px solid rgba(37, 99, 235, 0.28);
  border-radius: var(--sg-radius);
  box-shadow: 0 6px 16px rgba(37, 99, 235, 0.08);
  transition: transform 160ms ease, border-color 160ms ease, box-shadow 160ms ease;
}

.stButton > button:hover,
[data-testid="stDownloadButton"] button:hover {
  border-color: rgba(37, 99, 235, 0.48);
  box-shadow: 0 10px 24px rgba(37, 99, 235, 0.12);
  transform: translateY(-1px);
}

.stButton > button:focus-visible,
[data-testid="stDownloadButton"] button:focus-visible,
textarea:focus,
input:focus {
  outline: 2px solid rgba(37, 99, 235, 0.65) !important;
  outline-offset: 2px;
}

[data-testid="stDataFrame"],
[data-testid="stTable"],
[data-testid="stCodeBlock"],
[data-testid="stExpander"] {
  border-radius: var(--sg-radius);
}

[data-testid="stExpander"] {
  border: 1px solid rgba(203, 213, 225, 0.72);
  background: rgba(255, 255, 255, 0.72);
}

[data-testid="stTabs"] button[aria-selected="true"] {
  color: var(--sg-blue);
  border-bottom-color: var(--sg-blue);
}

code, pre, .stCodeBlock {
  font-family: "Cascadia Code", Consolas, monospace !important;
}

@keyframes sgBroadcastSweep {
  from { transform: translateX(-42%); opacity: 0.28; }
  50% { opacity: 0.72; }
  to { transform: translateX(142%); opacity: 0.22; }
}

@keyframes sgSoftPulse {
  0%, 100% { box-shadow: 0 0 0 0 rgba(5, 150, 105, 0.28); }
  50% { box-shadow: 0 0 0 8px rgba(5, 150, 105, 0); }
}

.sg-soft-panel {
  border: 1px solid rgba(203, 213, 225, 0.9);
  border-radius: var(--sg-radius);
  padding: 0.9rem 1rem;
  background: rgba(255, 255, 255, 0.74);
  box-shadow: 0 10px 28px rgba(15, 23, 42, 0.06);
}

.sg-broadcast {
  position: relative;
  overflow: hidden;
  border: 1px solid rgba(125, 211, 252, 0.24);
  border-radius: var(--sg-radius);
  padding: clamp(1rem, 2.2vw, 1.7rem);
  margin: 0.75rem 0 1rem;
  color: #e5edf7;
  background:
    linear-gradient(120deg, rgba(8, 47, 73, 0.92), rgba(15, 23, 42, 0.95) 46%, rgba(6, 78, 59, 0.92)),
    #0f172a;
  box-shadow: 0 18px 46px rgba(15, 23, 42, 0.18);
}

.sg-broadcast::before {
  content: "";
  position: absolute;
  inset: 0;
  background:
    linear-gradient(rgba(148, 163, 184, 0.08) 1px, transparent 1px),
    linear-gradient(90deg, rgba(148, 163, 184, 0.08) 1px, transparent 1px);
  background-size: 28px 28px;
  mask-image: linear-gradient(180deg, rgba(0, 0, 0, 0.72), transparent 82%);
  pointer-events: none;
}

.sg-broadcast::after {
  content: "";
  position: absolute;
  top: 0;
  bottom: 0;
  width: 38%;
  background: linear-gradient(90deg, transparent, rgba(125, 211, 252, 0.18), transparent);
  animation: sgBroadcastSweep 5s ease-in-out infinite;
  pointer-events: none;
}

.sg-broadcast > * {
  position: relative;
  z-index: 1;
}

.sg-broadcast-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 1rem;
  margin-bottom: 1rem;
}

.sg-broadcast-title {
  margin: 0;
  color: #f8fafc;
  font-size: clamp(1.7rem, 3.6vw, 3rem);
  line-height: 1.08;
  letter-spacing: 0;
}

.sg-broadcast-subtitle {
  margin: 0.35rem 0 0;
  color: #b6c7dd;
  font-size: 0.95rem;
}

.sg-live-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  border: 1px solid rgba(52, 211, 153, 0.44);
  border-radius: 999px;
  padding: 0.35rem 0.65rem;
  color: #bbf7d0;
  background: rgba(5, 150, 105, 0.14);
  white-space: nowrap;
}

.sg-live-dot {
  width: 0.55rem;
  height: 0.55rem;
  border-radius: 50%;
  background: #34d399;
  animation: sgSoftPulse 1.5s ease-in-out infinite;
}

.sg-broadcast-kpis {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 0.75rem;
}

.sg-kpi {
  border: 1px solid rgba(148, 163, 184, 0.26);
  border-radius: var(--sg-radius);
  padding: 0.95rem;
  background: rgba(15, 23, 42, 0.46);
}

.sg-kpi label {
  display: block;
  color: #9fb2ca;
  font-size: 0.78rem;
}

.sg-kpi strong {
  display: block;
  margin-top: 0.3rem;
  color: #f8fafc;
  font-size: clamp(1.35rem, 2.8vw, 2.2rem);
  line-height: 1.05;
  overflow-wrap: anywhere;
}

.sg-kpi small {
  display: block;
  margin-top: 0.45rem;
  color: #b6c7dd;
  min-height: 1.2em;
}

.sg-feed {
  display: grid;
  gap: 0.55rem;
  margin-top: 1rem;
}

.sg-feed-item {
  display: grid;
  grid-template-columns: minmax(7rem, 0.8fr) minmax(5rem, 0.7fr) minmax(7rem, 0.8fr) minmax(0, 2fr);
  gap: 0.75rem;
  align-items: center;
  border: 1px solid rgba(148, 163, 184, 0.22);
  border-radius: var(--sg-radius);
  padding: 0.65rem 0.75rem;
  background: rgba(15, 23, 42, 0.38);
}

.sg-feed-item span {
  color: #cbd5e1;
  overflow-wrap: anywhere;
}

.sg-status-pill {
  display: inline-flex;
  width: fit-content;
  border-radius: 999px;
  padding: 0.18rem 0.55rem;
  color: #f8fafc;
  background: rgba(37, 99, 235, 0.68);
  font-weight: 700;
}

.sg-status-pill.allow,
.sg-status-pill.safe {
  background: rgba(5, 150, 105, 0.78);
}

.sg-status-pill.warn,
.sg-status-pill.warning {
  background: rgba(217, 119, 6, 0.82);
}

.sg-status-pill.block,
.sg-status-pill.error,
.sg-status-pill.deny {
  background: rgba(220, 38, 38, 0.84);
}

@media (max-width: 800px) {
  [data-testid="stAppViewContainer"] > .main .block-container {
    padding-left: 1rem;
    padding-right: 1rem;
  }

  .sg-broadcast-header {
    display: block;
  }

  .sg-live-pill {
    margin-top: 0.75rem;
  }

  .sg-broadcast-kpis,
  .sg-feed-item {
    grid-template-columns: 1fr;
  }
}

@media (prefers-reduced-motion: reduce) {
  *,
  *::before,
  *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    scroll-behavior: auto !important;
    transition-duration: 0.01ms !important;
  }
}
</style>
""",
        unsafe_allow_html=True,
    )


def _render_startup_animation() -> None:
    if st.session_state.get("_startup_animation_seen"):
        return
    st.session_state["_startup_animation_seen"] = True
    st.markdown(
        """
<style>
@keyframes narwhaleCurtainLift {
  from { transform: translateY(0); }
  to { transform: translateY(-100%); }
}
@keyframes narwhaleRainFlow {
  from { background-position-y: 0; }
  to { background-position-y: 24px; }
}
@keyframes narwhaleBootFade {
  0%, 72% { opacity: 1; }
  100% { opacity: 0; }
}
@keyframes narwhaleOverlayVanish {
  0%, 88% { opacity: 1; visibility: visible; }
  100% { opacity: 0; visibility: hidden; }
}
.narwhale-splash {
  position: fixed;
  inset: 0;
  z-index: 999999;
  pointer-events: none;
  overflow: hidden;
  background:
    radial-gradient(900px 520px at 8% -8%, rgba(0, 240, 255, 0.12), transparent 52%),
    radial-gradient(760px 480px at 96% 4%, rgba(57, 255, 20, 0.08), transparent 48%),
    #050a0f;
  animation: narwhaleOverlayVanish 2.7s ease-out forwards;
}
.narwhale-splash::before {
  content: "";
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(rgba(0, 240, 255, 0.055) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0, 240, 255, 0.055) 1px, transparent 1px);
  background-size: 28px 28px;
  mask-image: radial-gradient(ellipse 85% 75% at 50% 20%, black 15%, transparent 72%);
}
.narwhale-curtain-layer {
  position: absolute;
  inset: 0;
}
.narwhale-curtain-1 {
  background: #000;
  z-index: 4;
  animation: narwhaleCurtainLift 1.45s cubic-bezier(0.9, 0, 0.2, 1) 0.45s forwards;
}
.narwhale-curtain-2 {
  background:
    linear-gradient(180deg, rgba(0, 240, 255, 0.20), rgba(0, 240, 255, 0.04)),
    #04101a;
  z-index: 3;
  animation: narwhaleCurtainLift 1.45s cubic-bezier(0.9, 0, 0.2, 1) 0.68s forwards;
}
.narwhale-curtain-veil {
  background: linear-gradient(rgba(248, 250, 252, 0.36), rgba(248, 250, 252, 0.42));
  z-index: 2;
  animation: narwhaleCurtainLift 1.35s cubic-bezier(0.9, 0, 0.2, 1) 0.9s forwards;
}
.narwhale-rain {
  position: absolute;
  inset: 0;
  z-index: 5;
  background-image: repeating-linear-gradient(
    180deg,
    rgba(0, 240, 255, 0.16) 0,
    rgba(0, 240, 255, 0.16) 1px,
    transparent 1px,
    transparent 22px
  );
  animation: narwhaleRainFlow 1.2s linear infinite;
  opacity: 0.55;
}
.narwhale-boot {
  position: absolute;
  left: 50%;
  top: 50%;
  z-index: 6;
  transform: translate(-50%, -50%);
  color: #00f0ff;
  font: 700 12px/1.6 "JetBrains Mono", Consolas, monospace;
  letter-spacing: 0.16em;
  text-align: center;
  text-shadow: 0 0 8px rgba(0, 240, 255, 0.8);
  animation: narwhaleBootFade 1.75s ease-out 0.35s forwards;
}
.narwhale-boot small {
  display: block;
  margin-top: 0.45rem;
  color: rgba(226, 232, 240, 0.72);
  font-weight: 500;
  letter-spacing: 0.12em;
}
</style>
<div class="narwhale-splash" aria-hidden="true">
  <div class="narwhale-curtain-layer narwhale-curtain-veil"></div>
  <div class="narwhale-curtain-layer narwhale-curtain-2"></div>
  <div class="narwhale-curtain-layer narwhale-curtain-1"></div>
  <div class="narwhale-rain"></div>
  <div class="narwhale-boot">
    STATIC SECURITY GATE / AGENT GUARD ONLINE
    <small>LINKING REFLEX PIPELINE · INITIALIZING TELEMETRY</small>
  </div>
</div>
""",
        unsafe_allow_html=True,
    )


def _run_record_label(record: Any) -> str:
    payload = _safe_dict(getattr(record, "payload", {}))
    created_at = _format_bj_time(payload.get("_created_at", ""))
    summary = _safe_dict(payload.get("summary"))
    verdict = str(summary.get("verdict") or payload.get("verdict") or "unknown")
    lang = str(summary.get("detected_language") or payload.get("detected_language") or "unknown")
    return f"{created_at} · {verdict} · {lang} · {record.run_id[:8]}"


def _run_markdown(record: Any) -> str:
    payload = _safe_dict(getattr(record, "payload", {}))
    summary = _safe_dict(payload.get("summary"))
    request = _safe_dict(payload.get("request"))
    artifacts = _safe_dict(payload.get("artifacts"))
    static_report = _safe_dict(artifacts.get("static_report"))
    dynamic_report = _safe_dict(artifacts.get("dynamic_report"))
    reflection = _safe_dict(artifacts.get("reflection"))
    trace = _safe_list(artifacts.get("trace"))

    lines = [
        "# Reflex 运行详情",
        "",
        f"- run_id: `{record.run_id}`",
        f"- created_at(北京时间): `{_format_bj_time(payload.get('_created_at', ''))}`",
        f"- updated_at(北京时间): `{_format_bj_time(payload.get('_updated_at', ''))}`",
        f"- verdict: `{summary.get('verdict') or payload.get('verdict') or ''}`",
        f"- confidence: `{summary.get('confidence') or payload.get('confidence') or ''}`",
        f"- model: `{summary.get('model') or payload.get('model') or ''}`",
        f"- language: `{summary.get('detected_language') or payload.get('detected_language') or ''}`",
        f"- dynamic_risk: `{summary.get('dynamic_risk') or payload.get('dynamic_risk') or ''}`",
        "",
        "## Replay",
        "",
        f"- VG_LANGUAGES: `{','.join(_safe_list(request.get('enabled_languages')) or _safe_list(_safe_dict(payload.get('replay')).get('vg_languages')) )}`",
        f"- reflection_enabled: `{request.get('reflection_enabled', '')}`",
        f"- reflection_line_window: `{request.get('reflection_line_window', '')}`",
        f"- reflection_stream: `{request.get('reflection_stream', '')}`",
        f"- rerun_static_on_patch: `{request.get('reflection_rerun_static', '')}`",
        "",
        "## Static",
        "",
        f"- findings: `{len(_safe_list(static_report.get('findings')))}`",
        f"- detected_language: `{static_report.get('detected_language', '')}`",
        "",
        "## Dynamic",
        "",
        f"- summary: {dynamic_report.get('summary', '')}",
        f"- risk_score: `{dynamic_report.get('risk_score', '')}`",
        f"- signals: `{len(_safe_list(dynamic_report.get('signals')))}`",
        "",
        "## Reflection",
        "",
        f"- rationale: {reflection.get('rationale', '')}",
        f"- streamed: `{reflection.get('streamed', '')}`",
        f"- input_chars: `{reflection.get('input_chars', '')}`",
        f"- retrieved_context_count: `{reflection.get('retrieved_context_count', '')}`",
        "",
        "## Trace",
        "",
    ]
    for event in trace:
        if not isinstance(event, dict):
            continue
        lines.append(
            f"- `{event.get('stage', 'unknown')}` / `{event.get('status', '')}` / {event.get('message', '')}"
        )
    return "\n".join(lines)


def _open_run_detail(run_id: str) -> None:
    st.session_state["selected_run_id"] = run_id
    st.session_state["nav_page"] = "运行详情"
    st.rerun()


def _load_run_into_workbench(record: Any) -> None:
    payload = _safe_dict(getattr(record, "payload", {}))
    replay = _safe_dict(payload.get("replay"))
    request = _safe_dict(payload.get("request"))
    artifacts = _safe_dict(payload.get("artifacts"))
    static_report = _safe_dict(artifacts.get("static_report"))

    code = (
        replay.get("code")
        or request.get("code")
        or static_report.get("original_code")
        or ""
    )
    vg_languages = _safe_list(replay.get("vg_languages")) or _safe_list(request.get("enabled_languages"))

    st.session_state["audit_code_input"] = str(code)
    if vg_languages:
        st.session_state["audit_vg_langs"] = ",".join(str(item) for item in vg_languages)
    st.session_state["audit_enable_reflection"] = bool(
        replay.get("enable_reflection", request.get("reflection_enabled", False))
    )
    st.session_state["audit_reflection_stream"] = bool(
        replay.get("reflection_stream", request.get("reflection_stream", True))
    )
    st.session_state["audit_reflection_line_window"] = int(
        replay.get("reflection_line_window", request.get("reflection_line_window", 20)) or 0
    )
    st.session_state["audit_rerun_static_on_patch"] = bool(
        replay.get("rerun_static_on_patch", request.get("reflection_rerun_static", False))
    )
    st.session_state["_replay_notice"] = f"已载入运行 `{record.run_id}` 的源码与参数，可直接重新执行。"
    st.session_state["nav_page"] = "测试台"


def _sidebar_env() -> None:
    with st.sidebar:
        st.subheader("环境：Git Bash")
        bash = find_git_bash()
        if bash:
            st.success(bash_status_text())
            st.caption("`.sh` 守卫可运行。")
        else:
            st.warning(bash_status_text())
            if winget_available():
                if st.button("一键安装 Git（winget）", type="primary", help="安装 Git.Git，需联网"):
                    with st.spinner("正在执行 winget，请稍候…"):
                        code, log = install_git_via_winget()
                    st.session_state["_winget_log"] = log
                    st.session_state["_winget_code"] = code
                if st.session_state.get("_winget_log"):
                    lg = st.session_state["_winget_log"]
                    st.text_area(
                        "winget 输出",
                        value=lg[-8000:] if len(lg) > 8000 else lg,
                        height=220,
                        disabled=True,
                    )
                    c = st.session_state.get("_winget_code", -1)
                    if c == 0:
                        st.info("若仍提示未安装，请**重启终端**或重新运行 Streamlit 后再试。")
                    else:
                        st.caption(f"退出码 {c}，可改用官网安装。")
            else:
                st.caption("未检测到 winget 时，请用下方按钮下载安装包。")
            if st.button("打开 Git for Windows 下载页"):
                open_git_download_page()
            if st.button("刷新环境检测"):
                st.session_state.pop("_winget_log", None)
                st.session_state.pop("_winget_code", None)
                st.rerun()


def _sidebar_storage() -> None:
    stores = _runtime_stores()
    with st.sidebar:
        st.subheader("本地存储")
        c1, c2 = st.columns(2)
        c1.metric("知识块", stores.vector_ctx.doc_count())
        c2.metric("运行记录", stores.run_repo.count_runs())
        with st.expander("存储与向量配置", expanded=False):
            st.caption(
                f"向量后端：`{stores.vector_backend}` · embedding：`{stores.embedding_provider}`"
            )
            if stores.collection_name:
                st.caption(f"Collection: `{stores.collection_name}`")
            if stores.vector_store_path:
                st.caption(f"存储路径：`{stores.vector_store_path}`")
        if stores.fallback_reason:
            st.warning(f"已回退到可用方案：{stores.fallback_reason}")
        if st.button("重建知识库索引", help="重新把默认说明文档写入本地检索库"):
            with st.spinner("正在重建知识库索引…"):
                chunk_count = seed_default_knowledge_base(stores.vector_ctx, code_root=_CODE_ROOT)
            st.session_state["_kb_reindex_chunks"] = chunk_count
            st.rerun()
        if "_kb_reindex_chunks" in st.session_state:
            st.success(f"知识库已重建，本次写入 {st.session_state['_kb_reindex_chunks']} 个分块。")
        with st.expander("默认知识源", expanded=False):
            for path in stores.knowledge_files:
                st.code(str(path), language="text")


def _run_broadcast_info(record: Any) -> dict[str, str]:
    payload = _safe_dict(getattr(record, "payload", {}))
    summary = _safe_dict(payload.get("summary"))
    verdict = str(summary.get("verdict") or payload.get("verdict") or "unknown")
    confidence = str(summary.get("confidence") or payload.get("confidence") or "—")
    language = str(summary.get("detected_language") or payload.get("detected_language") or "unknown")
    dynamic_risk = str(summary.get("dynamic_risk") or payload.get("dynamic_risk") or "—")
    updated_at = _format_bj_time(payload.get("_updated_at", payload.get("_created_at", "")))
    run_id = str(getattr(record, "run_id", ""))
    return {
        "run_id": run_id,
        "short_run_id": run_id[:8] if run_id else "—",
        "time": updated_at or "—",
        "verdict": verdict,
        "confidence": confidence,
        "language": language,
        "dynamic_risk": dynamic_risk,
    }


def _verdict_class(verdict: Any) -> str:
    text = str(verdict or "").strip().lower()
    if "block" in text or "deny" in text or "error" in text:
        return "block"
    if "warn" in text or "warning" in text:
        return "warn"
    if "allow" in text or "safe" in text or "pass" in text:
        return "allow"
    return "unknown"


def _go_broadcast_page() -> None:
    st.session_state["nav_page"] = "大屏播报"


def _render_broadcast_page(stores: Any) -> None:
    st.title("大屏播报")

    c_refresh, c_interval, c_action = st.columns([1, 1, 2])
    auto_refresh = c_refresh.checkbox("自动刷新", value=False, key="broadcast_auto_refresh")
    refresh_seconds = c_interval.slider(
        "刷新间隔（秒）",
        min_value=5,
        max_value=60,
        value=10,
        step=5,
        key="broadcast_refresh_seconds",
    )
    if c_action.button("立即刷新", width="stretch"):
        st.rerun()

    recent_runs = stores.run_repo.list_runs(limit=8)
    total_runs = stores.run_repo.count_runs()
    recent_infos = [_run_broadcast_info(record) for record in recent_runs]
    latest = recent_infos[0] if recent_infos else {
        "run_id": "",
        "short_run_id": "—",
        "time": "—",
        "verdict": "等待运行",
        "confidence": "—",
        "language": "—",
        "dynamic_risk": "—",
    }
    verdict_classes = [_verdict_class(info["verdict"]) for info in recent_infos]
    blocked_count = sum(1 for item in verdict_classes if item == "block")
    warn_count = sum(1 for item in verdict_classes if item == "warn")
    allow_count = sum(1 for item in verdict_classes if item == "allow")
    now_bj = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")

    if recent_infos:
        feed_items = "\n".join(
            (
                '<div class="sg-feed-item">'
                f'<span>{_html(info["time"])}</span>'
                f'<span class="sg-status-pill {_verdict_class(info["verdict"])}">{_html(info["verdict"])}</span>'
                f'<span>{_html(info["language"])} / risk {_html(info["dynamic_risk"])}</span>'
                f'<span>run_id { _html(info["short_run_id"]) } · confidence { _html(info["confidence"]) }</span>'
                "</div>"
            )
            for info in recent_infos
        )
    else:
        feed_items = (
            '<div class="sg-feed-item">'
            '<span>暂无记录</span><span class="sg-status-pill">standby</span>'
            '<span>等待测试台执行审计</span><span>运行后将自动出现在这里</span>'
            "</div>"
        )

    st.markdown(
        f"""
<section class="sg-broadcast">
  <div class="sg-broadcast-header">
    <div>
      <h2 class="sg-broadcast-title">Static Security Gate 实时播报</h2>
      <p class="sg-broadcast-subtitle">北京时间 {_html(now_bj)} · latest run {_html(latest["short_run_id"])}</p>
    </div>
    <div class="sg-live-pill"><span class="sg-live-dot"></span>LIVE MONITOR</div>
  </div>
  <div class="sg-broadcast-kpis">
    <div class="sg-kpi"><label>运行记录总数</label><strong>{_html(total_runs)}</strong><small>SQLite 本地记录</small></div>
    <div class="sg-kpi"><label>最新结论</label><strong>{_html(latest["verdict"])}</strong><small>{_html(latest["time"])}</small></div>
    <div class="sg-kpi"><label>最近阻断 / 警告</label><strong>{_html(blocked_count)} / {_html(warn_count)}</strong><small>最近 {len(recent_infos)} 条记录</small></div>
    <div class="sg-kpi"><label>最近放行</label><strong>{_html(allow_count)}</strong><small>language {_html(latest["language"])}</small></div>
  </div>
  <div class="sg-feed">
    {feed_items}
  </div>
</section>
""",
        unsafe_allow_html=True,
    )

    if recent_infos:
        with st.expander("播报数据表", expanded=False):
            st.dataframe(
                [
                    {
                        "时间": info["time"],
                        "verdict": info["verdict"],
                        "confidence": info["confidence"],
                        "语言": info["language"],
                        "动态风险": info["dynamic_risk"],
                        "run_id": info["run_id"],
                    }
                    for info in recent_infos
                ],
                width="stretch",
                hide_index=True,
            )

    if auto_refresh:
        time.sleep(int(refresh_seconds))
        st.rerun()


def _render_run_detail_page(stores: Any) -> None:
    st.title("运行详情")
    st.caption("查看已保存的反思运行记录，支持下载 JSON / Markdown，并可将本次运行载回工作台复跑。")

    recent_runs = stores.run_repo.list_runs(limit=50)
    selected_from_state = str(st.session_state.get("selected_run_id", "")).strip()
    if selected_from_state and not any(record.run_id == selected_from_state for record in recent_runs):
        extra_record = stores.run_repo.get_run(selected_from_state)
        if extra_record is not None:
            recent_runs.insert(0, extra_record)

    if not recent_runs:
        st.info("当前还没有可查看的运行记录。先在“测试台”里跑一次启用反思的流程即可。")
        return

    run_map = {record.run_id: record for record in recent_runs}
    run_ids = list(run_map)
    if selected_from_state in run_map:
        default_index = run_ids.index(selected_from_state)
    else:
        default_index = 0

    selected_run_id = st.selectbox(
        "选择运行记录",
        options=run_ids,
        index=default_index,
        format_func=lambda rid: _run_record_label(run_map[rid]),
        key="selected_run_id",
    )

    manual_col, action_col = st.columns([4, 1])
    with manual_col:
        manual_run_id = st.text_input(
            "按 run_id 打开",
            value="",
            placeholder="可粘贴完整 run_id",
            key="detail_manual_run_id",
        )
    with action_col:
        st.write("")
        if st.button("打开", key="open_manual_run"):
            manual = stores.run_repo.get_run(manual_run_id.strip())
            if manual is None:
                st.warning("未找到该 run_id 对应的记录。")
            else:
                st.session_state["selected_run_id"] = manual.run_id
                st.rerun()

    record = run_map[selected_run_id]
    payload = _safe_dict(record.payload)
    summary = _safe_dict(payload.get("summary"))
    request = _safe_dict(payload.get("request"))
    runtime = _safe_dict(payload.get("runtime"))
    artifacts = _safe_dict(payload.get("artifacts"))
    static_report = _safe_dict(artifacts.get("static_report"))
    dynamic_report = _safe_dict(artifacts.get("dynamic_report"))
    reflection = _safe_dict(artifacts.get("reflection"))
    rerun_report = artifacts.get("rerun_report")
    trace = _safe_list(artifacts.get("trace"))
    is_detail_record = payload.get("record_type") == "reflection_run_detail"

    if not is_detail_record:
        st.warning("这条记录来自旧版本，只保存了摘要，复盘信息可能不完整。")

    download_col1, download_col2, download_col3 = st.columns(3)
    download_col1.download_button(
        "下载完整 JSON",
        data=_json_download_bytes(payload),
        file_name=f"reflection-run-{record.run_id}.json",
        mime="application/json",
        width="stretch",
    )
    download_col2.download_button(
        "下载 Markdown 摘要",
        data=_run_markdown(record).encode("utf-8"),
        file_name=f"reflection-run-{record.run_id}.md",
        mime="text/markdown",
        width="stretch",
    )
    if download_col3.button("载入到工作台复跑", width="stretch"):
        _load_run_into_workbench(record)
        st.rerun()

    with st.expander("运行元数据", expanded=False):
        st.markdown(f"**run_id**: `{record.run_id}`")
        st.caption(
            f"created_at(北京时间): `{_format_bj_time(payload.get('_created_at', ''))}` · "
            f"updated_at(北京时间): `{_format_bj_time(payload.get('_updated_at', ''))}`"
        )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("verdict", summary.get("verdict") or payload.get("verdict") or "—")
    m2.metric("confidence", summary.get("confidence") or payload.get("confidence") or "—")
    m3.metric("language", summary.get("detected_language") or payload.get("detected_language") or "—")
    m4.metric("dynamic risk", summary.get("dynamic_risk") or payload.get("dynamic_risk") or "—")

    t_overview, t_code, t_static, t_dynamic, t_reflection, t_trace, t_json = st.tabs(
        ["概要", "源码", "静态", "动态", "反思", "轨迹", "原始 JSON"]
    )

    with t_overview:
        st.markdown("### 最终结论")
        st.caption("优先展示静态运行、动态检测、反思检测三类结果。")

        static_findings = _safe_list(static_report.get("findings"))
        static_summary = (
            f"检测到 {len(static_findings)} 条静态发现"
            if static_findings
            else "未发现静态问题"
        )
        dynamic_signals = _safe_list(dynamic_report.get("signals"))
        dynamic_blocked = bool(dynamic_report.get("blocked"))
        dynamic_summary = (
            f"动态信号 {len(dynamic_signals)} 条"
            + ("，已触发阻断" if dynamic_blocked else "，未触发阻断")
        )
        reflection_verdict = str(reflection.get("verdict", "—"))
        reflection_confidence = str(reflection.get("confidence", "—"))
        reflection_summary = str(reflection.get("rationale", "")) or "无反思结论文本"

        c_static, c_dynamic, c_reflection = st.columns(3)
        with c_static:
            st.markdown("**静态运行**")
            st.metric("语言", static_report.get("detected_language", "unknown"))
            st.metric("findings", len(static_findings))
            st.caption(static_summary)
        with c_dynamic:
            st.markdown("**动态检测**")
            st.metric("risk_score", dynamic_report.get("risk_score", "—"))
            st.metric("signals", len(dynamic_signals))
            st.caption(dynamic_summary)
        with c_reflection:
            st.markdown("**反思检测**")
            st.metric("verdict", reflection_verdict)
            st.metric("confidence", reflection_confidence)
            refs = _safe_list(reflection.get("references_cwe"))
            if refs:
                st.caption("CWE: " + ", ".join(str(item) for item in refs))
            else:
                st.caption("CWE: —")

        st.markdown("**反思结论摘要**")
        st.markdown(reflection_summary)

        with st.expander("运行摘要 JSON", expanded=False):
            st.json(summary or payload)
        with st.expander("复跑参数", expanded=False):
            st.json(request or _safe_dict(payload.get("replay")))
        with st.expander("运行环境", expanded=False):
            st.json(runtime)

    with t_code:
        original_code = (
            request.get("code")
            or static_report.get("original_code")
            or ""
        )
        fixed_code = static_report.get("fixed_code") or original_code
        language = _lang_for_block(str(static_report.get("detected_language") or summary.get("detected_language") or ""))
        with st.expander("查看输入源码与静态输出代码", expanded=False):
            left, right = st.columns(2)
            with left:
                st.markdown("**输入源码**")
                st.code(original_code, language=language)
            with right:
                st.markdown("**静态输出代码**")
                st.code(fixed_code, language=language)

        suggested_patch = reflection.get("suggested_patch")
        if suggested_patch:
            with st.expander("反思 suggested_patch", expanded=False):
                st.code(str(suggested_patch), language=language)

    with t_static:
        findings = _safe_list(static_report.get("findings"))
        st.metric("findings", len(findings))
        if findings:
            st.dataframe(
                [
                    {
                        "规则": item.get("rule_id", ""),
                        "严重级别": item.get("severity", ""),
                        "行": f"{item.get('line_start', '')}-{item.get('line_end', '')}",
                        "来源": item.get("source", ""),
                        "CWE": item.get("cwe", "") or "",
                        "说明": item.get("message", ""),
                        "修复建议": item.get("suggested_fix", "") or "",
                    }
                    for item in findings
                    if isinstance(item, dict)
                ],
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("这条记录里没有保存静态 findings。")

        if isinstance(rerun_report, dict):
            st.markdown("**suggested_patch 静态回归**")
            rerun_findings = _safe_list(rerun_report.get("findings"))
            st.metric("回归 findings", len(rerun_findings))
            if rerun_findings:
                st.dataframe(
                    [
                        {
                            "规则": item.get("rule_id", ""),
                            "严重级别": item.get("severity", ""),
                            "行": f"{item.get('line_start', '')}-{item.get('line_end', '')}",
                            "说明": item.get("message", ""),
                        }
                        for item in rerun_findings
                        if isinstance(item, dict)
                    ],
                    width="stretch",
                    hide_index=True,
                )

    with t_dynamic:
        st.caption(str(dynamic_report.get("summary", "")))
        d1, d2, d3 = st.columns(3)
        d1.metric("signals", len(_safe_list(dynamic_report.get("signals"))))
        d2.metric("blocked", "是" if dynamic_report.get("blocked") else "否")
        d3.metric("risk_score", dynamic_report.get("risk_score", "—"))
        next_steps = _safe_list(dynamic_report.get("next_steps"))
        if next_steps:
            st.markdown("**建议动作**")
            st.markdown("\n".join(f"- {step}" for step in next_steps))
        signals = _safe_list(dynamic_report.get("signals"))
        if signals:
            st.dataframe(
                [
                    {
                        "信号": item.get("signal_id", ""),
                        "严重级别": item.get("severity", ""),
                        "类别": item.get("category", ""),
                        "行": f"{item.get('line_start', '')}-{item.get('line_end', '')}",
                        "置信度": item.get("confidence", ""),
                        "关联规则": ", ".join(_safe_list(item.get("related_rules"))),
                        "证据": item.get("evidence", ""),
                        "建议": item.get("recommendation", ""),
                    }
                    for item in signals
                    if isinstance(item, dict)
                ],
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("这条记录里没有保存动态信号。")

    with t_reflection:
        r1, r2, r3, r4 = st.columns(4)
        r1.metric("verdict", reflection.get("verdict", "—"))
        r2.metric("confidence", reflection.get("confidence", "—"))
        r3.metric("streamed", "是" if reflection.get("streamed") else "否")
        r4.metric("retrieved ctx", reflection.get("retrieved_context_count", 0))
        st.markdown("### LLM 反思结论")
        st.markdown(str(reflection.get("rationale", "")) or "_（无）_")
        if _safe_list(reflection.get("references_cwe")):
            st.caption("CWE: " + ", ".join(str(item) for item in _safe_list(reflection.get("references_cwe"))))

        ctx = _safe_list(reflection.get("retrieved_context"))
        if ctx:
            with st.expander("完整检索上下文", expanded=False):
                st.dataframe(
                    [{"序号": idx + 1, "片段": text} for idx, text in enumerate(ctx)],
                    width="stretch",
                    hide_index=True,
                )

        if reflection.get("retrieval_query"):
            with st.expander("检索 query", expanded=False):
                st.code(str(reflection.get("retrieval_query")), language="text")
        if reflection.get("request_payload_json"):
            with st.expander("反思 request payload JSON", expanded=False):
                st.code(str(reflection.get("request_payload_json")), language="json")
        if reflection.get("system_prompt"):
            with st.expander("反思 system prompt", expanded=False):
                st.code(str(reflection.get("system_prompt")), language="text")
        if reflection.get("user_prompt"):
            with st.expander("反思 user prompt", expanded=False):
                st.code(str(reflection.get("user_prompt")), language="text")
        if reflection.get("raw_text"):
            with st.expander("模型原始 JSON 输出", expanded=False):
                st.code(str(reflection.get("raw_text")), language="json")
        if reflection.get("suggested_patch"):
            with st.expander("suggested_patch", expanded=False):
                st.code(
                    str(reflection.get("suggested_patch")),
                    language=_lang_for_block(str(summary.get("detected_language") or payload.get("detected_language") or "")),
                )

    with t_trace:
        if trace:
            st.metric("阶段事件", len([item for item in trace if isinstance(item, dict)]))
            with st.expander("阶段轨迹表格", expanded=False):
                st.dataframe(_trace_rows([item for item in trace if isinstance(item, dict)]), width="stretch", hide_index=True)
            with st.expander("文字版轨迹", expanded=False):
                for event in trace:
                    if isinstance(event, dict):
                        st.markdown(_format_trace_line(event))
        else:
            st.info("这条记录里没有保存阶段轨迹。")

    with t_json:
        st.json(payload)


def _render_guard_console_page(stores: Any) -> None:
    st.title("Agent Guard Console")

    recent_runs = stores.run_repo.list_runs(limit=20)
    total_runs = stores.run_repo.count_runs()
    latest_verdict = "—"
    if recent_runs:
        latest_payload = _safe_dict(recent_runs[0].payload)
        latest_summary = _safe_dict(latest_payload.get("summary"))
        latest_verdict = str(
            latest_summary.get("verdict")
            or latest_payload.get("verdict")
            or "unknown"
        )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("运行记录总数", total_runs)
    m2.metric("最近记录", len(recent_runs))
    m3.metric("最近 verdict", latest_verdict)
    m4.button("打开大屏播报", width="stretch", on_click=_go_broadcast_page)

    if recent_runs:
        st.markdown("**最近守卫日志**")
        st.dataframe(
            [
                {
                    "run_id": record.run_id,
                    "时间": _format_bj_time(record.payload.get("_updated_at", record.payload.get("_created_at", ""))),
                    "verdict": _safe_dict(record.payload.get("summary")).get(
                        "verdict",
                        record.payload.get("verdict", ""),
                    ),
                    "confidence": _safe_dict(record.payload.get("summary")).get(
                        "confidence",
                        record.payload.get("confidence", ""),
                    ),
                    "语言": _safe_dict(record.payload.get("summary")).get(
                        "detected_language",
                        record.payload.get("detected_language", ""),
                    ),
                    "动态风险": _safe_dict(record.payload.get("summary")).get(
                        "dynamic_risk",
                        record.payload.get("dynamic_risk", ""),
                    ),
                }
                for record in recent_runs
            ],
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("还没有守卫日志记录。可前往左侧“测试台”执行一次审计。")


def _render_audit_page(stores: Any, *, embedded_mode: bool = False) -> None:
    if embedded_mode:
        st.markdown("### 审计测试面板")
    else:
        st.title("测试台（安全审计与插件联调）")
        st.caption(
            "这是测试界面：用于手工验证守卫插件能力与审计流程。"
        )
    if st.session_state.get("_replay_notice"):
        st.success(str(st.session_state.pop("_replay_notice")))

    st.text_input(
        "VG_LANGUAGES（逗号分隔，与上游 --languages 一致）",
        help="例如：python,rust,typescript — 仅对这些语言目录运行 guards/universal。",
        key="audit_vg_langs",
    )
    st.text_area("粘贴源码", height=280, placeholder="# 在此粘贴代码…", key="audit_code_input")

    with st.expander("动态流水线与反思参数", expanded=False):
        st.checkbox(
            "启用大模型反思（紧接轻型动态检测之后；需在 Code/config 配置）",
            help="顺序：静态 → Vibe → 轻型动态 → 反思。连接参数仅从 config（active_provider + openai/deepseek 节）读取。关闭时不发起 HTTP。",
            key="audit_enable_reflection",
        )
        st.checkbox(
            "流式展示反思原始 JSON",
            disabled=not bool(st.session_state.get("audit_enable_reflection")),
            help="开启后会在页面中实时显示模型正在生成的 JSON 文本。",
            key="audit_reflection_stream",
        )
        st.slider(
            "反思代码行窗口",
            min_value=0,
            max_value=80,
            step=5,
            disabled=not bool(st.session_state.get("audit_enable_reflection")),
            help="0 表示传全文；大于 0 时只传 findings 周围的代码窗口，能显著减少反思输入体积。",
            key="audit_reflection_line_window",
        )
        st.checkbox(
            "若反思返回 suggested_patch，则对补丁再跑静态（可选）",
            key="audit_rerun_static_on_patch",
        )
    run = st.button("运行审计", type="primary")

    code = str(st.session_state.get("audit_code_input", ""))
    vg_langs = str(st.session_state.get("audit_vg_langs", ""))
    enable_reflection = bool(st.session_state.get("audit_enable_reflection"))
    reflection_stream = bool(st.session_state.get("audit_reflection_stream"))
    reflection_line_window = int(st.session_state.get("audit_reflection_line_window", 20))
    rerun_static_on_patch = bool(st.session_state.get("audit_rerun_static_on_patch"))

    if not run:
        return

    if not code.strip():
        st.warning("请先粘贴代码。")
        return

    os.environ["VG_LANGUAGES"] = vg_langs.strip() or os.environ.get("VG_LANGUAGES", "python,rust,typescript,go")
    enabled = {x.strip().lower() for x in os.environ["VG_LANGUAGES"].split(",") if x.strip()}

    st.subheader("执行状态")
    status_box = st.status("流水线运行中…", expanded=True)
    stream_container = st.expander("反思流式原始 JSON", expanded=False)
    stream_placeholder = stream_container.empty()
    stream_state = {
        "buffer": "",
        "rendered_len": 0,
        "last_render": 0.0,
    }

    def _render_stream(force: bool = False) -> None:
        if not stream_state["buffer"]:
            return
        now = time.monotonic()
        if not force:
            chars_delta = len(stream_state["buffer"]) - int(stream_state["rendered_len"])
            if chars_delta < 120 and (now - float(stream_state["last_render"])) < 0.2:
                return
        stream_placeholder.code(str(stream_state["buffer"]), language="json")
        stream_state["rendered_len"] = len(stream_state["buffer"])
        stream_state["last_render"] = now

    def _trace_callback(event: dict[str, object]) -> None:
        status_box.write(_format_trace_line(event))

    def _reflection_progress_callback(event: str, payload: dict[str, object]) -> None:
        if event != "llm_delta":
            return
        delta = payload.get("delta")
        if not isinstance(delta, str) or not delta:
            return
        stream_state["buffer"] += delta
        _render_stream(force=False)

    pipe = run_security_pipeline(
        code,
        enabled_languages=enabled,
        reflection_enabled=enable_reflection,
        reflection_line_window=reflection_line_window or None,
        reflection_rerun_static=rerun_static_on_patch,
        vector_ctx=stores.vector_ctx,
        run_repo=stores.run_repo,
        reflection_stream=reflection_stream,
        trace_callback=_trace_callback,
        reflection_progress_callback=_reflection_progress_callback,
    )
    _render_stream(force=True)
    report = pipe.report
    chk = pipe.vibe_check
    dynamic_report = pipe.dynamic_report
    reflection = pipe.reflection
    rerun_report = pipe.rerun_report
    vector_preview = stores.vector_ctx.search(
        f"{report.detected_language} {dynamic_report.summary}",
        k=3,
    )

    if not stream_state["buffer"] and reflection.raw_text:
        stream_state["buffer"] = reflection.raw_text
        _render_stream(force=True)

    final_state = "complete"
    final_label = "流水线执行完成"
    if reflection.verdict == "error":
        final_state = "error"
        final_label = "流水线执行完成，但反思阶段报错"
    status_box.update(label=final_label, state=final_state, expanded=False)

    with st.expander("阶段轨迹", expanded=False):
        st.dataframe(_trace_rows(pipe.trace), width="stretch", hide_index=True)

    st.subheader("概要")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("推断语言", report.detected_language)
    c2.metric("静态发现", len(report.findings))
    c3.metric("静态 blocked", "是" if chk.get("blocked") else "否")
    c4.metric("动态风险分", dynamic_report.risk_score)

    with st.expander("供 LLM / 动态反思用的 findings JSON", expanded=False):
        st.code(pipe.vibe_prompt, language="json")

    lang = _lang_for_block(report.detected_language)
    with st.expander("原始代码与输出代码", expanded=False):
        left, right = st.columns(2)
        with left:
            st.markdown("**原始代码**")
            st.code(report.original_code, language=lang)
        with right:
            st.markdown("**输出代码**（当前不做自动修复，与左侧一致）")
            st.code(report.fixed_code, language=lang)

    rows = [
        {
            "规则": f.rule_id,
            "严重级别": f.severity,
            "行": f"{f.line_start}-{f.line_end}",
            "来源": f.source,
            "CWE": f.cwe or "",
            "说明": f.message,
            "修复建议": f.suggested_fix or "",
        }
        for f in report.findings
    ]
    st.subheader("Findings")
    st.dataframe(rows, width="stretch", hide_index=True)

    st.subheader("轻型动态检测")
    st.caption(dynamic_report.summary)

    d1, d2, d3 = st.columns(3)
    d1.metric("动态信号", len(dynamic_report.signals))
    d2.metric("动态 blocked", "是" if dynamic_report.blocked else "否")
    d3.metric("关联静态规则", len(dynamic_report.linked_findings))

    if dynamic_report.next_steps:
        st.markdown("**建议动作**")
        st.markdown("\n".join(f"- {step}" for step in dynamic_report.next_steps))

    signal_rows = [
        {
            "信号": signal.signal_id,
            "严重级别": signal.severity,
            "类别": signal.category,
            "行": f"{signal.line_start}-{signal.line_end}",
            "置信度": signal.confidence,
            "关联规则": ", ".join(signal.related_rules),
            "证据": signal.evidence,
            "建议": signal.recommendation,
        }
        for signal in dynamic_report.signals
    ]
    if signal_rows:
        st.dataframe(signal_rows, width="stretch", hide_index=True)
    else:
        st.info("当前未命中新增动态信号。")

    with st.expander("轻型动态检测 JSON", expanded=False):
        st.json(dynamic_report.to_dict())

    with st.expander("本地数据库 / 向量库", expanded=False):
        s1, s2, s3, s4 = st.columns(4)
        s1.metric("向量库知识块", stores.vector_ctx.doc_count())
        s2.metric("运行记录条数", stores.run_repo.count_runs())
        s3.metric("向量后端", stores.vector_backend)
        s4.metric("embedding", stores.embedding_provider)
        if stores.collection_name:
            st.caption(f"当前 collection: `{stores.collection_name}`")
        if stores.fallback_reason:
            st.caption(f"当前运行使用回退方案：{stores.fallback_reason}")

        if vector_preview:
            st.markdown("**向量检索预览**")
            st.dataframe(
                [
                    {
                        "得分": hit.score,
                        "来源": hit.source,
                        "片段": hit.content[:180],
                    }
                    for hit in vector_preview
                ],
                width="stretch",
                hide_index=True,
            )
        else:
            st.caption("当前查询未命中向量库片段。")

    recent_runs = stores.run_repo.list_runs(limit=5)
    if recent_runs:
        with st.expander("最近运行记录", expanded=False):
            st.dataframe(
                [
                    {
                        "run_id": record.run_id,
                        "时间": _format_bj_time(record.payload.get("_updated_at", record.payload.get("_created_at", ""))),
                        "verdict": record.payload.get("verdict", ""),
                        "confidence": record.payload.get("confidence", ""),
                        "语言": record.payload.get("detected_language", ""),
                        "动态风险": record.payload.get("dynamic_risk", ""),
                        "检索上下文": record.payload.get("retrieved_context_count", 0),
                    }
                    for record in recent_runs
                ],
                width="stretch",
                hide_index=True,
            )

    st.subheader("大模型反思")
    r1, r2, r3, r4 = st.columns(4)
    r1.metric("verdict", reflection.verdict)
    r2.metric("confidence", reflection.confidence)
    r3.metric("skipped", reflection.skipped_reason or "—")
    r4.metric("streamed", "是" if reflection.streamed else "否")
    st.markdown(reflection.rationale or "_（无）_")
    m1, m2, m3 = st.columns(3)
    short_run_id = reflection.run_id[:8] if reflection.run_id else "—"
    m1.metric("run_id", short_run_id)
    m2.metric("input chars", reflection.input_chars)
    m3.metric("retrieved ctx", reflection.retrieved_context_count)
    if reflection.run_id:
        st.caption(f"完整 run_id: `{reflection.run_id}`")
        if st.button("打开本次运行详情", key="open_current_run_detail"):
            _open_run_detail(reflection.run_id)
    if reflection.references_cwe:
        st.caption("CWE: " + ", ".join(reflection.references_cwe))
    if reflection.retrieved_context_preview:
        with st.expander("反思实际使用的检索上下文预览", expanded=False):
            st.dataframe(
                [
                    {
                        "序号": idx + 1,
                        "片段": text,
                    }
                    for idx, text in enumerate(reflection.retrieved_context_preview)
                ],
                width="stretch",
                hide_index=True,
            )
    if reflection.suggested_patch:
        with st.expander("suggested_patch", expanded=False):
            st.code(reflection.suggested_patch, language=_lang_for_block(report.detected_language))
    with st.expander("反思结果 JSON", expanded=False):
        st.json(reflection.model_dump(mode="json"))
    if rerun_report is not None:
        with st.expander("对 suggested_patch 的静态回归", expanded=False):
            st.metric("回归 findings 数", len(rerun_report.findings))
            st.dataframe(
                [
                    {
                        "规则": f.rule_id,
                        "严重级别": f.severity,
                        "行": f"{f.line_start}-{f.line_end}",
                        "说明": f.message,
                    }
                    for f in rerun_report.findings
                ],
                width="stretch",
                hide_index=True,
            )


def main() -> None:
    st.set_page_config(page_title="Reflex 静态安全门", layout="wide")
    _ensure_audit_defaults()
    _apply_presentation_theme()
    _render_startup_animation()
    stores = _runtime_stores()

    with st.sidebar:
        st.radio("页面", ["守卫日志", "测试台", "运行详情", "大屏播报"], key="nav_page")

    _sidebar_env()
    _sidebar_storage()

    current_page = st.session_state.get("nav_page")
    if current_page == "运行详情":
        _render_run_detail_page(stores)
    elif current_page == "大屏播报":
        _render_broadcast_page(stores)
    elif current_page == "守卫日志":
        _render_guard_console_page(stores)
    else:
        _render_audit_page(stores)


if __name__ == "__main__":
    main()
