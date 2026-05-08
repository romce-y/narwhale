"""调用 vendored majiayu000/vibeguard guards，解析输出为 Finding。"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from .action_tree import guess_language, suffix_for_language
from .types import Finding
from .win_git import find_git_bash


def _resolve_vibeguard_root() -> Path:
    """默认使用包内 vendored；可通过 VIBEGUARD_ROOT / VG_VIBEGUARD_HOME 指向任意目录（便于分发后自定义位置）。"""
    for key in ("VIBEGUARD_ROOT", "VG_VIBEGUARD_HOME"):
        raw = os.environ.get(key, "").strip()
        if not raw:
            continue
        p = Path(raw).expanduser().resolve()
        if p.is_dir():
            return p
    return Path(__file__).resolve().parent / "vendored" / "vibeguard"


_ROOT = _resolve_vibeguard_root()
_GUARDS = _ROOT / "guards"

ANSI = re.compile(r"\x1b\[[0-9;]*m")
# check_code_slop.sh 末尾汇总行，非具体命中位置
_SLOP_GARBAGE_SUMMARY = re.compile(r"^\d+\s+garbage issues found\s*$", re.IGNORECASE)
_RE_BRACKET_LINE = re.compile(
    r"^\[(?P<rid>[A-Z0-9][A-Z0-9_.-]*)\]\s+(?P<path>.+?):(?P<line>\d+)\s+(?P<msg>.*)$"
)
_RE_PY_DASH = re.compile(
    r"^\[(?P<rid>[A-Z]+-\d+)\]\s+(?P<path>\S+)\s*[—\-]\s*(?P<msg>.+)$"
)
_RE_NAMING = re.compile(r"Line\s+(\d+):")

_ERR_IDS = frozenset(
    {"RS-03", "GO-01", "GO-02", "TS-01", "TS-02", "TS-03", "PY-13"}
)


def root() -> Path:
    return _ROOT


def _enabled_langs() -> set[str]:
    raw = os.environ.get("VG_LANGUAGES", "python,rust,typescript,go")
    return {x.strip().lower() for x in raw.split(",") if x.strip()}


def _guard_channel(detected: str) -> str | None:
    m = {
        "python": "python",
        "rust": "rust",
        "go": "go",
        "typescript": "typescript",
        "javascript": "typescript",
    }
    return m.get(detected)


def _bash_exe() -> str | None:
    return find_git_bash()


def _severity(rule_id: str, message: str) -> str:
    if "WARN:" in message and "WARN: python3" in message:
        return "info"
    ru = rule_id.upper().split()[0] if rule_id else ""
    if any(ru.startswith(p) for p in _ERR_IDS):
        return "error"
    return "warning"


def _fix_hint(msg: str) -> str | None:
    if "Fix:" in msg:
        return msg.split("Fix:", 1)[-1].strip()
    return None


def _parse_guard_output(text: str) -> list[Finding]:
    rows: list[Finding] = []
    cur_py: str | None = None
    for raw in text.splitlines():
        line = ANSI.sub("", raw).rstrip()
        if not line.strip():
            continue
        st = line.strip()
        if st.endswith(".py") and not st.startswith("Line") and " -> " not in st:
            cur_py = st
            continue
        if "[SLOP]" in line or st.startswith("[SLOP]"):
            s = (
                st.replace("[SLOP]", "")
                .replace("\033[33m", "")
                .replace("\033[0m", "")
                .strip()
            )
            if s and not _SLOP_GARBAGE_SUMMARY.match(s):
                rows.append(
                    Finding(
                        rule_id="VG-SLOP",
                        message=s,
                        severity="warning",
                        line_start=1,
                        line_end=1,
                        source="vibeguard",
                        cwe=None,
                        suggested_fix=None,
                        needs_manual=True,
                    )
                )
            continue
        m = _RE_BRACKET_LINE.match(st)
        if m:
            rid = m.group("rid")
            msg = m.group("msg").strip()
            if "WARN: python3 failed" in msg:
                continue
            try:
                ln = int(m.group("line"))
            except ValueError:
                continue
            rows.append(
                Finding(
                    rule_id=rid,
                    message=msg[:800],
                    severity=_severity(rid, msg),
                    line_start=ln,
                    line_end=ln,
                    source="vibeguard",
                    cwe=None,
                    suggested_fix=_fix_hint(msg),
                    needs_manual=True,
                )
            )
            continue
        m2 = _RE_PY_DASH.match(st)
        if m2:
            rid = m2.group("rid")
            msg = m2.group("msg").strip()
            rows.append(
                Finding(
                    rule_id=rid,
                    message=msg,
                    severity=_severity(rid, msg),
                    line_start=1,
                    line_end=1,
                    source="vibeguard",
                    cwe=None,
                    suggested_fix=None,
                    needs_manual=True,
                )
            )
            continue
        nm = _RE_NAMING.search(line)
        if nm and cur_py:
            ln = int(nm.group(1))
            rows.append(
                Finding(
                    rule_id="PY-NAMING",
                    message=st[:800],
                    severity="warning",
                    line_start=ln,
                    line_end=ln,
                    source="vibeguard",
                    cwe=None,
                    suggested_fix="Python 内部使用 snake_case；边界再用 camelCase。",
                    needs_manual=True,
                )
            )
    return rows


def _run(kind: str, script: Path, target: Path, bash: str | None) -> str:
    if kind == "py":
        r = subprocess.run(
            [sys.executable, str(script), str(target)],
            capture_output=True,
            text=True,
            timeout=120,
            encoding="utf-8",
            errors="replace",
        )
        return (r.stdout or "") + "\n" + (r.stderr or "")
    if kind == "bash":
        if not bash:
            return ""
        r = subprocess.run(
            [bash, str(script), str(target)],
            capture_output=True,
            text=True,
            timeout=120,
            encoding="utf-8",
            errors="replace",
        )
        return (r.stdout or "") + "\n" + (r.stderr or "")
    return ""


def _scripts_for(
    channel: str | None, bash: str | None
) -> list[tuple[str, Path]]:
    """返回 (kind, path)；kind 为 bash 或 py。"""
    g = _GUARDS
    u = g / "universal"
    uni: list[tuple[str, Path]] = [
        ("bash", u / "check_code_slop.sh"),
        ("py", u / "check_circular_deps.py"),
    ]
    if channel == "python":
        p = g / "python"
        uni += [
            ("py", p / "check_naming_convention.py"),
            ("py", p / "check_dead_shims.py"),
            ("py", p / "check_duplicates.py"),
        ]
    elif channel == "rust":
        r = g / "rust"
        uni += [
            ("bash", r / "check_unwrap_in_prod.sh"),
            ("bash", r / "check_nested_locks.sh"),
        ]
    elif channel == "go":
        go = g / "go"
        uni += [
            ("bash", go / "check_error_handling.sh"),
            ("bash", go / "check_defer_in_loop.sh"),
            ("bash", go / "check_goroutine_leak.sh"),
        ]
    elif channel == "typescript":
        t = g / "typescript"
        uni += [
            ("bash", t / "check_any_abuse.sh"),
            ("bash", t / "check_console_residual.sh"),
            ("bash", t / "check_component_duplication.sh"),
            ("bash", t / "check_duplicate_constants.sh"),
        ]
    out: list[tuple[str, Path]] = []
    for kind, path in uni:
        if kind == "bash" and not bash:
            continue
        if path.is_file():
            out.append((kind, path))
    return out


def scan(
    code: str,
    language: str | None = None,
    enabled: set[str] | None = None,
) -> list[Finding]:
    """
    将 code 写入临时目录，按 VG_LANGUAGES（enabled）与推断语言调度 guards。
    """
    enabled = enabled if enabled is not None else _enabled_langs()
    detected = language or guess_language(code)
    bash = _bash_exe()

    suf = suffix_for_language(detected if detected != "unknown" else "python")
    if detected == "javascript":
        suf = ".ts"
    elif detected == "typescript":
        suf = ".ts"

    channel = _guard_channel(detected)
    if channel is None:
        channel = {
            ".py": "python",
            ".rs": "rust",
            ".go": "go",
            ".ts": "typescript",
            ".js": "typescript",
        }.get(suf)

    findings: list[Finding] = []
    if not _ROOT.is_dir():
        findings.append(
            Finding(
                rule_id="VG-SETUP",
                message="vendored/vibeguard 缺失，请放置上游仓库。",
                severity="error",
                line_start=1,
                line_end=1,
                source="vibeguard",
                cwe=None,
                suggested_fix="克隆 https://github.com/majiayu000/vibeguard 到 static_audit/vendored/vibeguard，或设置环境变量 VIBEGUARD_ROOT 指向该目录",
                needs_manual=True,
            )
        )
        return findings

    if not bash:
        findings.append(
            Finding(
                rule_id="VG-BASH",
                message="未找到 bash（Git Bash / WSL）；部分守卫无法运行。",
                severity="warning",
                line_start=1,
                line_end=1,
                source="vibeguard",
                cwe=None,
                suggested_fix="安装 Git for Windows 并将 bash 加入 PATH。",
                needs_manual=True,
            )
        )

    run_channel: str | None = None
    if channel and channel in enabled:
        run_channel = channel
    elif channel and channel not in enabled:
        findings.append(
            Finding(
                rule_id="VG-LANG",
                message=f"推断语言对应守卫通道 {channel}，但未包含在 VG_LANGUAGES={sorted(enabled)}。",
                severity="info",
                line_start=1,
                line_end=1,
                source="vibeguard",
                cwe=None,
                suggested_fix="设置环境变量 VG_LANGUAGES=python,rust,typescript,go 等。",
                needs_manual=False,
            )
        )

    with tempfile.TemporaryDirectory(prefix="vg_audit_") as td:
        tdir = Path(td)
        src = tdir / f"snippet{suf}"
        src.write_text(code, encoding="utf-8")
        buf: list[str] = []
        for kind, script in _scripts_for(run_channel, bash):
            buf.append(_run(kind, script, tdir, bash))
        blob = "\n".join(buf)
        findings.extend(_parse_guard_output(blob))

    # 去重：同 rule+line+msg 前缀
    seen: set[tuple[str, int, str]] = set()
    out: list[Finding] = []
    for f in findings:
        k = (f.rule_id, f.line_start, f.message[:120])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    out.sort(key=lambda x: (x.line_start, x.rule_id))
    return out
