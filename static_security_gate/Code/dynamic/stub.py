
from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Optional

from static_audit.action_tree import guess_language
from static_audit.types import Finding, StaticAuditReport


_COMMON_TAINT_NAMES = {
    "arg",
    "args",
    "body",
    "cmd",
    "command",
    "data",
    "email",
    "file",
    "filename",
    "input",
    "json",
    "name",
    "param",
    "params",
    "password",
    "path",
    "payload",
    "query",
    "sql",
    "target",
    "token",
    "url",
    "user_input",
    "username",
    "value",
}

_SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b
    (api[_-]?key|secret|token|password|passwd|access[_-]?key|secret[_-]?key)
    \b
    \s*[:=]\s*
    ["'][^"'\n]{8,}["']
    """
)


@dataclass
class DynamicSignal:


    signal_id: str
    title: str
    severity: str
    category: str
    line_start: int
    line_end: int
    evidence: str
    recommendation: str
    confidence: str = "medium"
    related_rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DynamicAuditReport:
    """轻型动态检测输出。"""

    mode: str
    executed: bool
    detected_language: str
    risk_score: int
    blocked: bool
    summary: str
    signals: list[DynamicSignal] = field(default_factory=list)
    linked_findings: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    skipped_reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _FunctionState:
    name: str
    params: set[str]
    tainted: dict[str, int]
    signals: list[DynamicSignal] = field(default_factory=list)


def _severity_weight(severity: str) -> int:
    return {
        "info": 5,
        "warning": 15,
        "error": 30,
        "critical": 40,
    }.get(severity, 10)


def _unique_strings(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out


def _line_snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return ""


def _extract_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.add(child.id)
    return names


def _expr_is_tainted(node: ast.AST | None, tainted: set[str]) -> bool:
    if node is None:
        return False
    return bool(_extract_names(node) & tainted)


def _is_user_source(node: ast.AST | None) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Call) and _dotted_name(node.func) in {"input", "sys.stdin.readline"}:
        return True
    text = _dotted_name(node)
    if text.startswith("request.") and any(
        part in text for part in ("args", "form", "values", "json", "headers", "cookies")
    ):
        return True
    if isinstance(node, ast.Subscript):
        base = _dotted_name(node.value)
        if base.startswith("request.") or base in {"sys.argv", "argv"}:
            return True
    return False


def _call_has_keyword(node: ast.Call, name: str, value: Any | None = None) -> bool:
    for kw in node.keywords:
        if kw.arg != name:
            continue
        if value is None:
            return True
        if isinstance(kw.value, ast.Constant) and kw.value.value == value:
            return True
    return False


def _string_like(node: ast.AST | None) -> bool:
    return isinstance(node, (ast.Constant, ast.JoinedStr))


def _related_rules(findings: list[Finding], line: int, keywords: Iterable[str]) -> list[str]:
    line_hits = [f.rule_id for f in findings if abs(f.line_start - line) <= 2]
    if line_hits:
        return _unique_strings(line_hits)[:4]

    key_hits: list[str] = []
    lowered = [word.lower() for word in keywords]
    for finding in findings:
        blob = f"{finding.rule_id} {finding.message}".lower()
        if any(word in blob for word in lowered):
            key_hits.append(finding.rule_id)
    return _unique_strings(key_hits)[:4]


def _build_signal(
    *,
    signal_id: str,
    title: str,
    severity: str,
    category: str,
    line: int,
    lines: list[str],
    recommendation: str,
    findings: list[Finding],
    keywords: Iterable[str],
    confidence: str = "medium",
) -> DynamicSignal:
    return DynamicSignal(
        signal_id=signal_id,
        title=title,
        severity=severity,
        category=category,
        line_start=line,
        line_end=line,
        evidence=_line_snippet(lines, line),
        recommendation=recommendation,
        confidence=confidence,
        related_rules=_related_rules(findings, line, keywords),
    )


def _coerce_finding(raw: Any) -> Optional[Finding]:
    if isinstance(raw, Finding):
        return raw
    if not isinstance(raw, dict):
        return None
    try:
        return Finding(
            rule_id=str(raw.get("rule_id", "dynamic-context")),
            message=str(raw.get("message", "")),
            severity=str(raw.get("severity", "warning")),
            line_start=int(raw.get("line_start", 1)),
            line_end=int(raw.get("line_end", raw.get("line_start", 1))),
            source=str(raw.get("source", "dynamic-context")),
            cwe=raw.get("cwe"),
            suggested_fix=raw.get("suggested_fix") or raw.get("remediation_suggestion"),
            needs_manual=bool(raw.get("needs_manual", False)),
        )
    except (TypeError, ValueError):
        return None


def _normalize_static_context(
    code: str,
    static_context: dict[str, Any] | None,
) -> tuple[str, list[Finding]]:
    static_context = static_context or {}
    findings: list[Finding] = []
    detected = str(static_context.get("detected_language") or "")

    report = static_context.get("report")
    if isinstance(report, StaticAuditReport):
        findings.extend(report.findings)
        detected = report.detected_language or detected
    elif isinstance(report, dict):
        detected = str(report.get("detected_language") or detected)
        for item in report.get("findings", []):
            finding = _coerce_finding(item)
            if finding:
                findings.append(finding)

    for item in static_context.get("findings", []):
        finding = _coerce_finding(item)
        if finding:
            findings.append(finding)

    vibe_check = static_context.get("vibe_check") or static_context.get("check")
    if isinstance(vibe_check, dict):
        for item in vibe_check.get("issues", []):
            finding = _coerce_finding(item)
            if finding:
                findings.append(finding)

    if not detected:
        detected = guess_language(code)

    deduped: list[Finding] = []
    seen: set[tuple[str, int, int, str]] = set()
    for finding in findings:
        key = (finding.rule_id, finding.line_start, finding.line_end, finding.message[:120])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    deduped.sort(key=lambda item: (item.line_start, item.rule_id))
    return detected or "unknown", deduped


def _emit_secret_signals(
    code: str,
    lines: list[str],
    findings: list[Finding],
) -> list[DynamicSignal]:
    rows: list[DynamicSignal] = []
    for line_no, line in enumerate(lines, start=1):
        if not _SECRET_ASSIGN_RE.search(line):
            continue
        rows.append(
            _build_signal(
                signal_id="DL-SECRET-001",
                title="疑似硬编码凭据",
                severity="warning",
                category="secret_management",
                line=line_no,
                lines=lines,
                recommendation="改为从环境变量、密钥管理服务或部署注入中读取敏感值。",
                findings=findings,
                keywords=("secret", "token", "password", "api key"),
                confidence="medium",
            )
        )
    return rows


def _python_assign_targets(node: ast.Assign) -> list[str]:
    names: list[str] = []
    for target in node.targets:
        if isinstance(target, ast.Name):
            names.append(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                if isinstance(item, ast.Name):
                    names.append(item.id)
    return names


def _python_dynamic_signals(
    code: str,
    findings: list[Finding],
) -> list[DynamicSignal]:
    lines = code.splitlines()
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []

    signals: list[DynamicSignal] = []

    class Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.stack: list[_FunctionState] = []

        def current(self) -> Optional[_FunctionState]:
            return self.stack[-1] if self.stack else None

        def _tainted_names(self) -> set[str]:
            state = self.current()
            if not state:
                return set()
            return set(state.tainted) | state.params

        def _mark_tainted(self, name: str, line: int) -> None:
            state = self.current()
            if not state or not name:
                return
            state.tainted.setdefault(name, line)

        def _record(
            self,
            *,
            signal_id: str,
            title: str,
            severity: str,
            category: str,
            line: int,
            recommendation: str,
            keywords: Iterable[str],
            confidence: str = "medium",
        ) -> None:
            signal = _build_signal(
                signal_id=signal_id,
                title=title,
                severity=severity,
                category=category,
                line=line,
                lines=lines,
                recommendation=recommendation,
                findings=findings,
                keywords=keywords,
                confidence=confidence,
            )
            state = self.current()
            if state:
                state.signals.append(signal)
            else:
                signals.append(signal)

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            params = {
                arg.arg
                for arg in node.args.args
                if arg.arg.lower() in _COMMON_TAINT_NAMES
            }
            state = _FunctionState(name=node.name, params=params, tainted={})
            self.stack.append(state)
            self.generic_visit(node)
            signals.extend(state.signals)
            self.stack.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Assign(self, node: ast.Assign) -> None:
            if _is_user_source(node.value):
                for name in _python_assign_targets(node):
                    self._mark_tainted(name, getattr(node, "lineno", 1))
            elif _expr_is_tainted(node.value, self._tainted_names()):
                for name in _python_assign_targets(node):
                    self._mark_tainted(name, getattr(node, "lineno", 1))
            self.generic_visit(node)

        def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
            if isinstance(node.target, ast.Name):
                if _is_user_source(node.value) or _expr_is_tainted(node.value, self._tainted_names()):
                    self._mark_tainted(node.target.id, getattr(node, "lineno", 1))
            self.generic_visit(node)

        def visit_Call(self, node: ast.Call) -> None:
            full_name = _dotted_name(node.func)
            tainted = self._tainted_names()
            arg_tainted = any(_expr_is_tainted(arg, tainted) for arg in node.args)
            line = getattr(node, "lineno", 1)

            if full_name in {"eval", "exec", "compile"}:
                self._record(
                    signal_id="DL-PY-EXEC-001",
                    title="检测到动态执行入口",
                    severity="error",
                    category="code_execution",
                    line=line,
                    recommendation="避免执行动态拼接代码；改为显式分派或白名单映射。",
                    keywords=("exec", "eval", "code execution"),
                    confidence="high",
                )

            if full_name.startswith("subprocess.") or full_name in {"os.system", "os.popen"}:
                severity = "error" if _call_has_keyword(node, "shell", True) or arg_tainted else "warning"
                self._record(
                    signal_id="DL-PY-CMD-001",
                    title="检测到命令执行风险点",
                    severity=severity,
                    category="command_execution",
                    line=line,
                    recommendation="优先传列表参数并关闭 shell；对用户输入做 allowlist 校验。",
                    keywords=("subprocess", "shell", "command", "os.system"),
                    confidence="high" if severity == "error" else "medium",
                )

            if full_name in {"pickle.load", "pickle.loads", "yaml.load", "marshal.load", "marshal.loads"}:
                self._record(
                    signal_id="DL-PY-DESER-001",
                    title="检测到不安全反序列化入口",
                    severity="error",
                    category="deserialization",
                    line=line,
                    recommendation="避免反序列化不可信数据；优先使用安全格式或限制 Loader。",
                    keywords=("pickle", "yaml.load", "deserialize"),
                    confidence="high",
                )

            if full_name.endswith(".execute") or full_name.endswith(".executemany"):
                first_arg = node.args[0] if node.args else None
                sql_dynamic = isinstance(first_arg, (ast.JoinedStr, ast.BinOp)) or arg_tainted
                severity = "error" if sql_dynamic else "warning"
                self._record(
                    signal_id="DL-PY-SQL-001",
                    title="检测到 SQL 执行点",
                    severity=severity,
                    category="sql_injection",
                    line=line,
                    recommendation="改用参数化查询，不要把用户输入直接拼进 SQL 字符串。",
                    keywords=("sql", "query", "execute", "injection"),
                    confidence="high" if sql_dynamic else "medium",
                )

            if full_name in {"open", "pathlib.Path.open", "os.remove", "os.unlink"} and arg_tainted:
                self._record(
                    signal_id="DL-PY-PATH-001",
                    title="检测到路径参数直接进入文件操作",
                    severity="warning",
                    category="path_traversal",
                    line=line,
                    recommendation="对路径做规范化与目录边界校验，避免直接使用外部输入路径。",
                    keywords=("path", "open", "file", "traversal"),
                    confidence="medium",
                )

            if full_name.startswith("requests.") and _call_has_keyword(node, "verify", False):
                self._record(
                    signal_id="DL-PY-TLS-001",
                    title="检测到关闭 TLS 校验",
                    severity="warning",
                    category="transport_security",
                    line=line,
                    recommendation="不要在生产路径关闭证书校验；调试逻辑也应隔离。",
                    keywords=("requests", "verify=False", "tls"),
                    confidence="high",
                )

            if full_name.startswith("requests.") and arg_tainted:
                self._record(
                    signal_id="DL-PY-SSRF-001",
                    title="检测到外部输入直接进入 HTTP 请求",
                    severity="warning",
                    category="request_forgery",
                    line=line,
                    recommendation="对目标域名和协议做白名单校验，避免任意 URL 请求。",
                    keywords=("requests", "url", "ssrf", "http"),
                    confidence="medium",
                )

            if full_name in {"hashlib.md5", "hashlib.sha1"}:
                self._record(
                    signal_id="DL-PY-CRYPTO-001",
                    title="检测到弱哈希算法",
                    severity="warning",
                    category="crypto",
                    line=line,
                    recommendation="若用于安全场景，请升级到 SHA-256 以上或使用专用密码学方案。",
                    keywords=("md5", "sha1", "hash"),
                    confidence="high",
                )

            self.generic_visit(node)

    Visitor().visit(tree)
    return signals


def _regex_signals(
    code: str,
    language: str,
    findings: list[Finding],
) -> list[DynamicSignal]:
    lines = code.splitlines()
    rules: list[tuple[re.Pattern[str], dict[str, str]]] = []

    if language in {"javascript", "typescript"}:
        rules.extend(
            [
                (
                    re.compile(r"\beval\s*\("),
                    {
                        "signal_id": "DL-JS-EXEC-001",
                        "title": "检测到 JavaScript 动态执行入口",
                        "severity": "error",
                        "category": "code_execution",
                        "recommendation": "避免 eval/new Function；改用显式映射或安全解析。",
                        "keywords": "eval,function",
                    },
                ),
                (
                    re.compile(r"\bnew\s+Function\s*\("),
                    {
                        "signal_id": "DL-JS-EXEC-002",
                        "title": "检测到 new Function 动态构造",
                        "severity": "error",
                        "category": "code_execution",
                        "recommendation": "不要在运行时拼接并执行代码。",
                        "keywords": "new function,eval",
                    },
                ),
                (
                    re.compile(r"child_process\.(exec|execSync|spawn)\s*\("),
                    {
                        "signal_id": "DL-JS-CMD-001",
                        "title": "检测到子进程执行风险点",
                        "severity": "warning",
                        "category": "command_execution",
                        "recommendation": "避免直接拼接命令；对入参做白名单限制。",
                        "keywords": "child_process,exec,command",
                    },
                ),
                (
                    re.compile(r"\b(innerHTML\s*=|document\.write\s*\()"),
                    {
                        "signal_id": "DL-JS-XSS-001",
                        "title": "检测到直接写入 HTML",
                        "severity": "warning",
                        "category": "xss",
                        "recommendation": "优先使用 textContent / 安全模板，避免直接注入 HTML。",
                        "keywords": "innerHTML,document.write,xss",
                    },
                ),
                (
                    re.compile(r"\b(query|execute)\s*\(\s*`[^`]*(SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{", re.I),
                    {
                        "signal_id": "DL-JS-SQL-001",
                        "title": "检测到模板字符串 SQL 拼接",
                        "severity": "error",
                        "category": "sql_injection",
                        "recommendation": "改为参数化查询，不要在模板字符串里直接插值用户输入。",
                        "keywords": "sql,query,execute",
                    },
                ),
            ]
        )
    elif language == "go":
        rules.extend(
            [
                (
                    re.compile(r'exec\.Command\s*\(\s*"sh"\s*,\s*"-c"', re.I),
                    {
                        "signal_id": "DL-GO-CMD-001",
                        "title": "检测到 shell 代理执行",
                        "severity": "error",
                        "category": "command_execution",
                        "recommendation": "避免通过 `sh -c` 执行拼接命令，优先显式参数列表。",
                        "keywords": "exec.command,sh -c,command",
                    },
                ),
                (
                    re.compile(r"db\.(Query|Exec)\s*\(\s*fmt\.Sprintf", re.I),
                    {
                        "signal_id": "DL-GO-SQL-001",
                        "title": "检测到 fmt.Sprintf 构造 SQL",
                        "severity": "error",
                        "category": "sql_injection",
                        "recommendation": "改用占位符参数化查询。",
                        "keywords": "db.query,db.exec,sql",
                    },
                ),
            ]
        )
    elif language in {"c", "cpp"}:
        rules.extend(
            [
                (
                    re.compile(r"\b(system|popen)\s*\("),
                    {
                        "signal_id": "DL-C-CMD-001",
                        "title": "检测到直接命令执行",
                        "severity": "error",
                        "category": "command_execution",
                        "recommendation": "避免直接执行外部命令，必须执行时也要严格构造参数。",
                        "keywords": "system,popen,command",
                    },
                ),
                (
                    re.compile(r"\b(gets|strcpy|sprintf)\s*\("),
                    {
                        "signal_id": "DL-C-MEM-001",
                        "title": "检测到高风险内存操作",
                        "severity": "warning",
                        "category": "memory_safety",
                        "recommendation": "改用长度受控的安全替代接口，并补边界检查。",
                        "keywords": "gets,strcpy,sprintf,overflow",
                    },
                ),
            ]
        )
    elif language == "java":
        rules.extend(
            [
                (
                    re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
                    {
                        "signal_id": "DL-JAVA-CMD-001",
                        "title": "检测到 Runtime.exec 调用",
                        "severity": "warning",
                        "category": "command_execution",
                        "recommendation": "避免将外部输入直接带入 Runtime.exec。",
                        "keywords": "runtime.exec,command",
                    },
                ),
                (
                    re.compile(r"Statement\.(execute|executeQuery|executeUpdate)\s*\("),
                    {
                        "signal_id": "DL-JAVA-SQL-001",
                        "title": "检测到 Statement 直接执行 SQL",
                        "severity": "warning",
                        "category": "sql_injection",
                        "recommendation": "优先使用 PreparedStatement。",
                        "keywords": "statement,sql,preparedstatement",
                    },
                ),
            ]
        )
    elif language == "python":
        rules.extend(
            [
                (
                    re.compile(r"subprocess\.\w+\(.*shell\s*=\s*True", re.I),
                    {
                        "signal_id": "DL-PY-CMD-REGEX-001",
                        "title": "检测到 shell=True",
                        "severity": "error",
                        "category": "command_execution",
                        "recommendation": "避免 shell=True，优先使用参数列表调用。",
                        "keywords": "subprocess,shell=True",
                    },
                ),
                (
                    re.compile(r"\b(pickle\.loads?|yaml\.load)\s*\("),
                    {
                        "signal_id": "DL-PY-DESER-REGEX-001",
                        "title": "检测到不安全反序列化调用",
                        "severity": "error",
                        "category": "deserialization",
                        "recommendation": "不要反序列化不可信输入，必要时限制 Loader/格式。",
                        "keywords": "pickle,yaml.load",
                    },
                ),
            ]
        )

    rows: list[DynamicSignal] = []
    for line_no, line in enumerate(lines, start=1):
        for pattern, meta in rules:
            if not pattern.search(line):
                continue
            rows.append(
                _build_signal(
                    signal_id=meta["signal_id"],
                    title=meta["title"],
                    severity=meta["severity"],
                    category=meta["category"],
                    line=line_no,
                    lines=lines,
                    recommendation=meta["recommendation"],
                    findings=findings,
                    keywords=meta["keywords"].split(","),
                    confidence="medium",
                )
            )
    return rows


def _general_followups(signals: list[DynamicSignal], findings: list[Finding]) -> list[str]:
    actions: list[str] = []
    categories = {signal.category for signal in signals}
    if "command_execution" in categories:
        actions.append("把命令执行路径改成参数列表调用，并对命令/参数做 allowlist。")
    if "sql_injection" in categories:
        actions.append("把 SQL 构造改成参数化查询，并补带恶意输入的回归样例。")
    if "deserialization" in categories:
        actions.append("限制反序列化输入来源，必要时切换为 JSON 等安全格式。")
    if "path_traversal" in categories:
        actions.append("对文件路径做 canonicalize 后的目录边界校验。")
    if "xss" in categories:
        actions.append("前端输出默认走转义路径，避免直接写入 HTML。")
    if "secret_management" in categories:
        actions.append("把硬编码敏感值迁移到环境变量或密钥管理服务。")
    if any(f.needs_manual for f in findings):
        actions.append("把 `needs_manual=true` 的静态发现优先交给人工或后续 LLM 深审。")
    if not actions:
        actions.append("当前未发现高风险动态信号，建议保留静态审计并补关键路径测试。")
    return _unique_strings(actions)


def _summarize(
    language: str,
    signals: list[DynamicSignal],
    findings: list[Finding],
    risk_score: int,
) -> str:
    if not signals:
        if findings:
            return (
                f"轻型动态检测未新增高风险信号；当前主要风险仍来自静态层，"
                f"语言={language}，综合风险分 {risk_score}。"
            )
        return f"轻型动态检测未命中明显风险信号，语言={language}，综合风险分 {risk_score}。"

    top = signals[:3]
    titles = "；".join(f"{row.title}(L{row.line_start})" for row in top)
    return f"轻型动态检测共命中 {len(signals)} 条信号，重点关注：{titles}。综合风险分 {risk_score}。"


def _dedupe_signals(signals: list[DynamicSignal]) -> list[DynamicSignal]:
    seen: set[tuple[str, int, str]] = set()
    out: list[DynamicSignal] = []
    for signal in signals:
        key = (signal.signal_id, signal.line_start, signal.evidence[:120])
        if key in seen:
            continue
        seen.add(key)
        out.append(signal)
    out.sort(key=lambda item: (item.line_start, item.signal_id))
    return out


def _score(signals: list[DynamicSignal], findings: list[Finding]) -> int:
    dynamic_score = sum(_severity_weight(signal.severity) for signal in signals)
    static_bonus = min(
        25,
        sum(5 if finding.severity == "error" else 2 for finding in findings),
    )
    return min(100, dynamic_score + static_bonus)


def _blocked(signals: list[DynamicSignal], findings: list[Finding]) -> bool:
    return any(signal.severity in {"error", "critical"} for signal in signals) or any(
        finding.severity == "error" for finding in findings
    )


def run_dynamic_audit(
    code: str,
    static_context: dict[str, Any] | None,
) -> DynamicAuditReport:
    """
    轻型动态检测核心。

    说明：
    - 不执行用户代码；
    - 优先结合静态 findings 做二次聚焦；
    - 当前以 Python AST + 多语言正则为主，适合做动态层的第一道廉价筛选。
    """
    detected, findings = _normalize_static_context(code, static_context)
    lines = code.splitlines()
    signals: list[DynamicSignal] = []
    signals.extend(_emit_secret_signals(code, lines, findings))

    if detected == "python":
        signals.extend(_python_dynamic_signals(code, findings))
    else:
        signals.extend(_regex_signals(code, detected, findings))

    if detected == "python":
        signals.extend(_regex_signals(code, detected, findings))

    signals = _dedupe_signals(signals)
    linked_findings = _unique_strings(
        rule
        for signal in signals
        for rule in signal.related_rules
    )
    risk_score = _score(signals, findings)

    return DynamicAuditReport(
        mode="lite",
        executed=False,
        detected_language=detected,
        risk_score=risk_score,
        blocked=_blocked(signals, findings),
        summary=_summarize(detected, signals, findings, risk_score),
        signals=signals,
        linked_findings=linked_findings,
        next_steps=_general_followups(signals, findings),
        skipped_reason=None,
    )
