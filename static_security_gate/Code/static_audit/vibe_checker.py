"""薄封装：vg.scan -> LLM / UI 用 dict。"""

from __future__ import annotations

import json
from typing import Any

from . import vg
from .types import Finding


def _to_issues(rows: list[Finding]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for f in rows:
        out.append(
            {
                "rule_id": f.rule_id,
                "message": f.message,
                "severity": f.severity,
                "line_start": f.line_start,
                "line_end": f.line_end,
                "cwe": f.cwe,
                "remediation_suggestion": f.suggested_fix or "",
            }
        )
    return out


class VibeChecker:
    """与上游 setup.sh --languages 对齐：enabled=None 时读 VG_LANGUAGES。"""

    def __init__(self, enabled: set[str] | None = None):
        self.enabled = enabled

    def run(self, code: str) -> list[Finding]:
        return vg.scan(code, enabled=self.enabled)

    def check(self, code: str) -> dict[str, Any]:
        merged = self.run(code)
        issues = _to_issues(merged)
        blocked = any(x.get("severity") == "error" for x in issues)
        return {
            "blocked": blocked,
            "issues": issues,
            "safe": not blocked,
            "source": "majiayu000/vibeguard guards (vendored)",
        }


def prompt_extra(check: dict[str, Any]) -> str:
    """拼到动态反思 prompt 前可附带的块。"""
    return "VibeGuard static findings:\n" + json.dumps(
        check.get("issues", []), ensure_ascii=False, indent=2
    )
