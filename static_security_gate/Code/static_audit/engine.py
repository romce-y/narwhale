"""串联 majiayu000/vibeguard guards，输出 StaticAuditReport。"""

from __future__ import annotations

import logging
from typing import List, Optional, Set, Tuple

from . import action_tree
from .types import Finding, StaticAuditReport
from . import vg

logger = logging.getLogger(__name__)


def _key(f: Finding) -> Tuple[str, int, int, str]:
    return (f.rule_id, f.line_start, f.line_end, f.message[:80])


def _dedupe(rows: List[Finding]) -> List[Finding]:
    seen: Set[Tuple[str, int, int, str]] = set()
    out: List[Finding] = []
    for f in rows:
        k = _key(f)
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    out.sort(key=lambda x: (x.line_start, x.source, x.rule_id))
    return out


def run_static_audit(
    code: str,
    language: Optional[str] = None,
) -> StaticAuditReport:
    """
    静态门：vendored vibeguard guards（受 VG_LANGUAGES 约束）。
    language 非空时覆盖自动推断。
    """
    original = code
    detected = language or action_tree.guess_language(code)
    merged = _dedupe(vg.scan(code, language=language))
    return StaticAuditReport(
        original_code=original,
        fixed_code=original,
        findings=merged,
        detected_language=detected,
    )
