"""静态安全门：仅调用 vendored majiayu000/vibeguard 的 guards。"""

from .engine import run_static_audit
from .types import DynamicAuditHook, Finding, StaticAuditReport
from .vibe_checker import VibeChecker, prompt_extra

__all__ = [
    "run_static_audit",
    "Finding",
    "StaticAuditReport",
    "DynamicAuditHook",
    "VibeChecker",
    "prompt_extra",
]
