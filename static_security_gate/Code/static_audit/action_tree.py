"""语言猜测与临时源文件（供需要写盘的路径）。"""

from __future__ import annotations

import re
import tempfile
from pathlib import Path


def guess_language(source: str) -> str:
    """
    轻量启发式，不保证全对；结果会写入 StaticAuditReport.detected_language。
    优先级：markdown 围栏 -> 典型关键字。
    """
    s = source.strip()
    if not s:
        return "unknown"

    fence = re.search(r"^```\s*(\w+)", s, re.MULTILINE)
    if fence:
        lang = fence.group(1).lower()
        alias = {
            "py": "python",
            "js": "javascript",
            "ts": "typescript",
            "tsx": "typescript",
            "jsx": "javascript",
            "c++": "cpp",
            "cpp": "cpp",
            "rs": "rust",
            "go": "go",
            "java": "java",
            "rb": "ruby",
            "cs": "csharp",
        }
        return alias.get(lang, lang)

    head = s[:4000]
    if re.search(r"std::|namespace\s+\w+|#include\s*<iostream>", head):
        return "cpp"
    if "#include" in head or re.search(r"\b(int|void|char)\s+\w+\s*\(", head):
        return "c"
    if re.search(r"^\s*(def |import |from |class )\w", head, re.MULTILINE):
        return "python"
    if re.search(r"\b(fn |let |const |=> |function )\b", head):
        return "javascript"
    if re.search(r"^\s*package\s+\w+", head, re.MULTILINE):
        return "go"
    if re.search(r"^\s*(fn |impl |use )\b", head, re.MULTILINE):
        return "rust"
    if re.search(r"^\s*(public |private |class |interface )\b", head, re.MULTILINE):
        return "java"

    return "unknown"


def suffix_for_language(lang: str) -> str:
    """临时文件扩展名。"""
    m = {
        "python": ".py",
        "c": ".c",
        "cpp": ".cpp",
        "javascript": ".js",
        "typescript": ".ts",
        "go": ".go",
        "rust": ".rs",
        "java": ".java",
        "ruby": ".rb",
        "csharp": ".cs",
        "unknown": ".txt",
    }
    return m.get(lang, ".txt")


def write_temp_source(code: str, suffix: str) -> Path:
    """写入临时文件；调用方负责使用后删除。"""
    fd, path = tempfile.mkstemp(suffix=suffix, prefix="reflex_audit_")
    p = Path(path)
    with open(fd, "w", encoding="utf-8", newline="") as f:
        f.write(code)
    return p
