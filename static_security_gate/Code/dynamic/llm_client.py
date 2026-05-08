"""OpenAI 兼容 Chat Completions（JSON 输出）。LLM 连接参数从 ``Code/config.json`` 读取。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Optional

try:
    from openai import OpenAI
except ImportError as exc:  # pragma: no cover - import guard for optional dep
    OpenAI = None  # type: ignore[misc, assignment]
    _OPENAI_IMPORT_ERROR = exc
else:
    _OPENAI_IMPORT_ERROR = None

DEFAULT_DEEPSEEK_BASE_URL = "https://api.deepseek.com"
DEFAULT_DEEPSEEK_MODEL = "deepseek-chat"


def default_config_path() -> Path:
    """与 streamlit_app.py 同级目录下的 ``config.json``。"""
    return Path(__file__).resolve().parent.parent / "config.json"


def load_config_file(path: Optional[Path] = None) -> dict[str, Any]:
    """
    读取 ``Code/config.json``（与 ``streamlit_app.py`` 同目录）。

    传入 ``path`` 时仅用于测试。文件不存在或解析失败时返回空 dict。
    """
    candidate = path if path is not None else default_config_path()
    try:
        if not candidate.is_file():
            return {}
        raw = candidate.read_text(encoding="utf-8")
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _nonempty(s: Optional[str]) -> Optional[str]:
    if s is None:
        return None
    t = str(s).strip()
    return t or None


def _normalize_provider(raw: Any) -> str:
    if raw is None:
        return "openai"
    s = str(raw).strip().lower()
    if s in ("deepseek", "ds", "deep_seek"):
        return "deepseek"
    return "openai"


def _provider_block(cfg: dict[str, Any], provider: str) -> dict[str, Any]:
    key = "deepseek" if provider == "deepseek" else "openai"
    block = cfg.get(key)
    return block if isinstance(block, dict) else {}


def reflection_env() -> tuple[Optional[str], Optional[str], str]:
    """
    (base_url, api_key, model)。**仅从** ``config.json`` 读取。

    - **active_provider**：``openai`` 或 ``deepseek``，决定使用哪一节 ``openai`` / ``deepseek`` 下的字段。
    - **deepseek** 节内未写 ``base_url`` / ``model`` 时，分别默认 ``https://api.deepseek.com``、``deepseek-chat``。
    - **openai** 节内未写 ``model`` 时默认 ``gpt-4o-mini``；``base_url`` 可省略。
    """
    cfg = load_config_file()
    provider = _normalize_provider(cfg.get("active_provider"))
    block = _provider_block(cfg, provider)

    base = _nonempty(block.get("base_url"))  # type: ignore[arg-type]
    key = _nonempty(block.get("api_key"))  # type: ignore[arg-type]
    model_explicit = _nonempty(block.get("model"))  # type: ignore[arg-type]

    if provider == "deepseek":
        base = base or DEFAULT_DEEPSEEK_BASE_URL
        model = model_explicit or DEFAULT_DEEPSEEK_MODEL
    else:
        model = model_explicit or "gpt-4o-mini"

    return base, key, model


def _extract_text_content(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            parts.append(_extract_text_content(item))
        return "".join(parts)
    if isinstance(content, dict):
        if isinstance(content.get("text"), str):
            return content["text"]
        text_obj = content.get("text")
        if isinstance(text_obj, dict) and isinstance(text_obj.get("value"), str):
            return text_obj["value"]
        if isinstance(content.get("content"), str):
            return content["content"]
        return ""

    text = getattr(content, "text", None)
    if isinstance(text, str):
        return text
    if text is not None:
        nested = getattr(text, "value", None)
        if isinstance(nested, str):
            return nested

    value = getattr(content, "value", None)
    if isinstance(value, str):
        return value
    return ""


def _strip_code_fence(text: str) -> str:
    content = text.strip()
    if not content.startswith("```"):
        return content

    lines = content.splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines).strip()


def _extract_json_object(text: str) -> str:
    content = _strip_code_fence(text)
    try:
        json.loads(content)
        return content
    except json.JSONDecodeError:
        pass

    start = content.find("{")
    if start < 0:
        raise RuntimeError("model response does not contain a JSON object")

    depth = 0
    in_string = False
    escaped = False
    for idx, ch in enumerate(content[start:], start=start):
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                candidate = content[start : idx + 1].strip()
                json.loads(candidate)
                return candidate

    json.loads(content)
    return content


def chat_json_object(
    *,
    system_prompt: str,
    user_prompt: str,
    base_url: Optional[str] = None,
    api_key: Optional[str] = None,
    model: str = "gpt-4o-mini",
    timeout_s: float = 120.0,
    stream: bool = False,
    on_delta: Optional[Callable[[str], None]] = None,
) -> str:
    """
    调用 chat.completions，要求返回 JSON object。
    返回 assistant message 的 content 字符串（应为 JSON）。
    """
    if OpenAI is None:
        raise RuntimeError(
            "openai 包未安装，请执行: pip install openai"
        ) from _OPENAI_IMPORT_ERROR

    client = OpenAI(
        base_url=base_url or None,
        api_key=api_key or "",
        timeout=timeout_s,
    )
    request = dict(
        model=model,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        response_format={"type": "json_object"},
    )

    if stream or on_delta is not None:
        parts: list[str] = []
        resp = client.chat.completions.create(**request, stream=True)
        for chunk in resp:
            for choice in getattr(chunk, "choices", []) or []:
                delta = _extract_text_content(getattr(choice.delta, "content", None))
                if not delta:
                    continue
                parts.append(delta)
                if on_delta is not None:
                    try:
                        on_delta(delta)
                    except Exception:
                        pass
        content = "".join(parts).strip()
    else:
        resp = client.chat.completions.create(**request)
        choice = resp.choices[0].message
        content = _extract_text_content(choice.content).strip()

    if not content:
        raise RuntimeError("empty model response")
    return _extract_json_object(content)
