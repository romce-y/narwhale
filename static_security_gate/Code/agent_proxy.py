"""个人 Agent 项目用的本地强拦截代理（OpenAI-compatible 实现）。"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from dynamic import build_default_runtime_stores, guard_user_input
from dynamic.llm_client import chat_json_object, reflection_env


def _extract_user_text(messages: list[dict[str, Any]]) -> str:
    chunks: list[str] = []
    for msg in messages:
        if str(msg.get("role", "")).lower() != "user":
            continue
        content = msg.get("content")
        if isinstance(content, str):
            chunks.append(content)
        elif isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    chunks.append(item["text"])
    return "\n\n".join(chunks).strip()


def _inject_guard_note(messages: list[dict[str, Any]], note: str) -> list[dict[str, Any]]:
    cloned = list(messages)
    cloned.insert(
        0,
        {
            "role": "system",
            "content": (
                "你在安全网关之后执行任务。必须遵守以下安全约束，并优先提供安全实现建议：\n"
                + note
            ),
        },
    )
    return cloned


class _ProxyHandler(BaseHTTPRequestHandler):
    server_version = "AgentProxy/0.1"

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        if self.path.rstrip("/") != "/v1/chat/completions":
            self._send_json({"error": {"message": "unsupported path"}}, status=404)
            return

        content_length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(content_length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json({"error": {"message": "invalid json body"}}, status=400)
            return

        messages = payload.get("messages")
        if not isinstance(messages, list):
            self._send_json({"error": {"message": "messages must be a list"}}, status=400)
            return

        user_text = _extract_user_text(messages)
        if not user_text:
            self._send_json({"error": {"message": "no user message found"}}, status=400)
            return

        stores = self.server.runtime_stores  # type: ignore[attr-defined]
        envelope = guard_user_input(
            user_text,
            reflection_enabled=bool(self.server.reflection_enabled),  # type: ignore[attr-defined]
            vector_ctx=stores.vector_ctx,
            run_repo=stores.run_repo,
        )
        decision = str(envelope.get("guard_decision", {}).get("decision", "warn"))
        note = str(envelope.get("guard_decision", {}).get("message", ""))

        if decision == "block":
            self._send_json(
                {
                    "id": "chatcmpl-guard-block",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": (
                                    "请求已被安全网关阻断。\n"
                                    + note
                                    + f"\naudit_id={envelope.get('guard_decision', {}).get('audit_id', '')}"
                                ),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                },
                status=200,
            )
            return

        forwarded_messages = messages
        if decision == "warn":
            forwarded_messages = _inject_guard_note(messages, note)

        # 代理层只做最小转发：把消息拼成 prompt 后走现有 OpenAI-compatible 调用。
        system_text = ""
        user_parts: list[str] = []
        for msg in forwarded_messages:
            role = str(msg.get("role", "")).lower()
            content = msg.get("content", "")
            if isinstance(content, list):
                text = "\n".join(
                    item.get("text", "")
                    for item in content
                    if isinstance(item, dict) and isinstance(item.get("text"), str)
                )
            else:
                text = str(content)
            if role == "system":
                system_text += (text + "\n")
            elif role in {"user", "assistant", "developer"}:
                user_parts.append(f"[{role}] {text}")

        base_url, api_key, model = reflection_env()
        try:
            raw_json = chat_json_object(
                system_prompt=system_text.strip() or "你是有帮助的编码助手。",
                user_prompt="\n\n".join(user_parts),
                base_url=base_url,
                api_key=api_key,
                model=payload.get("model") or model,
                stream=False,
            )
            assistant_text = raw_json
        except Exception as exc:  # noqa: BLE001
            self._send_json({"error": {"message": f"upstream call failed: {exc}"}}, status=502)
            return

        self._send_json(
            {
                "id": "chatcmpl-guard-pass",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": assistant_text},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            }
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run local guarded OpenAI-compatible proxy.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--enable-reflection", action="store_true")
    args = parser.parse_args()

    stores = build_default_runtime_stores()
    server = ThreadingHTTPServer((args.host, args.port), _ProxyHandler)
    server.runtime_stores = stores  # type: ignore[attr-defined]
    server.reflection_enabled = bool(args.enable_reflection)  # type: ignore[attr-defined]
    print(f"[agent_proxy] listening on http://{args.host}:{args.port}")
    server.serve_forever()


if __name__ == "__main__":
    main()

