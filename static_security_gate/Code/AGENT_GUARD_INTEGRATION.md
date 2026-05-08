# Agent Guard 接入说明（最小侵入）

本文档描述本项目的两种接入模式：

- 个人 Agent 项目：推荐 `agent_proxy` 强拦截（修改 `base_url`）。
- Cursor / VSCode：推荐弱拦截（显式调用 guard 工具或命令）。

## 1. 个人 Agent 项目（强拦截）

### 启动代理

在 `Code` 目录执行：

```bash
python agent_proxy.py --host 127.0.0.1 --port 8787
```

可选：开启反思

```bash
python agent_proxy.py --enable-reflection
```

### 修改 Agent 的模型 URL

把你的 Agent 配置中的 LLM `base_url` 修改为：

```text
http://127.0.0.1:8787/v1
```

调用链如下：

1. Agent 请求先到 `agent_proxy`。
2. `agent_proxy` 调用 `dynamic.agent_guard.guard_user_input(...)`。
3. 若 `block`：直接返回阻断消息，不转发真实 LLM API。
4. 若 `warn`：追加安全约束后转发真实 LLM API。
5. 若 `allow`：直接转发真实 LLM API。

## 2. Cursor（弱拦截）

Cursor 侧建议把 Guard 暴露为 MCP tools（显式调用）：

- `guarded_user_input(input_text, ...)`
- `verify_agent_output(output_text, ...)`
- `query_recent_guard_logs(limit)`

注意：MCP 是工具调用，不是 IDE 内置消息 pre-send hook，默认不保证强制拦截所有输入。

## 3. VSCode（弱拦截）

建议做最小命令入口：

- `Security Gate: Test Current Input`
- `Security Gate: Verify Selected Output`

输出可映射到：

- `Diagnostics`（按 findings 显示）
- `Output Channel`（显示 risk、decision、audit_id）

同样地，这种模式默认不保证拦截所有第三方 Agent 扩展的内部请求。

## 4. 统一输出信封

无论强/弱拦截，推荐统一消费以下结构：

```json
{
  "original_input": "...",
  "guard_decision": {
    "decision": "allow|warn|block",
    "risk_level": "low|medium|high",
    "message": "...",
    "audit_id": "...",
    "finding_count": 0,
    "vulnerability_report": {
      "detected_language": "python",
      "summary": "...",
      "findings": []
    }
  },
  "agent_instruction": "...",
  "pipeline_trace": []
}
```

