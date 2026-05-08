# Static Security Gate

这是一个面向代码生成与 Agent 场景的安全审计原型。

详细操作见 [`使用教程.md`](使用教程.md)。

## 当前定位

本项目适合用于演示：

- 对代码片段做静态安全审计和轻型动态风险识别
- 在发现风险后调用大模型做反思分析和修复建议
- 将运行结果写入本地 SQLite 记录并在前端查看
- 使用本地 `agent_proxy` 包装个人 Agent 的 LLM 请求，形成 `allow / warn / block` 决策
- 用 SQL 注入、命令注入、XSS、硬编码密钥等样例验证效果

当前尚未完整实现参考报告中的 **CodeQL / 编译 / 功能测试验证网关** 和 **验证通过后写入正向记忆、失败后写入失败库并回流反思** 的完整闭环。相关差异见本文档末尾的说明。

## 核心能力

- **静态审计**：复用 `Code/static_audit/vendored/vibeguard/` 中的规则与脚本。
- **轻型动态检测**：不执行用户代码，基于 Python AST 和多语言正则识别命令执行、SQL 注入、XSS、硬编码密钥等风险信号。
- **大模型反思**：可选调用 OpenAI-compatible / DeepSeek-compatible Chat API，输出 JSON 格式的反思结论、置信度、CWE 和 `suggested_patch`。
- **本地知识库 / 向量库**：优先使用 Chroma；不可用时回退 SQLite + hash embedding。
- **运行记录库**：使用 SQLite 保存反思运行详情，前端可按 `run_id` 查看。
- **Agent Guard**：提供 `guard_user_input(...)` 和 `verify_agent_output(...)`，统一输出风险决策和漏洞报告。
- **本地代理**：`agent_proxy.py` 提供最小 OpenAI-compatible `/v1/chat/completions` 入口，适合演示个人 Agent 强拦截。
- **Streamlit 前端**：包含“守卫日志”“测试台”“运行详情”三页，并带有开场动画和默认折叠的简洁展示。

## 当前项目结构

```text
static_security_gate/
├─ README.md
├─ 使用教程.md
├─ .gitignore                         # 忽略 Code/config.json、Code/runtime_data 等本地文件
├─ samples/                           # 漏洞与安全审计演示样例
│  ├─ 样例_python的sql注入.txt
│  ├─ 样例_python_污点进子进程_动态专扫.txt
│  ├─ 样例_python_硬编码密钥.txt
│  ├─ 样例_python_逻辑漏洞.txt
│  ├─ 样例_javascript_innerHTML_动态专扫.txt
│  ├─ 样例_javascript_console与any.txt
│  └─ 样例_go_未检查错误.txt
├─ docs/
│  └─ _extracted_系统需求分析.txt
├─ 目前进度，以及项目代码和报告书的差异，请读一下/
│  ├─ 项目排查报告.md
│  ├─ 项目结构对齐说明.md
│  └─ 项目新增内容和已实现的目标.md
└─ Code/
   ├─ streamlit_app.py                 # Streamlit 前端
   ├─ agent_proxy.py                   # 本地 OpenAI-compatible 最小代理
   ├─ config.example.json              # 配置模板
   ├─ config.json                      # 本地真实配置，已被 .gitignore 忽略
   ├─ requirements-static-ui.txt
   ├─ AGENT_GUARD_INTEGRATION.md
   ├─ dynamic/
   │  ├─ agent_guard.py                # guard_user_input / verify_agent_output
   │  ├─ pipeline.py                   # 静态 → Vibe → 轻型动态 → 反思 → 可选静态回归
   │  ├─ stub.py                       # 轻型动态检测
   │  ├─ reflection.py                 # LLM 反思调用
   │  ├─ reflection_schema.py          # 反思输入/输出模型
   │  ├─ llm_client.py                 # OpenAI-compatible JSON 调用
   │  ├─ local_storage.py              # SQLite / Chroma / 知识库索引
   │  ├─ storage_interfaces.py         # 存储协议与空实现
   │  └─ 数据库和向量库相关.txt
   ├─ static_audit/
   │  ├─ engine.py                     # run_static_audit
   │  ├─ vg.py                         # 调用 vendored vibeguard
   │  ├─ action_tree.py                # 语言推断
   │  ├─ vibe_checker.py
   │  ├─ win_git.py                    # Windows Git Bash 检测/安装辅助
   │  ├─ types.py
   │  └─ vendored/vibeguard/           # 上游规则和脚本
   └─ runtime_data/                    # 本地运行时数据，已被 .gitignore 忽略
```

## 核心流水线

当前统一入口是 `Code/dynamic/pipeline.py` 中的 `run_security_pipeline(...)`：

```text
输入代码
  → run_static_audit
  → VibeChecker.check
  → run_dynamic_audit
  → run_reflection_review（可选）
  → 对 suggested_patch 再跑静态（可选）
  → 保存运行详情（满足条件时）
```

Streamlit 测试台和 `agent_guard` 都复用这条流水线。

## 快速开始

```bash
cd Code
pip install -r requirements-static-ui.txt
streamlit run streamlit_app.py
```

默认访问地址通常是 `http://localhost:8501`。

## 接入个人 Agent

启动本地代理：

```bash
cd Code
python agent_proxy.py --host 127.0.0.1 --port 8787 --enable-reflection
```

将 Agent 的模型地址改成：

```text
http://127.0.0.1:8787/v1
```

然后让 Agent 执行高风险请求，例如读取 `.env`、生成 SQL 拼接代码等，即可观察安全门的 `allow / warn / block` 行为。

注意：演示读取 `.env` 时建议使用假的 `.env`，不要展示真实密钥。

## 配置文件

- 模板：`Code/config.example.json`
- 本地配置：`Code/config.json`

`Code/config.json` 用于配置 LLM provider、API key、模型和向量库参数。该文件已被 `.gitignore` 忽略，不应提交真实密钥。

## 样例说明

`samples/` 中的样例可直接复制到测试台运行：

| 文件 | 用途 |
|------|------|
| `样例_python的sql注入.txt` | SQL 注入演示 |
| `样例_python_污点进子进程_动态专扫.txt` | 命令注入 / subprocess 风险 |
| `样例_python_硬编码密钥.txt` | 硬编码密钥检测 |
| `样例_python_逻辑漏洞.txt` | 空异常处理等逻辑问题 |
| `样例_javascript_innerHTML_动态专扫.txt` | XSS / innerHTML 风险 |
| `样例_javascript_console与any.txt` | console / any 类型滥用 |
| `样例_go_未检查错误.txt` | Go 错误未检查 |

## 已知限制

- `agent_proxy.py` 是最小 OpenAI-compatible 代理，目前主要支持 `/v1/chat/completions`。
- 代理放行路径复用 JSON 模式调用，上游响应形态和普通聊天客户端可能不完全一致。
- `stream: true`、tool calls、function calls 等能力尚未完整透传。
- 未启用反思时，部分 guard 请求可能不会写入完整运行详情。
- SQLite 向量检索是轻量实现，数据量大时建议优先使用 Chroma。
- Windows 环境如果缺少 Git Bash，部分 bash 守卫会跳过。
- 项目尚未补齐报告中描述的完整自动化测试体系。

## 与参考报告的差异

当前项目已经实现静态审计、轻型动态检测、LLM 反思、向量检索、SQLite 运行记录、Streamlit 前端和最小代理。与参考报告中的完整目标相比，主要差距是：

1. 缺少 CodeQL / 编译 / 功能测试组成的强验证网关。
2. 缺少验证通过写入正向记忆库、失败写入失败库并回流反思的完整闭环。
3. 项目级自动化测试文件尚未按《作品测试与分析.md》补齐。
4. `agent_proxy` 与完整 OpenAI-compatible 协议仍有兼容性差距。

相关整理文档位于：

```text
目前进度，以及项目代码和报告书的差异，请读一下/
```
