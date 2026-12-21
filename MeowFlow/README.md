# MeowFlow

**「编排框架 + 可插拔 Harness 零件」企业级通用服务模板**：宏观流程写死，局部能力插拔。

- **外层（Deterministic State Graph + Durable Execution）**：确定性状态图 + 持久化引擎（默认零 Docker `SQLiteCheckpointer + SHA-256 WorkflowJournal`，可无痛切换 `DBOS/PG16` 与 `Temporal`），内建零副作用 `interrupt()`、Time-Travel / Fork、Outbox 幂等与 LIFO Saga 补偿。
- **中层（Orthogonal `CapabilityBus` / Middleware Slots）**：声明式拓扑排序的 10 阶段洋葱拦截总线，内置 6 大核心 Harness 零件（上下文压缩、精准 `Fraction` 美元硬预算与防死循环、OPA/规则权限与 JCS+Ed25519 双权威审批、FIDES 污点与双端 PII 护栏、OTel GenAI 可观测、重试容灾与 7 层模型网关）及 4 大可选业务扩展槽（无耦合外挂 `MeowRAG` 等知识/Wiki 服务、双时间轴记忆、多智能体与长程任务、Skills/MCP/A2A）。
- **底层（Optional Unified Workspace / Sandbox）**：按需启用的零密钥计算面接口（`WorkspaceFilesystemProtocol` + OpenEnv `SandboxRuntimeProtocol`），支持 `NoSandbox` / `LocalOS` / `Docker (6旗标)` / `MicroVM` / `InProcessPTC` 5 档后端与出网凭据注入代理。
- **纯净零示例通用模板**：不预置任何行业示范流程或虚构目录；业务工作流由外部业务包直接装配 `StateGraph`、`CapabilityBus` 与可选 `SandboxRuntimeProtocol`。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| `StateGraph` 内核（并行中断/Send/子图/Double-Texting 原子锁/过期租约/Outbox 并发锁） | `Production-Ready` | 已接入默认服务装配与 REST/MCP 闭环，覆盖并发/崩溃恢复回归测试。 |
| Fail-Closed 沙箱包装、真实 `DockerCliSandboxRunner` (`MEOWFLOW_SANDBOX_MODE=docker`)、OPA/规则鉴权、Kill Switch 鉴权、OpenAI-Compatible 适配 | `Production-Ready` | 杜绝裸命令绕过；配置 `MEOW_LLM_PROVIDER=openai_compat` 即可驱动真模型。 |
| `PsycopgDbosStore` (PG16+RLS+Advisory Lock+Outbox) 与 `TemporalLiveRuntimeBridge` (Client/Worker/Signal) | `Production-Ready` / `Extension-Hook` | 按需安装 `uv sync --extra durable` (PG16) 或 `uv sync --extra temporal` (Temporal) 即可连接外部集群。 |
| 磁盘 SQLite WAL Checkpointer + 会话/运行/事件持久化 | `Local-Reference` | 通过 `MEOWFLOW_SQLITE_PATH` / `--sqlite-path` 支持跨进程重启恢复 HITL 中断。 |

## 快速开始

```bash
# 1. 同步全量依赖（含 dev / security / server，受 7 天供应链冷却锁保护）
uv sync --extra dev --extra security --extra server

# 2. 运行全量 53 项离线单测、跨引擎/跨沙箱契约测试、安全回归、双协议集成与评测门禁（零 API 费用、零 Docker）
uv run pytest -v
uv run ruff check src tests
uv run mypy src

# 3. 查看模板架构元信息
uv run meowflow info

# 4. 启动统一双协议 HTTP 服务（FastAPI REST/SSE-AG-UI + A2A v1.0 + FastMCP Streamable HTTP /mcp）
uv run meowflow serve 127.0.0.1 8010

# 5. 以标准 MCP Stdio 模式接入外部 Agent（日志纯走 stderr，零 stdout 污染）
uv run meowflow mcp-stdio
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急响应手册 [incident_response.md](deploy/runbooks/incident_response.md)。
