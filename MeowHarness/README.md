# MeowHarness

**「纯 Harness（极简原生异步 `while` 循环，八大重型外围载具）」企业级通用服务模板**：0 图编排框架，原生异步事件溯源主循环 + 八大重型外围载具，支持**交互式会话**（CLI / 无头 `-p` / REST+SSE·AG-UI / ACP+FastMCP HTTP & Stdio）与**可选常驻守护 Daemon**（Heartbeat / Cron `dry_run=True` / 慢工具后台卸载 `<task_notification>`）双形态。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 | 测试证据 |
| --- | --- | --- | --- |
| `PureHarnessLoop` 单次运行隔离（Budget/DoomLoop/FIDES）、工具参数 Schema 预检、HITL `respond` 零副作用跳过、真实 `DockerCliSandboxRunner` | `Production-Ready` | 接入真实默认服务装配，支持 CLI `--host`/`--port`、硬隔离容器执行、统一限流 + `/metrics` + `/mcp` 401 门禁。 | `tests/unit/test_wave_a_validation_and_memory.py`, `tests/unit/test_wave_c_respond_decision.py`, `tests/security/test_http_security_negative.py` |
| OpenAI-Compatible 模型适配器、共享 CJK 压缩摘要、PlanMode/Hooks/Verifier 治理主脊 | `Production-Ready` | 配置 `MEOW_LLM_PROVIDER=openai_compat` 即切换真实模型推理；记忆与 Hook 墓碑落盘 SQLite WAL。 | `tests/unit/test_h0_h1_domain_transcript_workspace.py`, `tests/unit/test_wave1_loop_isolation_and_cli.py` |
| 磁盘 SQLite WAL 会话/运行/事件持久化、`LocalWorkspaceFS`、本地诊断工具 | `Local-Reference` | 通过 `MEOWHARNESS_SQLITE_PATH` / `--sqlite-path` 实现零 Docker 重启续读。 | `tests/integration/test_default_boot_smoke.py` |
| **Browser 槽 (`surfaces/browser_slot.py`)** 与云端 MicroVM 容器执行器 | `Extension-Hook` | Browser 槽仅提供 URL SSRF/DOM 策略校验协议钩子（不内置 Playwright 浏览器驱动）；云端沙箱按业务仓需接入 `SandboxRuntimeProtocol`。 | `tests/contract/test_sandbox_conformance.py` |

## 架构总览

- **极简内核**：`src/meowharness/core/loop.py`（`PureHarnessLoop` + 唯一治理主脊 `execute_governed_tool` + `LiveTurnControl` Hard Abort / Steer）与 `src/meowharness/core/transcript.py`（不可变 `session.v1.jsonl` + SQLite FTS5 BM25 + `fork` / `rewind` / 孤儿调用修复 / Tombstone）。
- **八大重型外围载具**（`src/meowharness/vehicles/`）：
  1. `workspace/`：零 Docker `LocalWorkspaceFS`（`O_NOFOLLOW` + Read-before-Write）+ AST PageRank `RepoMap` + 3-Parent Git Stash + 5 档零密钥可插拔沙箱（含 Bus 门控 PTC）+ DNS-Pinning SSRF 与零凭据出网代理。
  2. `context/`：分层微/会话/自动压缩 + Prompt Cache 稳定性监控 + 4 厂商缓存提示 + Sawtooth + `SpillStore` + 4 阶段 BFS Tool 闭包 + TOON。
  3. `governance/`：10 事件 Hooks + 6 权限模式含 PlanMode 物理剥离写工具 + Shell 7 级 AST / Local+OPA Shadow / ConSecA + 0–1000 信任阶梯 + JCS/Ed25519 双权威回执 + 3 级 Kill Switch + FIDES / Fail-Closed PII / 8 变体脱敏。
  4. `extensibility/`：`SKILL.md` L1→L3 懒加载（PyYAML Lexer 防 Alias-Bomb）+ `.agents/rules` + 防 Rug-Pull 64 字符 MCP Host + 外挂 `MeowRAG` 证据槽（`chunk://N` 与向量空间谱系校验）+ 双时间轴记忆。
  5. `subagents/`：Isolated（`disallowedTools`）/ KV-`fork` 双模子代理 + TaskDAG + 宿主独占 Worktree + 宿主邮箱 + 盲审 `CONTESTED`。
  6. `verifier/`：强制外部真值 Verifier + 7 态 Stop 门禁 + `[VIOLATION] | [FIX] | [DOC]` 契约 + 128-bit Nonce Rubric + Harbor 4 探针。
  7. `resilience/`：`Fraction` 五窗精准美元预算 + Fail-Closed Hold 锁 + Doom-Loop + 5 模型槽位 + 安全 JSON 修复 + 4 层跨厂商容灾 + 7 层路由。
  8. `observability/`：OTel GenAI 7 大反陷阱铁律 + 尾部采样 + `$/completed task`。

## 快速开始与常用命令

```bash
# 1. 安装依赖（含 dev / security / server）
uv sync --extra dev --extra security --extra server

# 2. 运行全部质量门禁（14 tests / 0 ruff / 43 files strict mypy）
uv run pytest -v
uv run ruff check src tests
uv run mypy src

# 3. 查看模板架构元信息（零内置业务示例）
uv run meowharness info

# 4. 无头脚本模式（CI / 管道接入）
uv run meowharness run -p "Check workspace health" --output-format json --permission-mode dontAsk

# 5. 启动生产多协议服务面（REST + SSE/AG-UI + ACP + FastMCP Streamable HTTP）
uv run meowharness serve --host 127.0.0.1 --port 8090

# 6. 以本地 MCP Stdio Server 模式接入外部 Agent / IDE
uv run meowharness mcp-stdio
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急手册 [incident_response.md](deploy/runbooks/incident_response.md)。
