# MeowFlow 实施计划活文档（ExecPlans）

## 目标与架构基线

构建「编排框架 + 可插拔 Harness 零件」通用企业级服务模板 `MeowFlow`：
- **外层**：确定性状态图（Pregel/`@workflow`/`DeltaChannel`/`Send`/`Subgraph`/`Double Texting`）+ 三档持久化引擎（默认零 Docker `SQLiteCheckpointer + SHA-256 WorkflowJournal` + 可插拔 `DBOS/PG16` & `Temporal` 适配器 + 跨引擎契约测试）+ 零副作用 `interrupt()` + Outbox 幂等 + LIFO Saga + SLA 定时器。
- **中层**：正交拓扑排序 `CapabilityBus`（10 阶段洋葱栈 + 单一强制执行切面 + `RunContext[DepsT]`/`RunScope`）内置 6 大核心零件（上下文压缩 / 精准美元硬预算与防死循环 / OPA+Starlark+Shell AST+双权威密码学审批+Kill Switch / FIDES+四层护栏+双端 PII / OTel GenAI / 重试容灾与 7 层模型网关）及 4 大可选业务扩展槽（无耦合外挂 `MeowRAG` MCP/REST 证据检索、双时间轴记忆、多智能体与长程任务、Skills/MCP Host 防 Rug-Pull）。
- **底层**：可选统一 `WorkspaceFilesystemProtocol` + `SandboxRuntimeProtocol`（OpenEnv 4 原语、5 档后端 `NoSandbox`/`LocalOS`/`Docker 6旗标`/`MicroVM`/`InProcessPTC`）+ 零凭据反向控制面与出网凭据注入代理。
- **纯净零示例模板**：不内置具体行业工作流或虚构产品目录；业务方通过外部包直接装配 `StateGraph` + `CapabilityBus` + 可选沙箱。

## Progress

- [x] **Architecture Plan Approved**: 完成覆盖 6 大资料库（24 章知识体系 + 44+ 开源仓库）的蓝图评审并锁定全部 5 项决策。
- [x] **Phase 0（已完成）**：工程脚手架、`AGENTS.md`/`PLANS.md`/`.agents/`、零框架领域内核、`Clock/IdGen/Rng` 确定性注入原语、统一自愈错误信封与异常链清洗、核心 3 层 Protocol 契约、4 类 `Scripted*` 确定性离线测试替身与离线单测闭环。
- [x] **Phase 1（已完成）**：外层确定性状态图（`StateGraph`/`@workflow`/`DeltaChannel`/`Send`/`Subgraph`/`Double Texting`）+ 三档持久化引擎（`SQLite+WorkflowJournal` / `DBOS-PG` / `Temporal`）与 `durable_exec_contract` + 零副作用 `interrupt()` / `Time-Travel` / `copy_thread()` / `ToolEffectRecord` / Outbox / LIFO Saga / SLA 定时器。
- [x] **Phase 2（已完成）**：中层 `CapabilityBus`（拓扑排序/合并/懒加载/10 阶段洋葱栈）+ 有界内层 `AgentLoop`（`≤3–5` 步、`has_tool_use`、Steer/Abort）+ 3 大核心零件（上下文压缩、精准 `Fraction` 五窗美元预算与 Doom-Loop、重试容灾与 7 层模型网关）。
- [x] **Phase 3（已完成）**：中层安全与可观测 3 大核心零件（OPA HTTP/Rego+Shadow & Starlark/Shell AST & 0–1000 信任阶梯 & JCS+Ed25519+Pinned Key 双权威回执 & Kill Switch；FIDES 污点 & 四层护栏 & 双端 PII & 2 阶段审计；OTel GenAI 7 条反踩坑铁律）。
- [x] **Phase 4（已完成）**：底层可选统一 Workspace / Sandbox 接口（`O_NOFOLLOW`/Read-before-Write/Git Stash Checkpoint/OpenEnv 5 档后端/PTC 强制重入中层总线/零凭据出网代理）与 `sandbox_conformance` 契约测试。
- [x] **Phase 5（已完成）**：4 大可选业务扩展槽（无耦合外挂 `MeowRAG` 证据槽 + `VerbatimCitationGate`、双时间轴记忆、KV-preserving `fork` 子代理/Task DAG/Blind Review、Skills/MCP Host 防 Rug-Pull）+ FastAPI REST/SSE-AG-UI & FastMCP Streamable HTTP/Stdio & A2A/Triggers。
- [x] **Phase 6（已完成）**：L1–L3 反作弊评测飞轮（Verifier 4 探针、`pass^k`、Ragas v2、Promptfoo）、生产交付包（Dockerfile/Nginx/K8s/Runbook/双 Job CI）与第 24 章 10 条终验门禁。

## Decision Log

- **2026-12-17**: 确认项目保存在 `MeowAI/MeowFlow`，主栈 Python 3.11+（Pydantic v2 + FastAPI + FastMCP + `uv`）。
- **2026-12-17**: 确认外层三档持久化组合（本地零 Docker `SQLiteCheckpointer + SHA-256 WorkflowJournal` + `DBOS/PG16` + `Temporal`）与 OPA 双形态（纯 Python 本地规则/Starlark+Shell AST + OPA HTTP/Rego `shadow` 适配器）。
- **2026-12-19（零示例纯模板净化）**：剥离内置 `src/meowflow/examples/` 与 `demo` 子命令，`MeowFlow` 回归纯粹零示例通用编排模板。

## Surprises & Learnings

- **2026-12-18（Phase 1 实测）**：Time-Travel 从历史检查点带 `state_patch` 重跑时，若无条件加载该检查点下原运行留存的 `put_writes`（超步部分完成缓存），会错误复用旧分支输出而忽略新的 `state_patch`；已严格区分「崩溃恢复 (`recover_checkpoint_id is not None`)」与「时间旅行重跑 (`recover_checkpoint_id is None`)」，仅在真崩溃恢复时跳过已完成分支，彻底消灭该类隐藏脏重放 Bug。

## Outcomes

- **Phase 0 验收通过（2026-12-17）**：
  - `uv sync --extra dev` 成功生成 `uv.lock`（含 `exclude-newer = "7 days"` 供应链冷却锁）。
  - `uv run pytest -v`：11/11 全绿（0.36s，0 告警、零 API 费用、零 Docker）。
  - `uv run ruff check src tests`：0 错误；`uv run mypy src`（strict）：11 个源码文件 0 错误。
  - `uv run meowflow info`：CLI 冒烟通过。
- **Phase 1 验收通过（2026-12-18）**：
  - 落地 9 类强类型 Channel 与 $O(N)$ `DeltaChannel` + SHA-256 `BlobOffloadStore`（`state.py`）。
  - 落地 `EffectLedger`/`RecoveryInspection`、`IdempotencyOutbox`、LIFO `SagaOrchestrator`、`GenerationFence`、`SlaTimerEvaluator`（`fencing.py`）与零副作用首行 `interrupt()` 门控、`TimeTravelGuard`（`hitl.py`）。
  - 落地三档持久化引擎（`SQLiteCheckpointer` + 跨进程 `WorkflowJournal` / `DBOSPostgresRuntime` + PG16 RLS Schema / `TemporalDurableRuntime`）与 Pregel `StateGraph` + `@workflow/@step` + `Send` + `Subgraph` + `Double Texting`（`engine.py`）。
  - `uv run pytest -v`：30/30 全绿（0.15s，含 4 后端 × 3 契约用例的 `durable_exec_contract`）；`uv run ruff check src tests`：0 错误；`uv run mypy src`（strict）：21 个源码文件 0 错误。
- **Phase 2 验收通过（2026-12-18）**：
  - 落地 `RunContext[DepsT]`/`RunScope`/`ResolvedRunOptions`（`context.py`）与声明式拓扑排序、同 ID 合并、10 阶段洋葱栈及超时 Fail-Closed 隔离的 `CapabilityBus`（`bus.py`）。
  - 落地 3 大核心零件：`ContextCompactionCapability`（Prefix Cache 锁、Bedrock/Qwen 适配、Sawtooth 批量清理、4 步压缩+BFS 工具配对闭包、`SpillStore`、TOON、全口径水位与缓存雪崩监控）、`ExactBudgetAndLoopGuardCapability`（`Fraction` 五窗预扣、严禁重算 `reasoning_tokens`、Fail-Closed 保留挂起预扣、90% `WrapUpAtLimits` 与 Doom-Loop 3/5/6 阶熔断）、`ResilienceAndGatewayCapability`（5 独立模型槽、7 层路由+冲突门、双桶 RPM+TPM、2×529 跨厂容灾清洗缓存头与加密思考块、`!has_unterminated_string` JSON 修复与 3 态工具断路器）。
  - 落地有界内层 `BoundedAgentLoop`（`has_tool_use` 唯一续跑真值、Steer/Abort、`stop_hook_block_cap` 与 `as_graph_node` 挂载外层 `StateGraph`）。
  - `uv run pytest -v`：35/35 全绿（0.15s，0 告警）；`uv run ruff check src tests`：0 错误；`uv run mypy src`（strict）：29 个源码文件 0 错误。
- **Phase 3 验收通过（2026-12-18）**：
  - 落地 **插槽 4 (`policy_and_authz.py`)**：3 级 `RuntimeControlPlane`（全局 Kill Switch / Tool Capability Shedding 保 L0 读 / 人工降级）、0–1000 `TrustLadder`、`ShellAstGuard`（封死 `rm ".env"`、复合第二条 `sed -i`、环境变量前缀、子 Shell、重定向与 `lsof` 误放行）、`assert_path_contained`、`LocalRulePolicyEngine`（非交互自动 `deny` + ConSecA）+ `OpaHttpPolicyAdapter`（`shadow` 影子比对与 `enforce`）以及 JCS+Ed25519+带外 `PinnedKeyRegistry` 双权威回执验签（全部 6 类攻击拦截）。
  - 落地 **插槽 5 (`security_guardrails.py`)**：FIDES 污点追踪与 `ContentVariableStore` 隔离仓（破除致命三要素与未提及 URL 外带）、4 层护栏（含 `blocked_output` 占位重写保工具配对）、双端 Fail-Closed PII 网关、8 变体 `SecretScrubber`、JPEG EXIF 剥离与离线 2 阶段安全审计。
  - 落地 **插槽 6 (`observability.py`)**：OTel GenAI 全部 7 条反踩坑铁律（重放去重、`MaybeHallucinated` 白名单、流式 `UNSET` 不误报、单侧计费、per-`anext` 上下文隔离、`metadata_only` Base64 脱敏、尾部采样 + `force_flush` + `$/completed task`）。
  - `uv run pytest -v`：39/39 全绿（0.22s，0 告警）；`uv run ruff check src tests`：0 错误；`uv run mypy src`（strict）：32 个源码文件 0 错误。
- **Phase 4 验收通过（2026-12-18）**：
  - 落地受控虚拟文件系统（`fs_local.py`：`O_NOFOLLOW` + 符号链接/路径逃逸拦截、`ThreadStateFileReadTracker` 跨挂起 Read-before-Write 与乐观锁、精确 `count==1` 编辑、`ModelAwareEditRouter` 互斥路由、防 ReDoS `grep` 与 `WorkspaceCheckpointer` 事务回滚）。
  - 落地零凭据控制面（`proxy.py`：`DnsPinningSsrfGuard` 封死私有/环回/IPv4 映射 IMDS、跨源重定向剥离 `Authorization`/`Cookie`、`ZeroCredentialEgressProxy` 单任务 256-bit 隧道与白名单凭据动态注入、`SafeArchiveGuard` 阻断 Zip-Slip/Zip-Bomb/TAR 软硬链接走私）。
  - 落地 5 档可插拔沙箱后端（`backends.py`：`NoSandbox`、`LocalOSSandbox` Fail-Closed 启动探针+Seatbelt/Bwrap、`HardenedDockerSandbox` 强制 6 旗标+UID 10001+`PendingStartJournal`、`MicroVMSandbox` `StandbyPrewarmPool`+K8s NetworkPolicy、以及 100% 重入中层 `CapabilityBus` 零旁路的 `InProcessPTCSandbox`）。
  - `uv run pytest -v`：46/46 全绿（0.19s，含 4 后端 `sandbox_conformance` 契约测试）；`uv run ruff check src tests`：0 错误；`uv run mypy src`（strict）：36 个源码文件 0 错误。
- **Phase 5 验收通过（2026-12-18）**：
  - 落地 4 大可选业务扩展槽：`knowledge_mcp_slot.py`（无耦合外挂 `MeowRAG` 证据槽、`ModelContextHandleRegistry` 句柄边界、`VectorSpaceProvenanceGate` 8 样本余弦探针、`VerbatimCitationGate`）、`memory_slot.py`（双时间轴、`ErrPreviouslyForgotten` 防复活墓碑、`human-locked` & 70% 防缩水守卫、门控 Dreaming）、`multi_agent_slot.py`（Task DAG 防环、KV-Preserving `fork` 子代理、`BlindReviewPanel` `CONTESTED` 争议定位、`HostOwnedMailbox` + `TeamClock` 尾注）、`customization_slot.py`（`SkillCatalog` L1-L3 与防 YAML Alias-Bomb、`IsolatedMcpHostPool` 64 字符防碰撞 + 闭包工厂 + SHA-256 防 Mid-Session Rug-Pull）。
  - 落地统一边缘传输层：`service.py`（Session Browser 5 原语含 `fork_session`、SSE `Last-Event-ID`、Abort/Steer、OAuth 2.1 RFC 9728·8707、A2A v1.0）、`rest_sse.py`、`mcp_server.py`（FastMCP 4.2.8 共享同一实时状态）、`app.py`（单 `lifespan` + `DnsRebindingGuardMiddleware`）、`triggers.py`（Webhook HMAC + 去重、`DurableStreamQueue` + DLQ、`AlwaysOnCronGuard` 默认 `dry_run=True`）。
  - `uv run pytest -v`：50/50 全绿（0.75s，0 告警）；`uv run ruff check src tests`：0 错误；`uv run mypy src`（strict）：47 个源码文件 0 错误。
- **Phase 6 终验通过（2026-12-18）**：
  - 落地 3 层端到端测试夹具（外层 `StateGraph` + 中层全部 6 大核心零件 + 外挂 `MeowRAG` 证据槽 + 可选沙箱 + 零副作用首行 `interrupt()` + Ed25519 双权威回执 + `IdempotencyOutbox` + LIFO `SagaOrchestrator` + Tool Shedding）。
  - 落地反作弊评测飞轮（`evals/flywheel.py`：`pass@k`/`pass^k`、6 维轨迹含 `ToolCallF1`、Verifier 4 零成本探针+`reward_valid`、`DualPerspectiveJudge` A/B 互换+`cohens_kappa`、Semaphore 有界保序评测器、Macro-Eval `suspect_score`、L1–L3 Harness Gap 与 Keep/Revert 棘轮）及 `evals/promptfooconfig.yaml`。
  - 落地生产交付包：`Dockerfile`（UID 10001 + `uv sync --locked`）、`docker-compose.yml`（PG16+Redis8+OPA）、`deploy/nginx.conf`（SSE/MCP 禁缓冲）、`deploy/k8s.yaml`（在途并发 HPA + 零信任 NetworkPolicy）、`deploy/runbooks/incident_response.md` 与 `.github/workflows/ci.yml`（双 Job 安全隔离无头 CI）。
  - **全量终验**：`uv run pytest -v` 全绿，`uv run ruff check src tests` 0 错误，`uv run mypy src`（strict）0 错误，`uv run meowflow info` Exit 0；第 24 章 10 条交付门禁全部绿灯闭环。
