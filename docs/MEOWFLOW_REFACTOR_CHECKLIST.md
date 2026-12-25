# MeowFlow 修改完善清单（Wave 3 · 模板 1：`LangGraph` 外层 + 轻量 `create_agent` 中层）

> **执行波次**：Wave 3（前置依赖：Wave 1 [MeowCore 修改清单](./MEOWCORE_REFACTOR_CHECKLIST.md) 完成；可与 Wave 4 `MeowHarness` 并行）  
> **角色定位**：Layer-3 企业确定性编排服务模板（`:8010`）——**宏观流程写死（强状态图 + 持久化/审批/Saga），局部能力插拔（≤5 步受控自主节点 + 7 槽洋葱栈）**  
> **对齐基线**：[TEMPLATE1_DESIGN_CHECKLIST.md](./TEMPLATE1_DESIGN_CHECKLIST.md)、[SHARED_FOUNDATION_CHECKLIST.md](./SHARED_FOUNDATION_CHECKLIST.md)

---

## 一、动手前必做的架构路线拍板（二选一，先定再改）

当前 `MeowFlow` 实际上**零依赖 LangGraph/LangChain**，而是 100% 手写了 Pregel `StateGraph` 与 `CapabilityBus`。开工前需先拍板外层路线：

- [ ] **选项 A（未选用：第三方 LangGraph + LangChain v1）**：已拍板采用下方 **选项 B**。
- [x] **选项 B（已选定并落地：零第三方编排框架纯自研生产级）**：
  - 保留自研 `graph/engine.py` 与 `harness/bus.py`，并按下方 **P2 外层内核增强清单** 补齐真实 PG16 持久化（`PsycopgDbosStore` + `PostgresVectorStore`）、节点策略、`RuntimeContext[ContextT]`、`defer=True` 汇聚节点与 `CompiledGraph.bind_temporal_bridge()`。

*(以下 P0 缺陷修复、P1 去重减脂与 P2 业务接线清单在两个选项下均适用。)*

---

## 二、P0：修复已定位的生产级 Bug、断链与打包隐患

- [x] **修复 `PsycopgDbosStore` PG16 `ON CONFLICT` 必崩 Bug**（`src/meowflow/graph/durable/dbos_pg.py`）
- [x] **修复 `CapabilityBus` 误吞 `InterruptSignal` 漏洞**（`src/meowflow/harness/bus.py`）
- [x] **锁死 7 槽洋葱栈严格顺序与修复 OTel 0 费用记账**（`src/meowflow/harness/bus.py`、`src/meowflow/harness/capabilities/observability.py`、`budget_and_loop.py`、`verifier_gate.py`）
- [x] **修复 `ResilienceAndGatewayCapability` 两处逻辑断链**（`src/meowflow/harness/capabilities/gateway_resilience.py`）
- [x] **修复打包依赖错位与未接入 extras**（`MeowFlow/pyproject.toml`、`observability.py`、`transports/app.py`、`durable/stream_queue.py`）

---

## 三、P1：去重委派 `MeowCore` + 中层减脂（划清与 `MeowHarness` 的边界）

- [x] **6+1 大核心 Capability 全面瘦身为 `MeowCore` 薄壳**（M1–M9 全部委派 `meowcore.*`）
- [x] **给模板 1 做清晰减脂**：`workspace/backends.py` 桥接 `meowcore.sandbox_protocol.SandboxProvider`（`CloudSandboxBackendAdapter` + `export_artifact`），保留既有公共 API 零破坏兼容。

---

## 四、P2：补齐 `TEMPLATE1_DESIGN_CHECKLIST.md` 关键缺口并接通默认服务

- [x] **阶段 1（契约完善）**：补齐 `OptimisticVersionedRecord` + `check_optimistic_version()`（冲突返回 `CONFLICT` 重读提示）。
- [x] **阶段 2（外层图引擎与真持久化 · 选项 B）**：`StateGraph` 补 `RuntimeContext[ContextT]`、`NodeContext.heartbeat()`、`defer=True`、`CompiledGraph.bind_temporal_bridge()`；`PsycopgDbosStore` 实现完整 `DurableExecutionBackend` + `PostgresVectorStore`（服务端 JWT 强注租户隔离）。
- [x] **阶段 3（默认服务装配 + 插槽 6/7 补完）**：默认服务装配完整 7 槽 `CapabilityBus`；`OpaHttpPolicyAdapter` 补真 `httpx.AsyncClient`；新增 Slot 7 `StructuredVerifierCapability`（Pydantic `response_format` + 确定性 `read_after_write_verifier` + 有界打回裁旧草稿）。
- [x] **阶段 4（底层可选沙箱补全）**：`SandboxRuntimeProtocol.export_artifact()` + `CloudSandboxBackendAdapter`（桥接 `meowcore.sandbox_protocol.SandboxProvider`）。
- [x] **阶段 5（混合 API、真流式与异步事件源）**：`/api/workflows/{workflow_name}/runs`、`double_texting`、实时 pub-sub SSE（`stream_mode` + 心跳帧 + `X-Accel-Buffering: no`）、`/v1/triggers/webhook`、`/v1/triggers/cron`、`evaluate_sla_timers()` T+24h 自动取消、`DurableStreamQueue` 真 Redis Streams（`XADD`/`XGROUP`/`XREADGROUP`/`XACK`/`XAUTOCLAIM` + DLQ）。
- [x] **阶段 6～7（红队评测、LLMOps 与 4 项故障演练）**：升级 `evals/promptfooconfig.yaml`；`tests/unit/test_wave5_p2_and_fault_drills.py` 覆盖全部 4 项故障演练；接入 `ReleaseBundle`、粘性金丝雀 `is_sticky_canary_tenant()` 与只读影子流 `run_readonly_shadow_workflow()`。
- [x] **Wave 3 验收命令（全绿，`SUITE_sop_PASSED_6_OF_6_REPOS_100PCT_CI`，86/86 tests）**：
  ```bash
  (cd MeowFlow && uv run ruff check src tests && uv run mypy src && uv run pytest -v && uv run meowflow info)
  make verify-sop
  ```
