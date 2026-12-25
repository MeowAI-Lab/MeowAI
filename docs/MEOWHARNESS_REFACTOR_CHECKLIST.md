# MeowHarness 修改完善清单（Wave 4 · 模板 2：极简 `while` 主循环 + 8 大重型自治载具）

> **执行波次**：Wave 4（前置依赖：Wave 1 [MeowCore 修改清单](./MEOWCORE_REFACTOR_CHECKLIST.md) 完成；可与 Wave 3 `MeowFlow` 并行）  
> **角色定位**：Layer-3 高自治开放任务纯 Harness 模板（`:8090`，Coding Agent / 复杂排障运维 / 深度调研 / 数据分析与文档生成）——**零编排框架、极简透明手写 `while` 主循环 + 8 大重型外围载具**  
> **对齐基线**：[TEMPLATE2_DESIGN_CHECKLIST.md](./TEMPLATE2_DESIGN_CHECKLIST.md)、[SHARED_FOUNDATION_CHECKLIST.md](./SHARED_FOUNDATION_CHECKLIST.md)、[MeowHarness/AGENTS.md](../MeowHarness/AGENTS.md)

---

## 一、P0：修复已定位的运行期 Bug、断链与无头 CI 隐患

- [x] **修复 `LiveTurnControl` 未注册导致无法实时打断/转向**（`src/meowharness/surfaces/service.py`）
- [x] **修复 `max_steps` 错位、交替死循环漏检与 `RecoveryState` 断链**（`src/meowharness/core/loop.py`、`src/meowharness/vehicles/resilience/budget_and_gateway.py`）
- [x] **修复无头 CLI 失败仍返回退出码 `0` 缺陷**（`src/meowharness/cli.py`：非零退出码 + `--config-dir` + `--json-sentinel` + `release_bundle`）
- [x] **修复打包依赖错位与未使用 extras**（`MeowHarness/pyproject.toml`、`otel.py` `export_to_otlp()`、`surfaces/app.py` `redis_url`）

---

## 二、P1：主循环瘦身 + 去重委派 `MeowCore` + 消解 `PlanMode` 缓存冲突

- [x] **将 848 行的 `core/loop.py` 瘦身拆解**：拆出 `core/recovery.py`、`core/dispatch.py`、`core/session.py`，主 `while` 循环恢复透明可读。
- [x] **全面删重委派 `MeowCore`**：M1–M9 核心原语统一委派 `meowcore.*`（含 SQLite 持久化 `DualAuthorityReceiptVerifier` 防重放与 `invoke_agent`/`execute_tool` Span + `force_flush()`）。
- [x] **消解 `MeowHarness/AGENTS.md` 铁律 3（PlanMode）与铁律 4（Cache 锁）的内在张力**（`hooks_and_plan.py` `preserve_static_tool_prefix=True` 双档策略 + `MeowHarness/AGENTS.md` 同步说明）。
- [x] **理清模板 1 重叠模块的定位**：`core/daemon.py` 作为可选扩展面，不侵入默认交互/无头主干路径。

---

## 三、P2：把所有桩和半成品打实，补齐 `TEMPLATE2_DESIGN_CHECKLIST.md` 核心载具

- [x] **阶段 1（并发队列与 4 模式 `/rewind`）**：`core/session.py` 实现 `LiveTurnControl(busy_input_mode="interrupt"|"queue")` 与 `FourModeRewindController`（`both` / `conversation_only` / `code_only` / `summarize_from_here`）。
- [x] **阶段 2（完整原生 ACI 原子工具箱 & 真实沙箱）**：`vehicles/workspace/aci_tools.py`（`ReadFile`/`EditFile`/`ApplyPatch`/`Glob`/`Grep`/`ShellExec`/`TodoWrite` + `build_builtin_aci_tools` 挂载至 `MeowHarnessService`）；`InProcessPTCSandbox.run_codeact_snippet`（CodeAct + `additional_authorized_imports`）；`CloudSandboxAdapter` 桥接 `meowcore.sandbox_protocol.SandboxProvider`；沙箱零凭据泄露负向测试；`deploy/k8s.yaml` 收紧 53 端口至 `kube-dns`。
- [x] **阶段 3（6 抽屉装配、磁盘压缩与字节级缓存守护）**：`GSSCContextBuilder`、磁盘 `.task_outputs/` TTL `SpillStore`、独占 `"x"` `.transcripts/*.jsonl` 归档、`<original_question>` 顶拼、防递归摘要、`CacheHealthMonitor.check_prefix_bytes()` 字节级多轮 0 断裂测试。
- [x] **阶段 4（完整 6+4 Hooks 与 `command`/`prompt` 双引擎）**：补全 12 事件（含 `POST_TOOL_USE_FAILURE`/`PERMISSION_REQUEST`/`PRE_COMPACT`/`SUBAGENT_START`/`SUBAGENT_STOP`/`NOTIFICATION`/`SESSION_END`）、`HookEngine.load_from_json()` 双引擎、注入 `HookOutcome.additional_context`、`ShellAstGuard` 硬禁 `git reset --hard`/`git checkout --`/`git clean -f`。
- [x] **阶段 5（Skills L3 & 四文件长程自治脚手架）**：`SkillCatalog` L2 高阶键 + L3 `run_level3_script`/`read_level3_reference`（≤1 跳）+ `SkillActivateTool`；补齐 `GOALS.md`、`PROMPTS.md`、`vehicles/extensibility/scaffolding.py`（`LongHorizonScaffolder` + `run_entropy_doc_gardening_check`）。
- [x] **阶段 6（可运行 Subagent、真 `git worktree` 与轻量工作流）**：`FourPartSubagentBrief` + `SubagentRunner`（`depth=1`、严禁继承 `bypassPermissions`、支持 `background=True`）、真 `git worktree add/remove`、静态断言永不暴露 `check_inbox`、`DynamicWorkflowRunner`（复用 `WorkflowJournal`）与 `DispatcherStateController`。
- [x] **阶段 7（Harbor 隔离验证器 & 完整 Harness-Aware 评测）**：新增 `vehicles/verifier/harbor_runner.py`（`HarborIsolatedVerifier` + `MultiStageStopVerifier` 默认挂载至 `MeowHarnessService`）；升级 `evals/promptfooconfig.yaml`；补齐 `compute_trajectory_metrics` 与 `LessonPatternInstinctPromoter`。

---

## 四、Wave 4 验收门禁

- [x] **强制门禁与专项回归全绿**：`tests/unit/test_wave5_p2_vehicles.py` + `test_default_boot_smoke.py` + `test_http_security_negative.py` + `check_domain_purity.py` 全部通过（51/51 tests）。
- [x] **验收命令（全绿，`SUITE_harness_PASSED_5_OF_5_REPOS_100PCT_CI`）**：
  ```bash
  (cd MeowHarness && uv run ruff check src tests && uv run mypy src && uv run pytest -v && uv run meowharness info)
  make verify-harness
  make verify
  ```
