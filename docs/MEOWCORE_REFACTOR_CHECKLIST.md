# MeowCore 修改完善清单（Wave 1 · Layer-0 共用基座收口）

> **执行波次**：Wave 1（**必须最先执行**，完成后再推进 `MeowGate` → `MeowFlow` / `MeowHarness`）  
> **角色定位**：纯 Layer-0 共享 Python 基础库（0 网络跳、0 编排框架、0 业务语料、重依赖严格隔离在 Optional Extras）  
> **对齐基线**：[SHARED_FOUNDATION_CHECKLIST.md](./SHARED_FOUNDATION_CHECKLIST.md)、[ADR-001 边界规范](../MeowCore/docs/ADR-001-meowcore-boundaries.md)、[ARCHITECTURE.md](./ARCHITECTURE.md)

---

## 一、全局向后兼容红线（动手前必守，严禁打断其他 7 个服务与 `MeowConsole`）

- [x] **保护全仓 B-05 Eval-Gate 签名兼容**：`scripts/run_eval_gate.py` 直接调用 `run_four_verifier_probes(oracle_score=..., nop_score=..., variant_score=..., mutant_score=...)`；补充 `shortcut_score` 与 `reward_valid` 时必须采用**可选向后兼容参数**或新增扩展函数，绝不破坏既有参数签名。
- [x] **保护 `MeowConsole`（TS）双端黄金契约**：`MeowCore/contracts/jcs_hmac_golden_vectors.json` 与 `contracts/agui_wire.schema.json` 受跨语言逐字节测试锁定；任何改动必须同步验证 `MeowConsole` 的 `npm run ci`，且**不可删除 `MeowVoice` 依赖的 `degraded_audio_only` 枚举值**。
- [x] **保护核心包轻量化（零 Optional Extra 反向污染）**：新增仅安装核心 4 依赖（不装 `fastapi`/`otel`/`redis`/`ast-policy`/`sandbox-*`）的纯导入冒烟测试，确保 `import meowcore` 零报错。
- [x] **清理旧字面量前先全局检索引用**：清理 `billing.py` / `governance.py` / `crypto.py` 中的残留默认字面量前，先排查全 9 仓 `tests/` 是否依赖旧默认值，必要时做向后兼容过渡（保留 `MeowHub` 兼容键与 `domain_tag` 默认值）。

---

## 二、P0：修复现有缺陷与契约偏差

- [x] **修复 OTel Span 0 时长与补全 GenAI 语义**（`src/meowcore/observability.py`、`src/meowcore/otel_exporter.py`）：
  - 为 `MeowSpanRecord` 增加 `ended_at` 与 `parent_span_id` 字段，修复 `OtlpHttpSpanExporter.build_otlp_payload()` 发出 `endTimeUnixNano == startTimeUnixNano` 0 时长 Span 的缺陷；
  - 增加 OTel GenAI 语义约定辅助（`invoke_agent` / `chat` / `execute_tool` 标准命名与 `gen_ai.*` 属性）；
  - 补充异步后台旁路批量导出队列与显式 `flush()`，不阻塞主链路。
- [x] **统一 Kill Switch 枚举与别名映射**（`src/meowcore/governance.py`、`contracts/agui_wire.schema.json`）：
  - 让 `normalize_kill_switch_level()` 兼容 `"tool_disabled"` 映射至 `StandardKillSwitchLevel.TOOL_SHEDDING`（不再误抛 `ValueError`），同时保留对未知非法级别的 Fail-Closed 拒绝；
  - 对齐 `StandardKillSwitchLevel` 与 `agui_wire.schema.json` 对 `degraded_audio_only` 的一致定义。
- [x] **补全 `NormalizedStopReason`、`usage.iterations` 与快照 ID 守卫**（`src/meowcore/adapters.py`）：
  - 为 `NormalizedStopReason` 增加 `"pause_turn"` 与 `"requires_action"`（不再统一吞进 `"unknown"`）；
  - 提取并汇总响应中的 `usage.iterations` 多段 Token 用量；
  - 增加模型快照 ID 校验器（可选开关/生产默认开启，拒绝 `:latest` / `-latest` 浮动别名）。
- [x] **修复缓存键隐藏工具排序漂移问题**（`src/meowcore/llm_gateway.py`）：
  - `UnifiedModelRouter.build_prompt_cache_key()` 取消对 `frozen_tool_names` 的隐式 `sorted()`，改为按原始定义顺序计算哈希并能暴露顺序变化，守住 KV Cache 顺序锁。
- [x] **修正评测探针与口径偏差**（`src/meowcore/evaluation.py`、`src/meowcore/eval_runner.py`）：
  - 扩展探针支持显式 `shortcut_score`（反删断言/硬编码抄近路）与 `reward_valid`（区分基建/超时失败与模型真实失败，`GoldenEvalRunner` 不再把 `outcome.error` 混算为模型失败）；
  - 明确区分并文档化 OpenAI（`cached / prompt`）与 Anthropic（`cache_read / (input + cache_read)`）的缓存命中率口径。
- [x] **清理残留硬编码示例字面量**（`governance.py`、`crypto.py`、`billing.py`）：
  - 替换 `governance.py` 默认规则中的 `deploy_firmware_prod`、`billing.py` 默认 `user_id`（保留 `crypto.py` `domain_tag` 与 `MeowHub` 定价键向后兼容）。

---

## 三、P1：反向抽沉三仓优质原语，补齐 M1～M9 共用模块

> 原则：优先把 `MeowGate`、`MeowFlow`、`MeowHarness` 中已打磨并通过单测的框架无关原语抽沉归位到 `MeowCore`，避免另起炉灶。

- [x] **M1 预算、计费与死循环熔断**（扩展 `billing.py`、`billing_store.py`，新增 `budget.py`）
- [x] **M2 模型网关容灾与协议卫生**（扩展 `llm_gateway.py`，新增 `resilience.py`）
- [x] **M3 上下文压缩、大输出卸载与 Prompt Cache 监控**（扩展 `compaction.py`，新增 `cache_monitor.py`）
- [x] **M4 安全护栏、FIDES 与 Shell/策略裁决核**（扩展 `security.py`、`governance.py`，新增 `fides.py`、`shell_guard.py`）
- [x] **M5 密码学完整性、幂等与崩溃安全日志**（扩展 `crypto.py`、`tombstone_store.py`，新增 `journal.py`）
- [x] **M6 统一 `Workspace / Sandbox` 协议接口与加固模板**（新增 `sandbox_protocol.py` + Optional Extras）
- [x] **M7 `SKILL.md` 渐进式加载、MCP 隔离池与工具契约**（扩展 `tool_validation.py`、`security.py`，新增 `skills_kit.py`）
- [x] **M8 观测治理、流式协议与发布清单**（扩展 `http_ops.py`、`protocol.py`、`observability.py`、`pyproject.toml`）
- [x] **M9 客观验证器底座与 Harness-Aware 评测框架**（扩展 `evaluation.py`，新增 `verifier_kit.py`）

---

## 四、P2：文档同步与 Wave 1 验收门禁

- [x] 更新 `MeowCore/README.md` 模块总表与 [SHARED_FOUNDATION_CHECKLIST.md](./SHARED_FOUNDATION_CHECKLIST.md) 第五节对照表，使文档与代码 100% 一致。
- [x] 新增覆盖全部 P0/P1 新增模块的单元测试与无 Extras 最小依赖导入测试（`tests/test_wave5_shared_foundation.py`，44/44 全绿）。
- [x] **Wave 1 验收命令（全绿）**：
  ```bash
  python3 scripts/check_domain_purity.py
  (cd MeowCore && uv run ruff check src tests && uv run mypy src && uv run pytest -v)
  make eval-gate
  make verify
  ```
