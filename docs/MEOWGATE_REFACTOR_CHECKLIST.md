# MeowGate 修改完善清单（Wave 2 · System-1 无循环网关 + `Runnable` + Batch + Sidecar）

> **执行波次**：Wave 2（前置依赖：Wave 1 [MeowCore 修改清单](./MEOWCORE_REFACTOR_CHECKLIST.md) 完成）  
> **角色定位**：Layer-3 无循环 **System-1 决策/抽取/50% 折扣批处理引擎 + 三大独立 Sidecar（Pre-Router / Blind Gatekeeper / Calibrated Cheap Judge）**（`:8095`）  
> **对齐基线**：[SHARED_FOUNDATION_CHECKLIST.md](./SHARED_FOUNDATION_CHECKLIST.md)、[MeowGate/AGENTS.md](../MeowGate/AGENTS.md) 20 条工程红线

---

## 一、保护 `MeowGate` 不可退化的 4 大专属护城河（去重时绝不削弱）

重构瘦身期间，必须完整保留并持续加强 `MeowGate` 区别于模板 1/2 的独有优势：
1. **真 System-1 非生成决策原语**（`engines/structured/system1_primitives.py`）：单次前向 First-Token `logprobs` Verbalizer、`NOUL` 概率布尔、`TemperatureScaler` + Top-2 冲突门禁（`margin < 0.15`）。
2. **7 级跨服务前置流量漏斗 + 0-LLM 抽取合规**（`engines/routing/`、`engines/extraction/`）：挡掉 60%–70% 不该进 Agent Loop 的请求 + `Decimal` 发票对账 + `\$0` 历史合规重审。
3. **双轨高吞吐批处理引擎**（`engines/batch/`）：OpenAI/Anthropic/Gemini 50% 折扣离线云 Batch 真实 HTTP 适配器 + TOON 微合批与毒丸二分拆包。
4. **独立信任边界 Sidecar**（`engines/sidecar/`）：不看不可信工具输出的 `BlindToolOutputGatekeeper` + 128-bit Nonce 抗注入去偏 `CalibratedCheapJudge` + `ExplorationCrystallizer`（探索固化），以及 `AGENTS.md` 全部 20 条红线（禁止 `if obj:` 吞 Falsy、`allow_nan=False`、MCP Stdio 零 `stdout` 污染等）。

---

## 二、P0：修复配置、契约与死依赖卫生问题

- [x] **清理浮动模型别名**（`src/meowgate/engines/gateway/budget_and_resilience.py`）：将 `DEFAULT_PRICE_CARDS` 中的 `claude-3-5-haiku-latest`、`claude-3-5-sonnet-latest` 全部替换为锁定精确快照 ID，并接入 `MeowCore` 的快照 ID 校验拦截 `:latest`/`-latest`。
- [x] **处置声明但未使用的可选依赖**（`MeowGate/pyproject.toml`）：
  - `[observability]`（`opentelemetry-*`）：真正接入 `meowcore.otel_exporter` 实现 OTLP/HTTP Span 导出（`export_to_otlp()`）；
  - `[server]` 中的 `redis`：接入 `meowcore.http_ops.install_standard_http_governance(..., redis_url=...)` 作为可选分布式限流后端。
- [x] **统一 Ops 路由与 Kill Switch 控制器**（`src/meowgate/surfaces/rest_and_a2a.py`、`src/meowgate/surfaces/sidecar_sdk.py`）：将 `ThreeTierKillSwitch` 改建于 `meowcore.governance.StandardKillSwitchController` 之上（仅保留 `shed_lanes` 车道卸载扩展），对齐 `/healthz`/`/readyz`/`/v1/admin/kill-switch` 标准路由。

---

## 三、P1：大规模去重瘦身 — 删本地副本，委派 `MeowCore`

- [x] **M1 预算与限流委派**（`engines/gateway/budget_and_resilience.py`、`domain/models.py`）
- [x] **M2 网关容灾与协议卫生委派**（`engines/gateway/budget_and_resilience.py`、`domain/models.py`）
- [x] **M3 缓存与防击穿委派**（`engines/gateway/caching.py`）
- [x] **M4 安全、PII 与元数据脱敏委派**（`engines/sidecar/gatekeeper.py`、`engines/extraction/document_and_vision.py`、`domain/errors.py`）
- [x] **M5 日志与语义键统一**（`engines/batch/batch_engine.py` 切至 `meowcore.journal.WorkflowJournal` + `resolve_contained_path`）
- [x] **M7 结构化 Schema 与修复委派**（`engines/structured/schema_and_repair.py` 委派 `meowcore.tool_validation`）
- [x] **M8 观测与流式防护委派**（`observability/telemetry.py`、`surfaces/app.py` 委派 `meowcore.observability` + `meowcore.protocol.StreamingBodyLimitMiddleware`）
- [x] **M9 评测数学、探针与 CJK 分词委派**（`engines/sidecar/cheap_judge.py`、`engines/routing/router_and_pipelines.py` 委派 `meowcore.evaluation` + `meowcore.verifier_kit` + `meowcore.text_search`）

---

## 四、P2：补齐生产能力、跨服务 Sidecar 联调与部署核查

- [x] **补齐 `reward_valid` 与红队门禁**（`engines/sidecar/cheap_judge.py`、`evals/promptfooconfig.yaml`）：
  - `CalibratedCheapJudge.judge()` 接入 `reward_valid` + `fail_soft_on_judge_error` 区分裁判异常与候选不合格；
  - 扩充 `evals/promptfooconfig.yaml` 红队评测用例（无 `.jsonl` 数据集触犯纯度门禁）。
- [x] **接入不可变 `ReleaseBundle` 清单**（`surfaces/sidecar_sdk.py`、`surfaces/rest_and_a2a.py`、`cli.py`）：`/healthz`、`/v1/health` 与 `meowgate info` 均已暴露 `release_bundle`。
- [x] **补齐三大 Sidecar 跨服务契约测试**（`tests/integration/test_wave5_sidecar_contracts.py`）：覆盖 `/v1/route`、`/v1/guard/action`、`/v1/judge`、W3C `traceparent` 透传、OTLP 导出与零 Token Passthrough。
- [x] **部署基建与强制门禁同步核查**：保留并全绿通过 `test_default_boot_smoke.py`、`test_http_security_negative.py` 及单仓隔离检查。
- [x] **Wave 2 验收命令（全绿，`SUITE_gate_PASSED_3_OF_3_REPOS_100PCT_CI`）**：
  ```bash
  (cd MeowGate && uv run ruff check src tests && uv run mypy src && uv run pytest -v && uv run meowgate info)
  make verify-gate
  ```
