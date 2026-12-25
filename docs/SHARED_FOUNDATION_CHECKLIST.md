# 模板 1 & 模板 2 共用基座模块化设计清单

> **设计目标**：将 [模板 1（编排框架 + 可插拔 Harness 零件）](./TEMPLATE1_DESIGN_CHECKLIST.md) 与 [模板 2（纯 Harness 模板）](./TEMPLATE2_DESIGN_CHECKLIST.md) 中**领域无关、框架无关的横切工程能力**沉淀为统一 Layer-0 共用基座（对齐仓库现有 `MeowCore` 及 [ADR-001 边界规范](../MeowCore/docs/ADR-001-meowcore-boundaries.md)），彻底消除跨模板复制粘贴漂移，同时严防把两个模板合并成耦合臃肿的“上帝运行时”。

---

## 一、总览：三层模块归属切分原则

把两个模板拆解为模块化组件时，必须先划清**三类归属边界**——不是长得像的就往基座里塞，而是遵循 **“纯原语与协议进基座、运行时适配层各写薄壳、执行引擎永久隔离”**：

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  模板 1 专属层（MeowFlow）              │  模板 2 专属层（MeowHarness）        │
│  • LangGraph StateGraph / Checkpointer │  • 极简手写 while 主循环 + Recovery  │
│  • 独立审批门节点 (interrupt + TOCTOU)  │  • 6+4 Hooks 注册表 + PlanMode 锁   │
│  • Temporal / DBOS / Saga 逆序补偿     │  • ACI 原生探索工具 + /rewind 回退   │
│  • AgentMiddleware 7 槽洋葱适配薄壳     │  • 四文件脚手架 + Subagent/Worktree  │
│  • 企业 Workflow API / Streams / DLQ   │  • Stop 强制验收闸门 + 无头 CI 批跑  │
└─────────────────────────┬──────────────┴──────────────┬──────────────────────┘
                          │ 单向依赖（零兄弟互引）        │ 单向依赖（零兄弟互引）
                          ▼                             ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                 共用基座层（Layer 0 Foundation / MeowCore）                    │
│     零框架依赖（严禁 import langchain/langgraph）· 零网络跳 · Optional Extras   │
│                                                                              │
│  [M1] 精准预算与死循环熔断    [M2] 模型网关适配与容灾卫生  [M3] 压缩卸载与缓存监控│
│  [M4] 安全护栏与策略裁决核    [M5] 密码学验签与幂等防重    [M6] 统一沙箱接口协议  │
│  [M7] SKILL.md 与工具契约     [M8] OTel观测与运维KillSwitch[M9] 评测与探针底座   │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 二、必须下沉至共用基座的 9 大共用模块清单（Tier A）

以下 9 个模块在两个模板中高度重合、规则严苛且极易因复制粘贴出现隐蔽安全/计费漂移，**全部应作为独立子模块沉淀进共用基座**。

### M1. 精准预算、计费与防死循环熔断模块（`budget` / `finops`）
- [ ] **精确美元账本（`Fraction`）**：基于 `fractions.Fraction` 核算成本，严守 **`output_tokens` 已含 `reasoning_tokens` 绝不重复累加**，支持 `usage.iterations` 多段累加与 `SERVER` 单侧计账（防双倍统计）。
- [ ] **事前预扣与 Fail-Closed 锁死**：调用前按最坏单价 + `max_output_tokens` 执行 `reserve()`；遇超时或异常中断立即 `block()` 永久锁死且不退预扣；硬约束底层模型客户端 `max_retries=0`。
- [ ] **四维运行期硬预算容器**：统一封装与单轮 API `max_tokens`/`timeout` 解耦的 4 项引擎级上限——`max_steps`、`max_total_tokens`、`max_cost_usd`、`max_wall_seconds`。
- [ ] **通用 `LOOP_DETECTED` 熔断器**：维护规范化 `(tool_name, args_hash)` 的 `failed_calls` 集合与连续报错计数，达阈值即返回硬熔断信号。
- **复用映射**：模板 1 挂在 Middleware 插槽 2；模板 2 在 `while` 主循环每轮入口直接调用。

### M2. 统一模型网关适配、分级路由与协议容灾卫生模块（`llm_gateway` / `resilience`）
- [ ] **模型网关统一适配**：支持 Virtual Key、精确模型快照 ID 校验（禁用 `latest`）、`scripted`（本地 Mock）/ `openai_compat`（真实网关）无缝切换，以及强制 `max_retries=0`。
- [ ] **分级路由与双向 Fallback 策略核**：封装廉价/旗舰/System-1 路由决策接口，以及覆盖 `429`（指数退避+抖动）、`529`/5xx（连续失败切备模）与 `stop_reason="refusal"`（安全误报拒答切换）的统一容灾判定器。
- [ ] **跨模型协议卫生器（Protocol Hygiene）**：归一化不同厂商的 6 类 `stop_reason`；切换 Fallback 模型时自动剥离前模型专属 `thinking`/reasoning signature 块与未闭合 `tool_use` 块；校验 `tool_use_id` 1-to-1 配对完整性。
- **复用映射**：模板 1 挂在 Middleware 插槽 5；模板 2 接入 `RecoveryState` 与主循环调用层。

### M3. 上下文压缩、大输出卸载与 Prompt Cache 监控模块（`context` / `compaction`）
- [ ] **真实水位计算器**：统一按 `input_tokens + cache_read_input_tokens`（叠加 `usage.iterations`）计算真实上下文水位，杜绝漏算缓存读入引发骤爆。
- [ ] **大输出 Offloading 落盘器**：超阈值工具输出（如 >30K 字符 / >2K 行 / >50KB）自动写入 `.task_outputs/`（带定期 TTL 回收），返回头尾预览 + 文件路径指针。
- [ ] **四步确定性优先压缩算法核**：
  1. 迟滞区间（Hysteresis，如 50→30）分段裁切 + 独占 `"x"` 模式 `.transcripts/*.jsonl` 归档，**硬保证绝不劈开 `tool_use`/`tool_result` 配对**；
  2. 锯齿形（Sawtooth）分批清理旧只读工具结果（保护本轮未读结果 + `KEEP_RECENT_RESULTS`）；
  3. 头尾不动中段摘要协议：确定性顶部硬拼 `<original_question>` + 摘要只读防递归二次摘要 + 客户端 `truncate_to_last_compaction()` 防 32MB `413`；
  4. 非压缩区标记：显式隔离 L1 安全红线，确保任何压缩路径永不裁掉安全规则。
- [ ] **Prompt Cache 稳定性监控器（`PrefixDiffWatcher`）**：计算每轮缓存命中率；支持静态工具数组排序锁校验与**连续两轮序列化前缀字节 Diff 巡检**，第一时间捕获缓存击穿回归。
- **复用映射**：模板 1 挂在 Middleware 插槽 4；模板 2 嵌入主循环每轮请求前与 `reactive_compact` 急救分支。

### M4. 安全护栏、PII 脱敏、路径/命令与声明式策略裁决核（`security` / `policy_core`）
- [ ] **全表面 Fail-Closed PII 脱敏与编码防护**：覆盖输入、工具返回值、输出、流式 8-Encoding 脱敏与审批视图角色掩码；集成隐形 Unicode 剥离、SSRF / IMDSv6 阻断与 `<untrusted_data>` 定界封装。
- [ ] **统一路径防穿越校验器**：强制以 `Path(target).resolve().is_relative_to(root.resolve())` 校验所有工作区读写路径，堵死兄弟目录前缀（`../workspace-private`）与符号链接逃逸。
- [ ] **声明式权限策略引擎（`ALLOW / DENY / REQUIRE_APPROVAL`）**：基于 OPA / YAML / Starlark 执行无状态权限裁决；统一维护 **`tools` 静态全集 vs `allowed_tools` 动态免批白名单**模型；支持 L0～L3 信任阶梯与致命三要素静态检测。
- [ ] **Shell 命令安全分析器（Optional Extra）**：基于 `tree-sitter` AST 拆解复合 Shell（`&&` / `;` / `|` / `$()` / `bash -lc`）并规避 `Bash(ls*)` 空格前缀陷阱；内置破坏性命令黑名单（`rm -rf /`、`git reset --hard`、`git checkout --`）。
- **复用映射**：模板 1 挂在 Middleware 插槽 3 & 6；模板 2 挂在 `UserPromptSubmit` / `PreToolUse` / `PostToolUse` Hooks。

### M5. 密码学完整性、双权威审批验签与幂等防重模块（`crypto` / `idempotency`）
- [ ] **RFC 8785 UTF-16 JCS 规范化与载荷指纹**：生成跨语言逐字节一致的 `payload_hash`，用于审批单防篡改与恢复期 TOCTOU 版本漂移校验。
- [ ] **双权威审批回执与验签**：HMAC-SHA256 UI Challenge + Ed25519 双权威签名与带外固定公钥表 `PinnedKeyRegistry`（绝不从待验载荷读取公钥）。
- [ ] **幂等键规范与防重放墓碑存储**：提供确定性 `idempotency_key` 生成规范及 `TombstoneStore` 抽象接口（防 Webhook 回调、重试与审批恢复双扣）。
- **复用映射**：模板 1 用于独立审批门节点与写事务幂等；模板 2 用于高危动作人工确认回执与外部副作用审计。

### M6. 统一 `Workspace / Sandbox` 协议接口与加固模板（`sandbox_protocol`）
- [ ] **标准化四原语抽象接口（OpenEnv / `SandboxProvider` Protocol）**：定义框架无关的 `reset()`、`read_file()`、`write_file()`、`apply_patch()`、`exec(cmd, timeout, workdir)`、`export_artifact()`、`close()` 契约。
- [ ] **“Sandbox as a Tool” 零密钥安全规范与上下文管理器**：封装强制 `try...finally` 必毁包装器、POSIX `start_new_session=True` + `os.killpg` 进程组回收器、以及容器最小权限参数生成器（`--network none --cap-drop all --security-opt no-new-privileges --pids-limit 64 --read-only`）。
- [ ] **按需装卸的 Provider 插件（Optional Extras）**：Local OS（Seatbelt / Bubblewrap）、Docker、gVisor、E2B、Modal、Daytona 各自作为可选子包实现统一 Protocol——模板 1 若只调业务 API 可零安装此依赖，需要 PTC/解析不可信文件时即插即用；模板 2 默认挂载。

### M7. `SKILL.md` 渐进式加载与工具契约标准模块（`skills_kit` / `tool_contract`）
- [ ] **标准 `SKILL.md` 解析、校验与三层披露引擎**：
  - L1：解析 YAML frontmatter，强制校验 `USE FOR:` 与 `DO NOT USE FOR:` 字段防 Description 劫持；
  - L2：按需加载正文与标准元字段（`allowed-tools`、`model`、`context: fork`、`disable-model-invocation`）；
  - L3：`scripts/` 确定性零上下文执行封装 + `references/` 最大 1 跳深度校验。
- [ ] **统一工具结果与自愈错误信封（`ToolResultEnvelope`）**：统一定义 `ok` / `content` / `error_code` / `retryable` / `fix_hint` / `artifact_path`，附带 `ToolRugPullGuard` 防 MCP 工具定义篡改，以及不轻信远端 `readOnlyHint` 的校验钩子。
- **复用映射**：模板 1 复用业务 SOP Skills 与 `@tool` 错误格式化；模板 2 驱动全量渐进式 Skill 生态与原生工具回报。

### M8. 全链路可观测性、服务运维治理与 Kill Switch 模块（`observability` / `ops_governance`）
- [ ] **OTel GenAI 追踪与隐私导出**：按语义约定生成 `invoke_agent` / `chat` / `execute_tool` Span，异步 OTLP 旁路导出，默认 `metadata_only` 隐私模式；规范流式 `UNSET` 不误报，聚焦 `ERROR` 与 `max_tokens` 告警。
- [ ] **统一服务安全基线（纯 ASGI）**：Fail-Closed 环境配置（`MeowBaseSettings`）、`DnsRebindingGuardMiddleware`、Pre-Auth IP 限流、`MCPBearerAuthMiddleware` + `ContextVar`、标准化 `/healthz` / `/readyz` / Fail-Closed `/metrics`。
- [ ] **统一秒级热降级 Kill Switch**：`StandardKillSwitchLevel`（`NORMAL` / `READ_ONLY` / `TOOL_DISABLED` / `GLOBAL_KILL`）与 Fail-Closed 解析器，无需发版即可将两类模板一键切为全只读或熔断。
- [ ] **流式 SSE / AG-UI 协议帧与不可变发布清单**：统一封装 SSE 帧格式（附反代 `X-Accel-Buffering: no` 与 15–20s 心跳帧）及 `ReleaseBundle` 元数据快照（绑定代码、Prompt、Skill、策略与精确模型 ID）。

### M9. 客观验证器底座与 Harness-Aware 评测框架（`evals_kit` / `verifier_core`）
- [ ] **确定性本地 Mock LLM 与故障注入器**：零 API 成本回放多轮工具轨迹，可精确模拟 `429`、`529`、`max_tokens` 截断、`refusal`、工具异常与 TOCTOU 并发冲突。
- [ ] **评测数学指标库**：精确实现 `pass@k`、`pass^k`（生产连续稳定性）、6 项轨迹指标以及 **`reward_valid`**（将基建故障与模型能力分严格剥离）。
- [ ] **Verifier 反向质检四探针基座**：提供标准接口自动化校验任意 Verifier 是否通过 **`oracle`（真解必过）、`nop`（空改动必挂）、`mutant`（注错必拦）、`shortcut`（抄近路必抓）**。
- [ ] **防作弊执行与结构化报错工具**：封装“Linter 报错即 Prompt”统一模板（`[VIOLATION] + [FIX] + [DOC]`）、降权隔离执行工具（`nobody` + `python -I` + 报告缺失一律判失败）以及 Headless CI 哨兵边界 JSON 校验器。

---

## 三、接口共用、实现分离的“薄适配层”清单（Tier B）

以下 5 类能力**核心判定逻辑已在基座中统一**，但在两个模板中的**挂接形态本质不同**——务必在各自模板内保持薄适配层，**严禁强行抽象成一套“既像 LangChain Middleware 又像 CLI Hook”的缝合怪**：

| 能力领域 | 共用基座提供（纯核 / Protocol） | 模板 1 薄适配层（`MeowFlow`） | 模板 2 薄适配层（`MeowHarness`） |
|---|---|---|---|
| **运行时拦截挂载** | 预算/PII/压缩/路由/OPA 纯判定类 | `AgentMiddleware` 7 槽洋葱栈（严保顺序，不吞 `GraphInterrupt`） | 6+4 生命周期 **Hooks 注册表**（`command` 脚本 + `prompt` 轻模型 + `exit 0/2`） |
| **工具箱实现** | 工具信封、路径锁、AST 校验、Sandbox 协议 | 面向业务意图的受控领域工具（查单/风控/审批，包一层 `domain/`） | 通用探索/编码 ACI 原子工具（`Read`/`Edit`/`ApplyPatch`/`rg`/`Shell`/`TodoWrite`/CodeAct） |
| **人工审批与写锁** | JCS 指纹、HMAC/Ed25519 验签、审批载荷 | 独立纯审批门节点（首行 `interrupt()` + TOCTOU 校验 + 超 SLA 取消） | 4 种权限模式 + **`PlanMode` 物理写锁**（只读探索 → 方案批准 → 解锁写） |
| **验收门禁挂载** | 报错格式化、四探针底座、防作弊规范 | `response_format` Pydantic 强校验 + 下游确定性业务 Verifier 节点 | **`Stop` Hook 强制验收闸门** + `/goal` 独立无工具判断器 + 双逃生出口 |
| **状态持久化契约** | `RunMetadata` / `EventEnvelope` / 幂等键 | LangGraph `PostgresSaver` + `PostgresStore` + Temporal/DBOS + Saga | 本地 JSONL 转录归档 + `/rewind` 四模式草稿快照 + Git Commit 基线 |

---

## 四、严禁放进共用基座的各模板独占模块（Tier C · 反单体红线）

> 遵循 [ADR-001](../MeowCore/docs/ADR-001-meowcore-boundaries.md)：以下模块永久留在各自模板仓库内，**绝不合并进共用基座**，确保任一模板都能独立拷贝部署、零冗余耦合。

### 仅属模板 1（`MeowFlow`）独占
- [ ] **LangGraph 编排与图拓扑引擎**：`StateGraph`、`State`/Reducer/`Overwrite`、`Runtime[ContextT]`、`Send()` 动态扇出、`Subgraph` 映射、`RetryPolicy`/`CachePolicy`/`TimeoutPolicy`。
- [ ] **长程事务与企业持久化引擎**：`PostgresSaver`/`PostgresStore`、`interrupt()` 恢复状态机、Temporal Activity / DBOS Step 适配、跨系统 LIFO 逆序幂等 **Saga 补偿**。
- [ ] **企业异步事件与混合服务网关**：Workflow API / 原子组件 API 分级暴露、Double Texting 策略、Webhook 回调、Redis Streams / Kafka + DLQ、Always-On 双门控定时巡检。
- [ ] **垂直业务领域层（`domain/`）与企业本体（Ontology）**。

### 仅属模板 2（`MeowHarness`）独占
- [ ] **极简手写 `while` 主循环与 `RecoveryState` 微观恢复机**：`has_tool_use(blocks)` 驱动、`max_tokens` 二阶恢复、`tool_choice="none"` 优雅收尾、`busy_input_mode` 输入队列。
- [ ] **长程研发与自治脚手架**：`AGENTS.md`/`PLANS.md`/`GOALS.md`/`PROMPTS.md` 四文件引导、Initializer → Execution 双阶段接力、5–15 秒冒烟开机仪式、持续熵管理（GC / `Doc-gardening`）。
- [ ] **隔离 Subagent 与并发写协作引擎**：`depth=1` 空白子代理派生、`disallowedTools` 裁剪、宿主专管 `git worktree` 并发写隔离（Fail-Closed）、Dynamic Workflows（`WorkflowJournal`）与 `Dispatcher` 控制面。
- [ ] **本地草稿回退与研发流水线**：`/rewind` 四模式回退器、无头 CI 双 Job 补丁流、多厂商盲审 Diff 流水线。

---

## 五、与仓库现有 `MeowCore` 的现状对齐与增量落盘清单

结合仓库当前 `MeowCore/src/meowcore/` 已有实现，无需另起炉灶，直接以 **`MeowCore` 作为唯一 Layer-0 共用基座**，按“复用已有 + 补齐缺口”分步建设：

| 基座模块 | 现有 `MeowCore` 已有文件 | 已具备核心能力 | 建议补齐的共用增量能力 |
|---|---|---|---|
| **M1 预算熔断** | `billing.py`、`billing_store.py`、`budget.py` | Exact `Fraction` 计费、`SERVER`-only、`reasoning <= output`、`RunBudgetController`（四维硬顶 + 90% Wrap-Up）、`LoopDetector`（含 `A-B-A-B` 交替循环）、`SqliteTeamFinOpsStore` 两阶段持久化 `reserve/commit/lock` | ✅ 已落地并接入 `MeowGate`/`MeowFlow`/`MeowHarness` |
| **M2 模型网关** | `adapters.py`、`llm_gateway.py`、`resilience.py` | 统一 OpenAI-Compat、`max_retries=0`、`NormalizedStopReason` 六态 + `usage.iterations`、快照 ID 校验、`UnifiedModelRouter`（保工具原始顺序）、`ThreeStateCircuitBreaker`、`clean_options_for_fallback`、未闭合 `tool_use` 清理与 `REFUSAL` 双向 Fallback | ✅ 已落地并接入三仓 |
| **M3 压缩缓存** | `compaction.py`、`cache_monitor.py` | `ArtifactOffloader`（磁盘 `.task_outputs/` + TTL 回收）、`PromptCachePolicyManager`（逐轮字节 Diff `PrefixDiffWatcher`）、`ExactContentHashCache`、`RequestCoalescer`、四步压缩与 `truncate_to_last_compaction()` | ✅ 已落地并接入三仓 |
| **M4 安全策略** | `security.py`、`fides.py`、`shell_guard.py`、`governance.py` | SSRF/IMDSv6、8-Encoding 流式脱敏、EXIF/PDF/DICOM 剥离、Markdown 外链拦截、`FidesTaintLattice`、`ShellAstGuard`（复合命令拆解 + 禁 `git reset --hard`/`git checkout --`/`git clean -f` + `[ast-policy]` 探测）、`FiveTierOpaPolicyEngine` 声明式规则 + `TrustLadderTier` | ✅ 已落地并接入三仓 |
| **M5 密码幂等** | `crypto.py`、`tombstone_store.py`、`journal.py` | RFC 8785 JCS、HMAC Challenge、Ed25519 双权威、`PinnedKeyRegistry`、SQLite 持久化防重放墓碑、`WorkflowJournal`（`O_CREAT|O_EXCL` + `flock` + `fsync` + 抗尾行撕裂 JSONL） | ✅ 已落地并接入三仓 |
| **M6 沙箱协议** | `sandbox_protocol.py` | 纯接口 `SandboxProvider`（OpenEnv 四原语 + `read_file`/`write_file`/`apply_patch`/`exec`/`export_artifact`/`close`）、`ManagedSandboxSession` `try...finally` 必毁、POSIX `os.killpg` 进程组回收、`MANDATORY_DOCKER_HARDENING_FLAGS` | ✅ 已落地并桥接 `MeowFlow`/`MeowHarness` |
| **M7 技能契约** | `skills_kit.py`、`tool_validation.py`、`security.py` | `SKILL.md` L1/L2/L3 解析（YAML Alias-Bomb 防护、`USE FOR:`/`DO NOT USE FOR:`、L2 高阶键、L3 `scripts/` 零上下文执行与 `references/` ≤1 跳）、`JsonSchemaTransformer`、`lint_strict_schema`、`validate_field_ordering`、`ToolRugPullGuard` | ✅ 已落地并接入三仓 |
| **M8 观测治理** | `observability.py`、`otel_exporter.py`、`governance.py`、`http_ops.py`、`config_base.py`、`protocol.py`、`schema_version.py` | 真时长 OTel Span + GenAI 语义 + 异步 OTLP/HTTP 批量导出、`TailBasedSampler`、`sanitize_metric_label`、W3C `traceparent`、`compute_unit_economics`、`StreamingBodyLimitMiddleware`、SSE 心跳与 `X-Accel-Buffering: no`、`ReleaseBundle`、`StandardKillSwitchController` | ✅ 已落地并由 `check_domain_purity.py` 锁死防回流 |
| **M9 评测探针** | `evaluation.py`、`eval_runner.py`、`verifier_kit.py` | `pass@k` / `pass^k` / `cohens_kappa`、黄金集 Runner（`reward_valid` 口径分离）、Verifier 四探针（`oracle`/`nop`/`variant`/`mutant`/`shortcut`）、`run_isolated_python_verifier`（`python -I` + `nobody` + 缺失报告判失败）、`compute_trajectory_metrics`、`bradley_terry_rankings`、`TemperatureScaler` | ✅ 已落地并全仓通过 `make eval-gate` |

---

## 六、基座建设的 4 条不可逾越红线（CI 自动门禁）

- [x] **零编排框架依赖**：共用基座 `pyproject.toml` 核心依赖中**严禁出现 `langchain`、`langgraph`、`crewai` 等编排框架**，已接入 `scripts/check_domain_purity.py` 自动拦截，确保模板 2 保持极致轻量与透明。
- [x] **零重依赖传染（Optional Extras 隔离）**：`fastapi`、`opentelemetry-*`、`redis`、`tree-sitter` 全部隔离在 `[project.optional-dependencies]`，核心依赖仅 4 项纯基础库。
- [x] **零业务语料污染**：延续 `scripts/check_domain_purity.py` 门禁，基座内只存纯工程原语与通用契约，严禁混入任何具体垂直行业字段或业务规则。
- [x] **严格单向依赖**：`MeowFlow`（模板 1）与 `MeowHarness`（模板 2）仅允许单向 `import meowcore`，彼此永不互相导入，且禁止在子仓重复拷贝 `MeowCore` 中间件，确保任一模板都可随时独立拷贝抽出交付。
