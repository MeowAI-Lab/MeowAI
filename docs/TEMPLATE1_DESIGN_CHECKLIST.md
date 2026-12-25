# 模板 1：编排框架 + 可插拔 Harness 零件 — 工程设计清单

> **一句话定位**：宏观流程写死，局部能力插拔  
> **适用业务**：严肃企业业务（订单/财务审批、客服工单、风控核查、跨系统自动化、多步骤后台长程任务）  
> **技术栈基线**：LangGraph（外层确定性状态图 + 持久化引擎）+ LangChain v1（中层 `create_agent` + `AgentMiddleware` 零件）+ 可选 `Sandbox as a Tool`（底层隔离执行面）

---

## 一、三层架构映射蓝图

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ 外层：宏观确定性骨架 + 持久化引擎（LangGraph StateGraph + PostgresSaver/Store）│
│  • 写死合规主干、条件分支、并行扇出(Send)、独立审批门(interrupt)与循环上限     │
│  • 节点级 RetryPolicy / CachePolicy / TimeoutPolicy + Runtime[ContextT] 注入 │
│  • 极重金融跨多天 Saga 可将图节点下沉为 Temporal Activity 或 DBOS Step        │
├────────────────────────────────────────────────────────────────────────────┤
│ 中层：可插拔 Harness / Middleware 零件槽位（LangChain v1 AgentMiddleware + 策略）│
│  • 局部自主节点用 create_agent(middleware=[...]) 按洋葱顺序插拔能力           │
│  • 统一挂接：OTel 追踪 │ 精准美元预算 │ PII/防注入 │ 压缩缓存 │ 路由容灾 │ OPA/审批│
├────────────────────────────────────────────────────────────────────────────┤
│ 底层：可选统一 Workspace / Sandbox 执行面（Sandbox as a Tool，零密钥按需挂载） │
│  • 统一抽象接口：read / write / exec / artifact / cleanup                    │
│  • 仅在需跑代码/Shell/PTC对账/不可信文件/浏览器时开启；密钥与审批永远留宿主机   │
├────────────────────────────────────────────────────────────────────────────┤
│ 独立核心层：纯 Python 领域业务与契约（domain/ + contracts/，零框架依赖防锁定） │
└────────────────────────────────────────────────────────────────────────────┘
```

### 推荐反锁定目录骨架

```text
enterprise_agent/
├── domain/                  # 纯业务服务（查库/风控公式/财务算账），严禁 import langchain/langgraph
├── contracts/               # Pydantic 输入/输出 Schema、审批载荷契约、状态字段定义
├── prompts/                 # 版本化系统提示词与渐进式 Skills（.agents/skills/*/SKILL.md）
├── harness/                 # 【中层】可插拔 Harness 零件库（洋葱 Middleware + 统一策略引擎）
│   ├── stack.py             # 按固定优先级组装 Middleware 栈的工厂
│   ├── budget.py            # Per-Run 精确美元硬预算控制器（Fraction + Fail-Closed）
│   ├── policy.py            # OPA / 声明式 YAML 权限引擎（L0~L3、路径与工具白名单）
│   ├── guardrails.py        # PII 脱敏、注入定界、致命三要素与输出护栏
│   ├── context.py           # 锯齿形清理、压缩摘要、大输出 Offloading（带 TTL）
│   ├── resilience.py        # 模型路由、网关 Fallback、瞬态重试与工具自愈
│   └── telemetry.py         # OTel GenAI Span + LangSmith 追踪与单侧计费归因
├── graphs/                  # 【外层】LangGraph 确定性状态图编排
│   ├── state.py             # 主图 State（含 Reducer/Overwrite）与 Runtime Context Schema
│   ├── nodes/               # 薄适配节点（调 domain/ 或内嵌 create_agent 局部节点）
│   ├── approval_gate.py     # 独立纯审批门节点（首行 interrupt + 双权威验签/TOCTOU 校验）
│   └── workflows/           # 各业务主干图（如 refund_graph.py / risk_audit_graph.py）
├── sandbox/                 # 【底层】可选统一 Workspace / Sandbox 抽象（Local/Docker/E2B/Modal）
├── api/                     # 服务化接口层（FastAPI 混合暴露：整体 Workflow API + 原子组件 API + Webhook）
└── evals/                   # 离线黄金评测集、Verifier 探针与 Promptfoo 红队门禁
```

---

## 二、按实际开发流程拆解的设计清单（8 阶段）

### 阶段 0：需求定界与架构切分（动手写代码前先拍板）

- [ ] **剔除装饰性 Agent**：把纯规则、金额计算、固定报表与单步 CRUD 全部划给确定性代码节点或 `Runnable` 固定链，**绝不让 LLM 心算金额/库存**，仅在开放式排查、证据归纳、意图消歧与草稿生成节点启用局部 Agent。
- [ ] **切分“宏观写死”与“局部自治”**：画出端到端状态流转图，限定每个局部自主节点的目标与最大步数（控制在 **≤ 5 步**，避开“5 层规划悬崖”）。
- [ ] **明确业务本体（Ontology）与权威数据源**：定死唯一真值库（如 PostgreSQL 为订单/金额/库存权威源，Redis/向量库仅作缓存与非结构化政策检索），杜绝实时真值走 RAG。
- [ ] **完成全量工具分级（信任阶梯 L0～L3）**：逐一标注每个工具归属 **L0 只读 / L1 可逆写 / L2 审批后写 / L3 物理禁止**，确认高危写动作是否需要跨系统补偿（Saga）。
- [ ] **制定 V0 渐进路线（反过度设计）**：明确 V0 必选最小闭环（主干图 + 3～5 核心工具 + 持久化 + 预算/权限底线），再逐步按需插拔摘要、语义记忆、沙箱等高级零件。

---

### 阶段 1：领域层与反锁定契约设计（Domain First）

- [ ] **业务能力框架无关化**：所有查库、风控规则、调价/退款事务写成纯 Python 函数/服务（放 `domain/`），LangChain `@tool` 与 LangGraph 节点只写几行薄适配层。
- [ ] **面向模型的工具接口工学（ACI）**：按业务意图合并高内聚工具（避免 1:1 透传碎表 CRUD）；在工具内部完成分页、字段白名单与摘要裁剪；报错信息必须返回可操作修正建议（含合法取值范围）。
- [ ] **写操作幂等与防并发覆盖**：所有 L1/L2 写接口强制要求确定性 `idempotency_key`（如 `f"{run_id}:{step}:{biz_id}"` 配合 DB `UNIQUE` 约束同事务落库）以及乐观锁 `expected_version`（冲突返回结构化 `CONFLICT` 提示重读）。
- [ ] **契约与提示词独立版本化**：输入/输出结构（Pydantic）、审批载荷结构、系统提示词与 `SKILL.md` 独立存仓管理，绝不把框架私有 Message/Checkpoint 对象直接混入业务数据库表。

---

### 阶段 2：外层确定性状态图与持久化引擎设计（LangGraph）

- [ ] **严格拆分 `State` 与 `Runtime[ContextT]`**：
  - `State` 只存运行期动态演化且需要落盘回溯的业务字段；多节点并行同写的字段必配 Reducer（`operator.add` / `add_messages` / 去重函数），回环重跑清空旧轮次用 `Overwrite` 绕过 Reducer。
  - 静态只读依赖（`tenant_id`、`user_id`、权限角色、DB 连接、模型配置、长期 `store`、`stream_writer`）全部通过 `Runtime[ContextT]` 注入，绝不塞脏 `State`。
- [ ] **设计确定性图拓扑与控制流**：
  - 主干采用 `StateGraph` 显式编排（固定阶段用 `add_edge` / 多节点汇聚等待边；确定性分流优先规则/判别路由，开放路由再用条件边或 `Command(update=..., goto=...)`）。
  - 未知数量的并发核查（如批量审计 N 笔订单）用 `Send(node, sub_state)` 动态 Map-Reduce 扇出，汇聚节点按需设 `defer=True`。
  - 可复用领域子流程封装为独立 `Subgraph`（明确 `checkpointer=None/True/False` 与同名键状态映射），**所有有环图必配 `recursion_limit`**。
- [ ] **独立审批门节点（堵死 `interrupt()` 线上头号双扣坑）**：
  - 将人工审批抽为**独立纯审批节点**，节点首行即调用 `interrupt(payload, response_schema=...)`，**严禁在 `interrupt()` 上方写任何扣款、写库或发通知逻辑**（LangGraph 恢复会从该节点第 1 行重跑）。
  - 审批单绑定参数指纹 `payload_hash` + 数据版本号（防 TOCTOU）；真实执行节点恢复前校验指纹未漂移；超 SLA（如 T+4h 催办 / T+12h 升级 / T+24h 超时）一律 **Fail-Closed 安全取消**，严禁超时自动放行。
- [ ] **双层持久化与容灾引擎选型**：
  - 短期执行态（Checkpointer）：生产**严禁 `InMemorySaver`**，默认使用 `PostgresSaver` / `AsyncPostgresSaver`（按 `thread_id` 隔离，金融审批选 `durability="sync"` 强一致落盘），支持断点续跑与 `get_state_history()` 时间旅行排障。
  - 长期跨线程记忆（Store）：跨会话用户偏好/运营经验用 `PostgresStore`（配向量语义索引），经 `Runtime.store` 访问，**多租户隔离必须依赖服务端验签 JWT/鉴权强注，不可仅靠 `namespace` 字符串**。
  - 跨微服务长事务（如换货跨库存+支付+物流）：配套 LIFO 逆序幂等 **Saga 补偿**；若存在数天级强定时与热发版在途重放需求，将 LangGraph 图/节点封装进 **Temporal Activity**（Workflow 严格确定性）或下沉 **DBOS**。
- [ ] **节点级工程容错策略**：
  - `RetryPolicy`：仅对网络超时、429、5xx 等瞬态错开启指数退避重试；余额不足/权限拒绝等业务终态错立即短路。
  - `CachePolicy` + `BaseCache`：仅挂在昂贵且确定性的静态分析节点（实时订单查询、随机生成严禁缓存）。
  - `TimeoutPolicy` + `runtime.heartbeat()`：长耗时异步节点设硬运行超时与空闲超时并周期报活。

---

### 阶段 3：中层可插拔 Harness / Middleware 零件槽位设计（核心）

> **设计原则**：每个零件实现统一的 `AgentMiddleware`（供局部 `create_agent` 节点按**洋葱顺序**装配），同时把核心判定器抽成无框架纯类（供普通非 Agent 节点复用）。**洋葱栈从外到内严格保持以下顺序**（顺序错位会引发计费漏算、脱敏绕过或重试放大）：

#### 插槽 1 — 可观测性与审计（最外层：`OTelTelemetryMiddleware`）
- [ ] 注入统一 `trace_id` / `run_id` / `tenant_id` / `release_version`，按 OTel GenAI 语义约定采集 `invoke_agent` / `chat` / `execute_tool` Span 并异步旁路导出。
- [ ] 强制单侧 Span 记账（防 `SERVER` + `CLIENT` 双倍统计），忽略流式正常 `UNSET` 态，告警只盯 `ERROR` 与 `stop_reason=max_tokens`。

#### 插槽 2 — 精准美元硬预算与步数熔断（`SpendingBudgetMiddleware` + `ModelCallLimit` / `ToolCallLimit`）
- [ ] 使用 `fractions.Fraction` 精确核算美元，调用前按最坏单价 + `max_output_tokens` 事前预扣（`reserve`），**关闭底层 SDK 隐式重试（`max_retries=0`）**。
- [ ] 遇超时或异常中断立即 **Fail-Closed 永久锁定 `block()` 且不退预扣**；核算严格遵守 **`output_tokens` 已含 `reasoning_tokens` 绝不重复相加**；叠加单任务墙钟时间与连续同参死循环熔断（`LOOP_DETECTED`）。

#### 插槽 3 — 隐私脱敏与防注入护栏（`PIIMiddleware` + `PromptInjectionGuardMiddleware`）
- [ ] 启用 `PIIMiddleware(apply_to_input=True, apply_to_output=True, apply_to_tool_results=True)`，覆盖输入、工具返回值、输出与流式全表面（连人工审批界面也要按角色掩码）。
- [ ] 外部不可信数据（客户备注/网页/第三方工单）统一包 `<untrusted_data>` 定界符；在设计期核查并**物理拆断“致命三要素”**（私密数据 + 不可信输入 + 对外发送三不共存）。

#### 插槽 4 — 上下文压缩与前缀缓存保护（`SummarizationMiddleware` + `ContextEditingMiddleware`）
- [ ] 固定系统提示词与 `tools` 全集置于最前以守住 Prompt Cache（动态时间/用户状态放尾部）；清理旧工具返回采用**锯齿形分批清理**，绝不每轮删一条击穿缓存。
- [ ] 压缩水位必须合并 `input_tokens + cache_read_input_tokens` 触发；压缩时“头尾不动压中段”，**严禁劈开 `AIMessage(tool_calls)` 与 `ToolMessage` 配对**，硬保留安全红线与未决审批态；大体积工具原始结果先 Offloading 落盘临时存储（配 TTL 清理），上下文只留指针与摘要。

#### 插槽 5 — 模型路由与双向容灾（`ModelRouterMiddleware` + `ModelRetryMiddleware` + `ModelFallbackMiddleware`）
- [ ] 所有模型统一经**模型网关**（Virtual Key + 锁定精确模型快照 ID，禁用 `latest`）接入，按任务难度分流廉价模型与旗舰模型（高频简单分类可走 System-1 判别模型/规则）。
- [ ] 覆盖通道故障（429/5xx 退避）与安全分类器误报拒答（`stop_reason="refusal"`）双向 Fallback；流式中途切换时清理未闭合 `tool_use` 与前模型专属 `thinking` 签名块，账单以 `usage.iterations` 归因。

#### 插槽 6 — OPA / 规则权限门禁与工具自愈（`OPAPolicyMiddleware` + `HumanInTheLoopMiddleware` + `ToolRetry` / `ToolError`）
- [ ] `tools` 静态定全集保缓存，`allowed_tools` 随角色/阶段/热降级开关动态收窄白名单；在 `wrap_tool_call` 中调用独立 OPA / 声明式 YAML 策略引擎执行 `ALLOW / DENY / REQUIRE_APPROVAL`（路径校验用 `Path.resolve().is_relative_to()` 防兄弟目录穿越）。
- [ ] 财务/高危改写对接外层审批门或 `HumanInTheLoopMiddleware`（极高敏场景加 JCS + Ed25519 双权威回执，验签只信带外固定公钥表 `Pinned Key Registry`）。
- [ ] 工具遇参数错/业务校验错由 `ToolErrorMiddleware` 转为结构化错误 `ToolMessage` 驱动模型自愈；不吞掉 LangGraph `GraphInterrupt` / `Command` 控制流信号。

#### 插槽 7 — 确定性结果验收（`response_format` + 下游 `Verifier` 节点）
- [ ] 局部节点输出强制走 Pydantic `response_format` 强校验；关键结果（金额、折扣、状态变更）过独立确定性代码 Verifier（含 `Read-after-write` 回查真值库），未通过打回局部环并限最大返工 2～3 轮（裁掉旧草稿防反思通胀）。

---

### 阶段 4：底层可选统一 `Workspace / Sandbox` 接口设计

- [ ] **按需开启，不强绑定**：如果业务只调固定受控内部 API，**不引入沙箱**；仅当需要跑动态对账脚本（PTC）、解析不可信附件/PDF、Shell 运维或浏览器自动化时，才注入此层。
- [ ] **定义统一 `WorkspaceBackend` / `SandboxProvider` 抽象协议**：封装 `read_file` / `write_file` / `exec(cmd, timeout)` / `export_artifact` / `destroy`，使上层代码零改动切换实现（开发期只读本地目录 / 生产期 gVisor、Firecracker MicroVM、E2B、Modal 或 Daytona）。
- [ ] **落实“Sandbox as a Tool”四条铁律**：
  1. **容器零密钥**：生产 DB 密码、模型 Virtual Key、审批私钥永远留在宿主机进程；
  2. **最小网络与只读根盘**：默认断外网（必要时走出口白名单代理），挂载工作区限额；
  3. **硬资源与超时配额**：限 CPU / 内存 / 进程数 / 输出字节上限，防 Fork 炸弹与日志爆盘；
  4. **确定性清理**：业务结束或失败必须在 `try...finally` 中显式销毁云沙箱与 Session，杜绝僵尸容器持续计费。

---

### 阶段 5：API 服务化、事件驱动与交互层设计

- [ ] **混合分级 API 暴露**：经 FastAPI（或 LangGraph Deployment / Agent Server）向 React 前端和 Java/Go 业务后端分层暴露：
  - 整体流程入口：`POST /api/workflows/{name}/runs`、`POST /api/runs/{run_id}/resume`（审批恢复）、`GET /api/runs/{run_id}/stream`；
  - 原子组件入口：`/api/rag/search`、`/api/embedding` 等，避免外部简单查询拉起完整状态图。
- [ ] **流式穿透与并发冲突治理**：
  - 在线交互按需组合 `stream_mode=["updates", "messages", "custom"]`，Nginx/Ingress 必配 `X-Accel-Buffering: no`、`proxy_buffering off` 与 15–20s 心跳；
  - 处理用户连发消息（`Double Texting`）显式选定并发策略（`interrupt` / `enqueue` / `rollback` / `reject`）。
- [ ] **后台长任务与异步事件接入**：
  - 跨小时审批走 **Webhook 无长连接回调** + 持久化 `(turn_id, call_id)` 防重放；
  - 告警/工单事件源走 **Redis Streams（`XREADGROUP`/`XACK`/`XAUTOCLAIM`）或 Kafka + 死信队列（DLQ）**，严禁用 Pub/Sub；
  - 定时后台巡检配业务窗口防重入锁 + **双重投递门控**（默认 `dry_run=true` 且服务端凭据齐备才真实外发，后台回合禁调 L2 写工具）。

---

### 阶段 6：分层测试与评测门禁设计（先写验收再上线）

- [ ] **Harness-Aware 三层自动化评测**：
  - **L1 确定性零成本单测**：注入本地 Mock LLM，断言图路径、Reducer 归约、Middleware 洋葱顺序、预算扣费与权限拒止；
  - **L2 工具与安全红队评测**：Promptfoo 入仓跑 CI，覆盖间接提示注入、PII 泄露、L3 越权、工具报错自愈；
  - **L3 完整生产 Harness 端到端回归**：在真实配置（含压缩、重试、Checkpointer）下测 **`pass^k`**（生产连续稳定性），而不只看 `pass@k`。
- [ ] **专项必测故障演练用例**：
  1. 审批前中断 + 进程重启恢复：**前序昂贵节点 0 重跑，且 `interrupt()` 恢复后写操作严格只执行 1 次**；
  2. 审批期间底层价格/版本被改：**恢复时精确拦截 TOCTOU 竞态**；
  3. 单次任务触发死循环或超时：**精确预算 Fail-Closed 锁死止损**；
  4. 外部写下游失败：**Saga LIFO 逆序幂等补偿冲平**。
- [ ] **Verifier 反向质检探针**：对核心评分/校验器跑 `oracle`（真解必过）、`nop`（空操作必挂）、`mutant`（注错必拦）与 `shortcut`（抄近路必判无效），并记录 `reward_valid` 剥离基建故障。

---

### 阶段 7：发布上线、应急止血与探索固化（LLMOps）

- [ ] **不可变发布包（Release Bundle）**：将代码版本、Prompt、Skill、Tool Schema、策略 YAML 与**精确模型快照 ID** 打包绑定，CI 过黄金集 + 部署后跑秒级 JSON Smoke Tests。
- [ ] **渐进放量与秒级 Kill Switch**：走只读影子流量（写工具强制 Mock）→ 粘性金丝雀灰度；预置无需发版即可生效的全局 **Kill Switch**（一键切全只读模式或按工具粒度热降级）。
- [ ] **线上坏例回流与探索固化（Path Crystallization）**：定期做 OTel 失败 Trace 聚类（Macro Evals）把坏例脱敏沉淀进黄金集；对高频稳定跑通的局部 Agent 探索路径，逐步下沉固化为 0 Token 确定性节点或代码脚本，持续压降延迟与成本。
