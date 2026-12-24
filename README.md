# MeowAI — 企业级 AI 智能体通用服务模板全家桶（9 大独立模板 + 1 个共享工程底座）

`MeowAI` 沉淀了一套覆盖 **前端交互控制面、实时音视频网关、多 Harness 统一托管平台、编排与纯 Harness 执行层、System-1 高频网关、独立知识与本体层（RAG + LLM Wiki + Ontology）以及共享工程底座** 的完整企业级 AI 服务模板套件。

所有模板均遵循以下核心架构原则：
- **零 Docker 本地秒级可跑**：默认内建 SQLite WAL / 内存 / 脚本化离线引擎；根目录通过 `.python-version`（`3.11.15`）统一钉死 `uv` 托管 Python 解释器；生产环境按需切换 PostgreSQL 16（`MeowRAG` `pgvector` + FTS + RLS、`MeowWiki` `PostgresWikiStore`、`MeowFlow` `PsycopgDbosStore`）+ Redis 8（分布式限流与 `MeowVoice` 会话存储）+ MinIO（S3 兼容对象存储基础设施）。
- **单仓独立可用**：全部 10 个目录均为独立项目，8 个 Python 服务通过 `[tool.uv.sources] meowcore = { path = "../MeowCore", editable = true }` 引用共享底座；任意单个模板抽离到独立业务仓时，仅需将 `pyproject.toml` 中的 `meowcore` 源改为 Git Tag 或私有 PyPI Wheel 即可脱离本目录独立部署。详细分层与契约见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。
- **跨语言密码学与协议字节级对齐**：Python `MeowCore` 与 TypeScript `MeowConsole` 通过 [jcs_hmac_golden_vectors.json](MeowCore/contracts/jcs_hmac_golden_vectors.json) 锁定 RFC 8785 UTF-16 JCS 与无状态 HMAC-SHA256 审批挑战字对齐，全部后端统一暴露 `GET /healthz`，核心服务统一暴露 `POST /v1/admin/kill-switch`（同时 100% 保留原有历史别名路由）。

---

## 1. 一分钟快速上手

```bash
# 1. 初始化全部 9 仓环境（目录移动/重命名后自动修复 Python .venv 路径）
make bootstrap

# 2. 一键全量 9 仓 CI 验证（ruff + mypy --strict + pytest + tsc + eslint + vitest + next build）
make verify

# 3. 按业务场景一键本地联调（零 Docker）
make up-kb        # 知识库套件：MeowRAG (:8000) + MeowWiki (:8020) + MeowConsole (:3000)
make up-sop       # 严肃审批套件：Gate + Flow + RAG + Wiki + Console
make up-voice     # 实时音视频套件：Voice (:8030) + Gate + RAG + Wiki + Flow + Console (:3000/:3001)
make up-hub       # 多 Harness 平台套件：Hub (:8040/:8041) + Harness (:8090) + Console
make status       # 查看全部端口 /healthz 状态
make down         # 一键优雅停机

# 4. 生产容器化按需组合启动（共享 PostgreSQL 16 pgvector + Redis 8 + MinIO）
cp .env.example .env
docker compose --profile infra --profile kb up --build
```

---

## 2. 全景分层架构图

```mermaid
flowchart TB
    subgraph L1["Layer 1 · 交互与接入面（Interaction & Access）"]
        Console["MeowConsole (:3000 / :3001)<br/>全栈流式前端 + 加密 HITL 审批控制面 + MCP Apps"]
        Voice["MeowVoice (:8030)<br/>实时全双工语音/音视频网关 (WebRTC/SIP/S2S/Cascade)"]
    end

    subgraph L2["Layer 2 · 平台托管网关（Platform Hosting · 可选内部研发平台）"]
        Hub["MeowHub (:8040 / :8041)<br/>多 Harness 统一托管 + 零凭据沙箱代理 + 团队 FinOps/SCIM"]
    end

    subgraph L3["Layer 3 · 决策分流与执行层（Routing & Execution）"]
        Gate["MeowGate (:8095)<br/>System-1 轻量无循环：前置路由 / 抽取 / 50% 批处理 / 低成本裁判"]
        Flow["MeowFlow (:8010)<br/>编排框架 + 可插拔 Harness（宏观状态图 + 持久化 + HITL）"]
        Harness["MeowHarness (:8090)<br/>纯 Harness（极简 while 循环 + 8 大重型外围载具 + Daemon）"]
    end

    subgraph L4["Layer 4 · 独立知识与本体层（Knowledge & Ontology Plane · REST + Stateless MCP）"]
        RAG["MeowRAG (:8000)<br/>企业级混合检索 / Agentic RAG（Stages 1-9 完整闭环 + 原子中台 API）"]
        Wiki["MeowWiki (:8020)<br/>零 RAG 依赖企业 LLM Wiki（Obsidian Vault + SKILL.md 导出）"]
        Ontology["MeowOntology (:8050)<br/>独立企业业务本体底座（对象/有向关系/因果规则/L1-L2 动作门禁）"]
    end

    subgraph L0["Layer 0 · 共享工程底座（Pure Library · 非独立微服务）"]
        Core["MeowCore (Python 共享库 + 跨语言 JSON/HMAC 黄金契约)<br/>JCS/HMAC/Ed25519/AES-GCM · IMDSv6 SSRF & 8-Enc DLP · Fraction FinOps<br/>OTel 隐私/ReattachedTrace · 5-Tier OPA & 3 级 Kill Switch · AG-UI · pass^k"]
    end

    Console -->|"AG-UI SSE / REST / 加密 HITL"| Gate & Flow & Harness & RAG & Wiki & Voice & Hub
    Voice -->|"热路径并发槽"| RAG & Wiki
    Voice -->|"高危写操作 / L2 审批"| Flow & Gate
    Hub -->|"HarnessV1 / ACP 托管"| Harness & Flow
    Hub -.->|"外部 CLI 适配器"| ExtCLI["Claude Code / Codex / Gemini CLI / OpenHands"]
    Gate -->|"System-1 → System-2 升级"| Flow & Harness
    Flow & Harness -->|"前置守门/裁判"| Gate
    Flow & Harness -->|"标准 Stateless MCP / REST"| RAG & Wiki & Ontology
    RAG -.->|"松耦合 HTTP/JWT 桥"| Wiki & Ontology

    Gate & Flow & Harness & RAG & Wiki & Ontology & Voice & Hub -.->|"本地 editable import (零网络跳)"| Core
    Console -.->|"跨语言 JCS/HMAC 黄金向量验签"| Core
```

---

## 3. 十仓端口、定位与标准化协议矩阵

| 仓库 | 类型 | 默认端口 | 核心定位 | 统一健康探针 | 统一 Kill Switch |
| --- | --- | --- | --- | --- | --- |
| [`MeowCore`](./MeowCore) | 共享库 (Python) | —（库） | 跨仓加密/SSRF/DLP/FinOps/OTel/OPA/协议/Eval 底座 | — | 提供 `StandardKillSwitchController` |
| [`MeowConsole`](./MeowConsole) | 全栈前端 (Next.js) | `:3000` / `:3001` | 统一流式交互壳 + 加密 HITL 审批台 + Ops 熔断控制面 | `/api/ops/health` | 统一向后端下发 `{level, reason}` |
| [`MeowRAG`](./MeowRAG) | 知识服务 (Python) | `:8000` | 企业级文档解析、混合检索（BM25+向量+精排+GraphRAG+Text2SQL）与 Agentic RAG + MCP | `GET /healthz` | `POST /v1/admin/kill-switch`（兼容 `{level}` 与 `{active}`） |
| [`MeowWiki`](./MeowWiki) | 知识服务 (Python) | `:8020` | 独立零 RAG 企业 LLM Wiki + Obsidian Vault + `SKILL.md` | `GET /healthz` | `POST /v1/admin/kill-switch` |
| [`MeowOntology`](./MeowOntology) | 本体服务 (Python) | `:8050` | 独立企业业务本体底座：对象类型/实例、有向关系遍历、确定性因果规则、L1/L2 动作校验与 Text2SQL Schema 导出 | `GET /healthz` | 动作层 Fail-Closed HITL 预检门禁 |
| [`MeowFlow`](./MeowFlow) | 编排执行 (Python) | `:8010` | 确定性状态图编排 + 持久化检查点 + 可插拔 Harness | `GET /healthz`（兼容 `/health`） | `POST /v1/admin/kill-switch` |
| [`MeowHarness`](./MeowHarness) | 纯 Harness (Python) | `:8090` | 极简 `while` 循环 + 沙箱/压缩/Hooks/PlanMode/Verifier | `GET /healthz`（兼容 `/health`） | `POST /v1/admin/kill-switch` |
| [`MeowGate`](./MeowGate) | System-1 网关 (Python) | `:8095` | 零循环路由、Strict JSON 抽取、50% 批处理与低成本裁判 | `GET /healthz`（兼容 `/v1/health`） | `POST /v1/admin/kill-switch` |
| [`MeowVoice`](./MeowVoice) | 实时音视频 (Python) | `:8030` | WebRTC/SIP-PSTN、S2S/Cascade/双脑、VAD 抢断与 PCI 合规 | `GET /healthz` | `POST /v1/admin/kill-switch` |
| [`MeowHub`](./MeowHub) | 平台托管网关 (Python) | `:8040` / `:8041` | 7 种 HarnessV1 适配器 + 零凭据代理 + 团队账单/SCIM | `GET /healthz` | `POST /v1/admin/kill-switch` |

---

## 3.5 能力就绪度矩阵（Capability Readiness Matrix · 诚实分级）

为避免将“通用模板参考实现”误解为“外部重生态全量投产”，全仓按以下三档明确标注当前代码真实状态：

- **`Production-Ready`**：核心协议、安全护栏、密码学验签、鉴权与引擎内核已实装并通过回归测试与负向安全门禁。
- **`Local-Reference`**：零 Docker 单机/磁盘 SQLite WAL/确定性本地实现已可闭环运行；高并发分布式生产需按需对接外置集群。
- **`Extension-Hook`**：已定义标准 `Protocol` / 适配器契约与配置槽位，外部重型生态按业务套件按需激活。

| 仓库 | `Production-Ready`（已实装并通过门禁） | `Local-Reference`（零 Docker 本地闭环） | `Extension-Hook`（可选重依赖 / 外置集群 · 按需激活） | 测试证据（CI 门禁路径） |
| --- | --- | --- | --- | --- |
| **`MeowCore`** | RFC 8785 JCS / HMAC / Ed25519 / AES-GCM、IMDSv6 SSRF、8-Enc DLP、Fail-Closed 弱密钥/低熵校验、池化 OpenAI-Compat 适配器（支持推理思考块与 Schema 校验；定位为统一 OpenAI-Compatible 网关，可经 LiteLLM/One-API 接入 Anthropic/Gemini）、统一 IP 预鉴权限流 + RFC 3986 DNS-Rebinding Host 守卫 + JSON 脱敏日志 + `/metrics` + `/mcp` 401/Principal 守卫、共享 CJK 压缩摘要、轻量 `meow_schema_versions`、OTLP/HTTP 导出、SQLite WAL FinOps 账本、Golden Eval Runner | 内存 OTel 采集、本地滑动窗口限流与 FinOps 账本 | 原生 OTel SDK (`--extra otel`)、外部 KMS/HSM、分布式 Redis 限流器 | `MeowCore/tests/test_meowcore_full.py`, `test_wave4_p5_otel_billing_eval.py`, `test_wave_a_core.py`, `test_wave_b_core_ops.py`, `test_wave_c_core_primitives.py`, `test_audit_remediation_core.py`, `scripts/run_eval_gate.py` |
| **`MeowRAG`** | Stages 1–9 全链路闭环：PDF/DOCX/表格/图片解析与流式防 OOM、层级/语义/上下文增强切块、非对称 Embedding 探活与 CDC 增量重刷、4 类查询变换 + Self-Query + 索引层 ACL 预过滤、纯算法 Okapi BM25 + RRF + 6 步精排（MMR/RSE/压缩/防丢首尾）、逐字引用 + NLI 忠实度门禁 + 4 模式合成器、RAGAS/P01–P12 排障漏斗/运营飞轮 + `meowrag eval` CLI、GraphRAG 路径剪枝与 `kb_graph_global`、Text2SQL ER/公式库 + Chain-of-Table + 多表只读 SQL 守卫、CRAG/Self-RAG/双触发 FLARE/TC-RAG、`RemoteWikiHotBrainClient` / `RemoteOntologyClient` / 通用 `POST /retrieval` 联邦检索、RAFT/Search-R1 离线数据集构造器，以及 39 个 REST 端点（含纯检索、文档探索与可开关原子能力中台 API）、条件 MCP 专项工具与 9 命令完整 CLI（`ingest`/`query`/`doctor`/`reindex`/`eval`/`export-training`） | 异步卸载 SQLite WAL + FTS5、纯算法 `OkapiBM25Index`、离线解析与 Fail-Closed PDF/DOCX 守卫 | 可选重依赖按需安装：`--extra pdf` / `--extra docling` / `--extra graph` / `--extra storage`（真实 PG16+Redis8） | `MeowRAG/tests/unit/test_phase_*.py`, `test_stage2_*.py`..`test_stage9_*.py`, `tests/security/test_http_security_negative.py`（共 125 项离线门禁） |
| **`MeowOntology`** | 租户 + ACL 前置过滤四元组引擎（对象类型/实例、有向关系多跳遍历、零 `eval()` 确定性因果规则、L1/L2 动作预检与 HITL 门禁）、Text2SQL Schema/ER Hints 导出、HS256 JWT REST 服务（`:8050`）与 `meowontology` CLI | 内存 / SQLite WAL 双持久参考引擎，零 Docker 秒启 | 外置独立部署并通过 `MEOWONTOLOGY_URL` 供 `MeowRAG`/`MeowFlow`/`MeowHarness` 松耦合调用 | `MeowOntology/tests/test_ontology_engine_and_api.py` |
| **`MeowWiki`** | 租户/ACL SQL 预过滤、路径穿越防逃逸、YAML Alias Bomb 防护、Ed25519 审批回执、非 ASCII 防碰撞 slug、`retract` 重建实体页、`PostgresWikiStore`（单一 `pg_schema.sql` + `pg_advisory_xact_lock` + 乐观锁 + `meow_schema_versions`）、统一限流 + `/metrics` + `/mcp` 401 | 异步卸载 SQLite WAL + FTS5 权威存储、Obsidian 双向 Vault、五视图编译、`SKILL.md` 导出 | 启用 PG16 分布式存储：`--extra storage` + `DATABASE_URL` | `MeowWiki/tests/unit/test_wave4_postgres_store.py`, `test_wave_c_pg_locks_and_schema.py`, `tests/security/test_http_security_negative.py` |
| **`MeowFlow`** | 确定性 `StateGraph`（并行中断/Send/子图/Double-Texting/过期租约/Outbox 锁）、沙箱 Fail-Closed、Webhook ±300s 防重放 + 持久化去重、端到端 HITL 第 4 决策 `respond`、共享 CJK 压缩摘要、工具参数 Schema 预检 + SQLite 记忆持久化、真实 `DockerCliSandboxRunner`、`PsycopgDbosStore` 与 `TemporalLiveRuntimeBridge`、统一限流 + `/metrics` + `/mcp` 401 | SQLite WAL Checkpointer + 会话/事件/记忆持久化、本地 OS 沙箱 | 激活外置集群：`--extra durable` (PG16)、`--extra temporal` (Temporal Server)、宿主机 Docker Daemon | `MeowFlow/tests/unit/test_wave_b_webhook_antireplay.py`, `test_wave_c_respond_decision.py`, `tests/security/test_http_security_negative.py` |
| **`MeowHarness`** | `PureHarnessLoop` 单次运行隔离、工具参数 Schema 预检、共享 CJK 压缩摘要、SQLite 记忆与 Hook 墓碑持久化、HITL `respond` 零副作用跳过工具、沙箱 Fail-Closed、真实 `DockerCliSandboxRunner`、统一限流 + `/metrics` + `/mcp` 401 | SQLite WAL 会话/运行/事件持久化、`LocalWorkspaceFS`、本地诊断工具 | **Browser 槽 (`browser_slot.py` · 仅安全校验协议钩子，不内置 Playwright 驱动)**、宿主机 Docker / MicroVM 运行时 | `MeowHarness/tests/unit/test_wave_a_validation_and_memory.py`, `test_wave_c_respond_decision.py`, `tests/security/test_http_security_negative.py` |
| **`MeowGate`** | 签名 Bearer 鉴权、Kill Switch 鉴权与 Fail-Closed 枚举、出站文件元数据剥离、OpenAI-Compat 路由/裁判、OpenAI/Anthropic/Gemini 50% 折扣异步 Batch HTTP 适配器、统一限流 + `/metrics`（保留 `/v1/metrics` 别名）+ `/mcp` 401 | 永不耗尽的确定性本地路由器、异步 SQLite WAL 离线批处理持久化与 Journal/DLQ | 配置云厂商 Batch API Key 即可切换真实云端异步批跑 | `MeowGate/tests/unit/test_wave4_http_batch_providers.py`, `tests/security/test_http_security_negative.py` |
| **`MeowVoice`** | 会话绑定一次性 `stream_token`、表单 Webhook + Twilio/Plivo 验签、Kill Switch 鉴权/Fail-Closed、OpenAI Realtime / Gemini Live WS 桥、Twilio Media Streams 桥、`AiortcWebRtcPeerBridge` 与 `RedisVoiceSessionStore`、统一限流（含 WS 握手）+ `/metrics` + `/mcp` 401 | 双脑/串行/外呼状态机、音频裁剪/VAD 参考管道、AG-UI SSE 与 WebSocket 协议壳 | 可选重依赖：`--extra webrtc` (`aiortc`)、`--extra production` (`redis`)，配合真实语音厂商 Key / SIP 网关 | `MeowVoice/tests/test_wave4_realtime_bridges.py`, `tests/test_http_security_negative.py`, `tests/test_api_mcp_e2e.py` |
| **`MeowHub`** | Fail-Closed 启动密钥/CORS 红线、SCIM 离职鉴权、Kill Switch 鉴权/Fail-Closed、Managed Hard Locks、7 种 `HarnessV1` 适配器统一契约验证、`:8041` 真实 HTTP 零凭据出站转发代理（含 3xx 熔断与 8 编码 DLP）、真实外部 CLI 子进程桥、统一限流 + `/metrics` + `/mcp` 401 | `HarnessV1` 本地参考适配器、FinOps/SOC2 审计、本地隔离沙箱与代理策略引擎 | 宿主机安装 `claude`/`codex`/`gemini`/`openhands` CLI 即可托管真实外部子进程 | `MeowHub/tests/test_wave_c_all_7_adapters_contract.py`, `tests/test_wave4_proxy_and_cli_bridge.py`, `tests/test_http_security_negative.py` |
| **`MeowConsole`** | 默认禁用的开发切角路由、同租户 `ownerId` 会话隔离、零 `dangerouslySetInnerHTML` 安全渲染、真实两步 SSE、真实后端审批回传（含第 4 决策 `respond` 与 `args_digest` 指纹展示）、App Router `error/loading/not-found` 边界与 `localStorage` 主题持久化、Playwright 真实浏览器 E2E | Node SQLite/内存事件日志与本地会话存储 | 生产 OIDC/SSO 登录、分布式 Redis/Postgres 共享会话与多副本 SSE 扇出 | `MeowConsole/tests/security/hitl-crypto-and-auth.test.ts`, `tests/unit/components.test.tsx`, `tests/contract/meowcore-golden-parity.test.ts`, `tests/e2e/console.spec.ts` |

---

## 4. 业务按需拼装清单（切勿默认全仓全上）

| 目标业务场景 | 必选模板组合 | 一键本地启动 | 不需要启动 |
| --- | --- | --- | --- |
| **A. 企业知识库 / 客服问答** | `MeowCore` + `MeowRAG` + `MeowWiki`（按需加 `MeowOntology`）+ `MeowConsole` | `make up-kb` | `MeowHub`、`MeowVoice`、`MeowHarness` |
| **B. 严肃审批 / 业务自动化 SOP** | `MeowCore` + `MeowGate` + `MeowFlow` + `MeowRAG`/`MeowWiki` + `MeowOntology`（按需）+ `MeowConsole` | `make up-sop` | `MeowHub`、`MeowVoice` |
| **C. 高频分类 / 票据抽取 / 百万级批清洗** | `MeowCore` + `MeowGate`（可单独立项） | `make up-gate` | 其余所有重型 Agent 模板 |
| **D. 研发代码自治 / 深度调研交付** | `MeowCore` + `MeowHarness` + `MeowGate` + `MeowWiki` + `MeowConsole` | `make up-harness` | `MeowVoice`、`MeowHub` |
| **E. 语音客服 / 智能外呼 / 实时音视频陪练** | `MeowCore` + `MeowVoice` + `MeowGate` + `MeowRAG`/`MeowWiki` + `MeowFlow` + `MeowConsole` | `make up-voice` | `MeowHub`、`MeowHarness` |
| **F. 内部研发多 Harness 托管平台** | `MeowCore` + `MeowHub` + `MeowHarness` + `MeowConsole` | `make up-hub` | `MeowVoice`（除非同时做语音研发助手） |

---

## 5. 单仓独立抽离指南

若需将某个模板（例如 `MeowRAG`）单独复制到新业务仓库部署：
1. 将该模板目录拷贝至新仓库；
2. 将 `pyproject.toml` 中的本地路径源：
   ```toml
   [tool.uv.sources]
   meowcore = { path = "../MeowCore", editable = true }
   ```
   替换为 Git Tag 或私有 PyPI Wheel：
   ```toml
   [tool.uv.sources]
   meowcore = { git = "https://github.com/<your-org>/MeowCore.git", tag = "v0.1.0" }
   ```
3. 执行 `uv sync` 即可零改动独立运行。
