# MeowAI — 企业级 AI 智能体通用服务模板全家桶（8 大独立模板 + 1 个共享工程底座）

`MeowAI` 沉淀了一套覆盖 **前端交互控制面、实时音视频网关、多 Harness 统一托管平台、编排与纯 Harness 执行层、System-1 高频网关、独立知识层（RAG + LLM Wiki）以及共享工程底座** 的完整企业级 AI 服务模板套件。

所有模板均遵循以下核心架构原则：
- **零 Docker 本地秒级可跑**：默认内建 SQLite / 内存 / 脚本化离线引擎，生产环境一键切换 PostgreSQL 16 (`pgvector` + FTS + RLS) + Redis 8 + MinIO。
- **单仓独立可用**：全部 9 个目录均为独立项目，7 个 Python 服务通过 `[tool.uv.sources] meowcore = { path = "../MeowCore", editable = true }` 引用共享底座；任意单个模板抽离到独立业务仓时，仅需将 `pyproject.toml` 中的 `meowcore` 源改为 Git Tag 或私有 PyPI Wheel 即可脱离本目录独立部署。
- **跨语言密码学与协议字节级对齐**：Python `MeowCore` 与 TypeScript `MeowConsole` 通过 [jcs_hmac_golden_vectors.json](MeowCore/contracts/jcs_hmac_golden_vectors.json) 锁定 RFC 8785 UTF-16 JCS 与无状态 HMAC-SHA256 审批挑战字对齐，全部 7 个后端统一暴露 `GET /healthz` 与 `POST /v1/admin/kill-switch`（同时 100% 保留原有历史别名路由）。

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
make up-voice     # 实时音视频套件：Voice (:8030) + RAG + Wiki + Flow + Console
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

    subgraph L4["Layer 4 · 独立知识层（Knowledge Plane · 对外 REST + Stateless MCP）"]
        RAG["MeowRAG (:8000)<br/>企业级混合检索 / Agentic RAG（动态文档切片溯源）"]
        Wiki["MeowWiki (:8020)<br/>零 RAG 依赖企业 LLM Wiki（Obsidian Vault + SKILL.md 导出）"]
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
    Flow & Harness -->|"标准 Stateless MCP / REST"| RAG & Wiki

    Gate & Flow & Harness & RAG & Wiki & Voice & Hub -.->|"本地 editable import (零网络跳)"| Core
    Console -.->|"跨语言 JCS/HMAC 黄金向量验签"| Core
```

---

## 3. 九仓端口、定位与标准化协议矩阵

| 仓库 | 类型 | 默认端口 | 核心定位 | 统一健康探针 | 统一 Kill Switch |
| --- | --- | --- | --- | --- | --- |
| [`MeowCore`](./MeowCore) | 共享库 (Python) | —（库） | 跨仓加密/SSRF/DLP/FinOps/OTel/OPA/协议/Eval 底座 | — | 提供 `StandardKillSwitchController` |
| [`MeowConsole`](./MeowConsole) | 全栈前端 (Next.js) | `:3000` / `:3001` | 统一流式交互壳 + 加密 HITL 审批台 + Ops 熔断控制面 | `/api/ops/health` | 统一向 7 后端下发 `{level, reason}` |
| [`MeowRAG`](./MeowRAG) | 知识服务 (Python) | `:8000` | 企业级文档解析、混合检索与 Agentic RAG + MCP | `GET /healthz` | `POST /v1/admin/kill-switch`（兼容 `{level}` 与 `{active}`） |
| [`MeowWiki`](./MeowWiki) | 知识服务 (Python) | `:8020` | 独立零 RAG 企业 LLM Wiki + Obsidian Vault + `SKILL.md` | `GET /healthz` | `POST /v1/admin/kill-switch` |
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

| 仓库 | `Production-Ready`（已实装并通过门禁） | `Local-Reference`（零 Docker 本地闭环） | `Extension-Hook`（标准接口预留 · 按需接入） |
| --- | --- | --- | --- |
| **`MeowCore`** | RFC 8785 JCS / HMAC / Ed25519 / AES-GCM、IMDSv6 SSRF、8-Enc DLP、Fail-Closed 配置/密钥、OpenAI-Compatible HTTP 适配器、`exact_pass_hat_k` / `bernoulli_pass_pow_k` | 内存 OTel 采集与 FinOps 账本 | OTLP Exporter、外部 KMS/HSM、分布式 Redis 限流器 |
| **`MeowRAG`** | JWT/RBAC 鉴权、租户/ACL 预过滤、SQL 隔离、逐字引用与 `Chunk.index_text` 分离、Kill Switch、OpenAI-Compat 适配 | SQLite WAL 持久化（文档/分块/事件/会话）、轻量 Hybrid RRF、离线解析与 Fail-Closed PDF 守卫 | PG16 `pgvector`+RLS 集群、`Docling`/`MinerU`/`PyMuPDF` 解析插件、独立 Rerank 服务、GraphRAG/PageIndex 生产引擎 |
| **`MeowWiki`** | 租户/ACL SQL 预过滤、路径穿越防逃逸、YAML Alias Bomb 防护、Ed25519 审批回执、非 ASCII 防碰撞 slug、`retract` 重建实体页 | SQLite WAL + FTS5 权威存储、Obsidian 双向 Vault、多视图编译、`SKILL.md` 导出 | PG16 + Redis 8 分布式存储、远端多租户协同编辑 |
| **`MeowFlow`** | 确定性 `StateGraph`（并行中断/Send/子图/Double-Texting/过期租约/Outbox 锁）、沙箱 Fail-Closed、OpenAI-Compat 适配、REST+SSE+MCP | SQLite WAL Checkpointer + 会话/事件持久化、本地 OS 沙箱 | DBOS/PG16 集群、Temporal Worker、Docker/MicroVM 容器执行器 |
| **`MeowHarness`** | `PureHarnessLoop` 每次运行隔离预算/死循环/污点、工具配对错误处理、沙箱 Fail-Closed、OpenAI-Compat 适配、CLI `--host`/`--port` | SQLite WAL 会话/运行/事件持久化、`LocalWorkspaceFS`、本地诊断工具 | Docker/MicroVM 沙箱、真实外部 Repo 自动化执行工具链 |
| **`MeowGate`** | 签名 Bearer 鉴权、Kill Switch 鉴权与 Fail-Closed 枚举、出站文件元数据剥离、OpenAI-Compat 路由/裁判 | 永不耗尽的确定性本地路由器、SQLite WAL 离线批处理持久化与 Journal/DLQ | 真实 OpenAI/Anthropic/Gemini 50% 异步 Batch API 云端提交 |
| **`MeowVoice`** | 会话绑定一次性 `stream_token`（零主密钥泄露）、表单 Webhook + Twilio/Plivo 验签、Kill Switch 鉴权/Fail-Closed、Docker 环境变量对齐 | 双脑/串行/外呼状态机、音频裁剪/VAD 参考管道、AG-UI SSE 与 WebSocket 协议壳 | 真实 WebRTC（`aiortc`/LiveKit）、Twilio Media Streams 实时编解码、真实 S2S/ASR/TTS 媒体流、Redis 共享会话 |
| **`MeowHub`** | Fail-Closed 启动密钥/CORS 红线、SCIM 离职鉴权、Kill Switch 鉴权/Fail-Closed、Managed Hard Locks、Docker 环境变量对齐 | `HarnessV1` 本地参考适配器、FinOps/SOC2 审计、本地隔离沙箱与代理策略引擎 | 真实外站转发凭据注入代理、真实 Claude Code / Codex / Gemini CLI / OpenHands PTY 子进程托管 |
| **`MeowConsole`** | 默认禁用的开发切角路由、同租户 `ownerId` 会话隔离、零 `dangerouslySetInnerHTML` 安全渲染、真实两步 SSE 与断流报错、真实后端审批回传与 7 后端 Kill Switch 广播、Playwright E2E | Node SQLite/内存事件日志与本地会话存储 | 生产 OIDC/SSO 登录、分布式 Redis/Postgres 共享会话与多副本 SSE 扇出 |

---

## 4. 业务按需拼装清单（切勿默认 8 仓全上）

| 目标业务场景 | 必选模板组合 | 一键本地启动 | 不需要启动 |
| --- | --- | --- | --- |
| **A. 企业知识库 / 客服问答** | `MeowCore` + `MeowRAG` + `MeowWiki` + `MeowConsole` | `make up-kb` | `MeowHub`、`MeowVoice`、`MeowHarness` |
| **B. 严肃审批 / 业务自动化 SOP** | `MeowCore` + `MeowGate` + `MeowFlow` + `MeowRAG`/`MeowWiki` + `MeowConsole` | `make up-sop` | `MeowHub`、`MeowVoice` |
| **C. 高频分类 / 票据抽取 / 百万级批清洗** | `MeowCore` + `MeowGate`（可单独立项） | `make up-gate` | 其余所有重型 Agent 模板 |
| **D. 研发代码自治 / 深度调研交付** | `MeowCore` + `MeowHarness` + `MeowGate` + `MeowWiki` + `MeowConsole` | `make up-harness` | `MeowVoice`、`MeowHub` |
| **E. 语音客服 / 智能外呼 / 实时音视频陪练** | `MeowCore` + `MeowVoice` + `MeowRAG`/`MeowWiki` + `MeowFlow` + `MeowConsole` | `make up-voice` | `MeowHub`、`MeowHarness` |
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
