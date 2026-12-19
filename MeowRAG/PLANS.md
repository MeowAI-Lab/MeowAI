# MeowRAG 实施计划活文档（ExecPlans）

## 目标与架构基线

构建企业级知识检索 / Agentic RAG 通用服务模板 `MeowRAG`：
- 零重型框架锁定（Python 3.11+ / Pydantic v2 内核 + FastAPI REST/SSE + FastMCP 2.x HTTP/Stdio）
- 双档存储（生产 PG16+Redis8+MinIO；本地零 Docker 内存/SQLite 替身）
- 4 个可选增强模块同时提供标准 Protocol 接口、插件骨架与可运行实现（Track A LLM Wiki / GraphRAG+PageIndex / Docling·MinerU 解析 / Track 0 只读 SQL 守卫）
- 纯净零业务示例通用模板：默认空库冷启动，外部业务包通过 `ServiceContainer.create_local_offline(initial_documents=..., initial_sku_rows=...)` 或 REST/MCP 摄取 API 注入自有语料与只读表

## Progress

- [x] **Architecture Plan Approved**: 完成覆盖 24 章 233 知识点与 44 仓库避坑的蓝图评审并确认全部 5 项决策。
- [x] **Phase 0（已完成）**：工程骨架、`AGENTS.md`/`PLANS.md`/`.agents/`、零依赖领域内核、Protocol 契约、`Fraction` 硬预算控制器、`MockLLMProvider`、本地零 Docker 内存存储替身、有界 `AgenticRAGLoop` + 4 步压缩 + `VerbatimCitationGate`、企业级厂商样例语料与离线单测闭环。
- [x] **Phase 1（已完成）**：PG16 (`pgvector`+FTS+RLS) + Redis 8 + MinIO、零 Docker 持久化 SQLite 替身、安全异步摄取（SSRF/Zip/EXIF/8 样本向量血统门禁/页级解析插件/租户公平队列+Lease+DLQ）、6 步精排 + 防 ReDoS Explorer + Track 0 8 项静态 SQL 守卫 + 4 套 Conformance 契约测试。
- [x] **Phase 2（已完成）**：双端 Fail-Closed PII 脱敏、Unicode/注入/FIDES 污点隔离与跨轮擦除、4 级双时间轴记忆与物理遗忘、JCS+Ed25519 双权威审批与 5 项原子续跑、3 级 Kill Switch/Capability Shedding、10-Hook Processor、System-1 路由器、SHA-256 `WorkflowJournal` 与单层只读子 Agent。
- [x] **Phase 3（已完成）**：FastAPI REST+SSE（`Last-Event-ID`/心跳/Abort/Steer/`fork_session`）与 FastMCP 4.x（Streamable HTTP `/mcp` + `Stdio` + 50s 分段续等 + OAuth 2.1/RFC 9728·8707 + DNS Rebinding 防护 + 外部 MCP Host 防 Rug-Pull）双协议共享单 `lifespan` 联调通过。
- [x] **Phase 4（已完成）**：OTel GenAI 可观测（`MaybeHallucinated` 标签守卫、`SERVER` 单侧计费、流式 `UNSET`、`metadata_only`、尾部采样、`$/completed task`）、离线 2 阶段安全审计、防作弊评测飞轮（检索四指标、精确 `pass@k`/`pass^k`、128-bit Nonce 去偏裁判、Verifier 4 探针、6 类系统脏数据对抗集 + 黄金集 + Holdout、Promptfoo、Macro Evals）、同镜像 `Dockerfile` + Nginx + K8s + Runbook + 无头隔离 CI。
- [x] **Phase 5（已完成）**：补齐全部 4 个可选增强模块可运行实现（Track A `KnowledgeWikiCompiler` + 70% 防缩水合并 + Linter + PageRank `DocMap`、`LightweightGraphRAGRetriever` + `PageIndexTreeRetriever`、`HybridDocumentParser`、`SafeReadOnlySQLTrack`），接入 `ServiceContainer` 与 `/v1/wiki/*` 接口并通过全量 10 条交付门禁终验。
- [x] **Wiki 升级 W1（已完成）**：独立三层数据内核（`models.py` 防 Alias-Bomb YAML + `human-locked` 锁定块）、不可变 `raw/` 守卫（`fnmatch` + `is_relative_to` + 255 字节 UTF-8 文件名）、零向量 SQLite WAL + FTS5（CJK Bigram + 精确型号）权威存储与 PG16 RLS Schema、双向 Obsidian Vault 导出/人工回导同步器。
- [x] **Wiki 升级 W2（已完成）**：5 步扇出编译（按 ACL 密级域隔离防跨角色实体页污染）与源删级联撤回、BM25 强信号短路 + 4 信号 `[[wikilinks]]` 2 跳图谱 + 3 阶渐进 0-RAG 问答与 `file-back`、双层 Linter（三段式自愈提示 + 去 `index.md` 孤页 + `AutoFix` + `sweep_reviews`）及夜间 `Dreaming`。
- [x] **Wiki 升级 W3（已完成）**：独立 20 个 `/v1/wiki/*` REST、标准 Wiki MCP Server（默认 6 只读 + `--allow-wiki-write` 3 受控写 Tools + `wiki://` Resources/Templates + 4 Prompts）、`SKILL.md` ZIP 反向导出、`.agents/skills/meow-wiki/SKILL.md` 与 `--mode wiki-only | hybrid | rag-only`。
- [x] **Wiki 升级 W4（已完成）**：Wiki 级安全加固（L2 编辑提案接入 JCS+Ed25519 + Pinned Key 5 项原子续跑端点 `POST /v1/wiki/approvals/{ticket_id}/resume`、`ModelContextHandleRegistry` `strip_orphan_handles`、全链路存在性侧信道验证）与 `PluginWikiBoost` 双轨联动（`WikiHotBrainRetriever` 将上层 Wiki 热脑直连 `SixStepRerankPipeline`）。
- [x] **Wiki 升级 W5（已完成）**：OTel Wiki 指标与白名单、Wiki 0-RAG 基准框架、5 项硬 KPI 评测器 + Verifier 5 探针及全量 CI 门禁终验。

## Surprises & Learnings

- **2026-12-17（Phase 2 实测）**：在工具消息上做 NFKC 归一化会把中文全角标点 `：` 转为半角 `:`，若 `VerbatimCitationGate` 未对称执行 NFKC，会导致真实引用被误判拒答；已将 `VerbatimCitationGate` 升级为对称 NFKC 归一化，并对工具 JSON 正文仅剔除不可见零宽/BiDi 控制符以保持原文标点完整。
- **2026-12-17（Phase 3 实测）**：FastMCP 4.2.8 要求 `cache_scope="private"` 必须搭配显式正数 `cache_ttl`（否则启动 Fail-Fast 抛 `ValueError`），同时 MCP SDK v2 将注解属性统一为 `read_only_hint`/`destructive_hint`；FastAPI 在工厂函数内使用 `Annotated[T, Depends(...)]` 别名时须避免 `from __future__ import annotations` 导致局部别名求值失败。
- **2026-12-17（Wiki W2 实测）**：当受限密级文档（如仅 `finance` 可见的底价表）提及公开产品型号（`ITEM-100`）时，绝不可扇出合并到公开实体页（否则既会收窄公开页 ACL 锁死普通工程师，又可能把财务底价揉进公开摘要）；已通过按 ACL 域路由至独立密级子页（`entities/<sku>--finance_sales_director`）从架构层根治。
- **2026-12-17（Wiki W5 实测）**：SQLite FTS5 的 `bm25(wiki_pages_fts, ...)` 按列位置映射（含 `UNINDEXED` 的 `tenant_id` 与 `slug`），须显式传满 5 个列权重 `(0.0, 0.0, 3.0, 2.5, 1.0)`；同时在 `store.py` 改用 IDF 加权精确词（连字符型号/英文词/中文双字 Bigram，剔除中文单字噪声）计算覆盖率，并在 `search.py` 践行 `SurfSense` 绝对分保留混合融合（`0.75 * norm_fts + 0.25 * norm_graph` + 高信号种子下限 `>= max(0.15, top1 * 0.40)`）替代纯秩 RRF 后，20 题系统 0-RAG 基准一次性从 18/20 提升至 **20/20 (`pass^3 = 1.0`)**。

## Decision Log

- **2026-12-17**: 确认主栈为 Python 3.11+（FastAPI + FastMCP 2.x + Pydantic v2），采用 `uv` 管理依赖并启用 7 天供应链冷却窗口。
- **2026-12-17**: 确认双档存储策略（生产 PG16+Redis8+MinIO，本地零 Docker 内存/SQLite 替身），确保离线零费用 CI 与秒级本地迭代。
- **2026-12-17**: 确认 4 个可选增强模块均按“标准 Protocol + 插件骨架 + 可运行实现”交付，关闭开关时主干零额外重依赖。
- **2026-12-19（零示例纯模板净化）**：剥离全部内置演示语料与样本 `.jsonl`，`MeowRAG` 回归纯粹零示例企业级服务模板；领域语料统一由外部独立业务包按契约注入。

## Outcomes

- **Phase 0 验收通过（2026-12-17）**：
  - `uv sync --extra dev` 成功生成 `uv.lock`（含 `exclude-newer = "7 days"` 供应链冷却锁）。
  - `uv run pytest -v`：15/15 全绿（0.09s，零 API 费用、零 Docker）。
  - `uv run ruff check src tests`：0 错误；`uv run mypy src`（strict）：22 个源码文件 0 错误。
- **Phase 1 验收通过（2026-12-17）**：
  - 落地 `docker-compose.yml`（PG16 `pgvector` + Redis 8 + MinIO）、PG16 RLS Schema & 生产适配器、`RedisEventStore`、`LocalFileBlobSpillStore` 及零 Docker 持久化 `SQLiteKnowledgeStore`。
  - 落地安全摄取管道（DNS-Pinning SSRF、Zip-Slip/Bomb、EXIF/PDF 脱敏、8 样本 `VectorSpaceProvenanceGate`、可运行 `HybridDocumentParser` 插件与带租户公平轮询/Lease 防脑裂/SHA-256 跳过/DLQ 的 `IngestionWorker`）。
  - 落地 `SixStepRerankPipeline`（RRF → Rerank → 截断前时效衰减 → MMR → `LongContextReorder` → Score Floor）、防 ReDoS `SafeDocumentExplorer` 及可运行 Track 0 `SafeReadOnlySQLTrack`（8 项静态 SQL 守卫 + 可注入只读 SKU 表）。
  - `uv run pytest -v`：27/27 全绿（0.16s）；`uv run ruff check src tests`：0 错误；`uv run mypy src`（strict）：37 个源码文件 0 错误。
- **Phase 2 验收通过（2026-12-17）**：
  - 落地双端 Fail-Closed PII 脱敏网关（模型占位符 + 人工审批 UI 不可逆脱敏 + 故障阻断）、Unicode/BiDi/注入防线与 FIDES 128-bit Nonce 污点围栏、跨轮 ACL 撤权擦除、3 级 `RuntimeControlPlane`、JCS (RFC 8785) + Ed25519 双权威密码学回执 + Pinned Key 注册表与 5 项原子续跑。
  - 落地 4 级双时间轴 `PersistentMemoryStore`（多语言临时短语门控 + Upsert/Supersede + 物理遗忘回执）、`System1Router`（实体守卫 FAQ 短路 + 冲突门 + 拒识门）、`ProcessorPipeline` + `ProviderHistoryCompatProcessor`、SHA-256 `WorkflowJournal` 防 `interrupt()` 双扣与单层只读 `ReadOnlySubagentRunner`。
  - `uv run pytest -v`：35/35 全绿（0.26s）；`uv run ruff check src tests`：0 错误；`uv run mypy src`（strict）：49 个源码文件 0 错误。
- **Phase 3 验收通过（2026-12-17）**：
  - 落地共享 `ServiceContainer`（含 `SessionStore` 无损 `fork_session` 与 `ActiveRunRegistry` Hard Abort / Interactive Steer）、`BearerAuthVerifier`（RFC 9728 发现 + RFC 8707 `aud` 强校 + 禁 Token Passthrough）与 `DNSRebindingGuardMiddleware`。
  - 落地 REST API + SSE/AG-UI（`X-Accel-Buffering: no`、`: ping` 心跳、`Last-Event-ID` 断点续传、UI 侧 PII 脱敏、管理面 RBAC Kill Switch/热降级）与 FastMCP 4.2.8 Server（Streamable HTTP `/mcp` + `Stdio` + `kb_search`/`kb_outline`/`kb_fetch`/`kb_grep`/`kb_ask` + 50s 分段续等游标 + 32KB UTF-8 截断 + Resources/Prompts + 外部 MCP Host SHA-256 防 Rug-Pull）。
  - `uv run pytest -v`：38/38 全绿（0.95s，0 告警）；`uv run ruff check src tests`：0 错误；`uv run mypy src`（strict）：58 个源码文件 0 错误。
- **Phase 4 验收通过（2026-12-17）**：
  - 落地 `GenAITelemetryRecorder`（`MaybeHallucinated` 折叠、`SERVER` 单侧计费、流式 `UNSET`、默认 `metadata_only` 脱敏、尾部采样与 `$/completed task`）与离线 2 阶段安全审计 `run_two_stage_security_audit`。
  - 落地防作弊评测库（`recall_at_k`/`precision_at_k`/`mrr`/`ndcg_at_k`、精确 `pass_at_k`/`pass_pow_k`、128-bit Nonce 去偏裁判+A/B 交换+Cohen's Kappa、Verifier 4 探针、Macro Evals 4 层归因与 Keep/Revert 棘轮）及 Promptfoo 配置。
  - 落地生产交付包（同镜像 `Dockerfile`、Nginx 禁缓冲配置、K8s Deployment/并发 HPA/零信任 NetworkPolicy、应急 Runbook 与双 Job 隔离无头 CI）。
  - `uv run pytest -v`：42/42 全绿（1.20s，0 告警）；`uv run ruff check src tests evals`：0 错误；`uv run mypy src`（strict）：63 个源码文件 0 错误。
- **Phase 5 终验通过（2026-12-17）**：
  - 全部 4 大可选增强模块均提供标准 Protocol 接口 + 可运行实现并接入 `ServiceContainer` 与 REST `/v1/wiki/compile|lint|docmap`。
  - `uv run pytest -v`：45/45 全绿（1.34s，0 告警）；`uv run ruff check src tests evals`：0 错误；`uv run mypy src`（strict）：68 个源码文件 0 错误。
  - 第 24 章 10 条交付验收门禁全部绿灯闭环。
- **Wiki 升级 W1 验收通过（2026-12-17）**：
  - 落地零向量 Wiki 三层数据内核（`models.py`、`raw_store.py`、`store.py`、`pg_schema.sql`、`vault.py`），完整修复 YAML Alias-Bomb、`fnmatch` 敏感排除、路径前缀绕过、`human-locked` 篡改与反向链接存在性侧信道泄露。
  - `uv run pytest -v`：48/48 全绿（1.02s，0 告警）；`uv run ruff check src tests evals`：0 错误；`uv run mypy src`（strict）：72 个源码文件 0 错误。
- **Wiki 升级 W2 验收通过（2026-12-17）**：
  - 落地 `WikiIngestEngine`（5 步扇出编译、按 ACL 域隔离防污染、Mermaid 规范化、冲突标 `contested` 入审与源删级联 `retract_source`）、`WikiSearchEngine`（BM25 强信号短路 + 4 信号 `[[wikilinks]]` 2 跳图谱 + RE2 + 模糊 slug 自纠 + PageRank `DocMap`）、`WikiQueryEngine`（100% 脱离 RAG 的 3 阶问答 + `VerbatimCitationGate` + 争议/过期警示 + `file-back`）、`WikiLinter`（三段式自愈提示 + 去 `index.md` 孤页 + `AutoFix` + `sweep_reviews`）与 `WikiDreamingEngine`（`biz_date` 防重入 + `dry_run=True` 安全默认 + PII/瞬态过滤）。
  - `uv run pytest -v`：51/51 全绿（1.09s，0 告警）；`uv run ruff check src tests evals`：0 错误；`uv run mypy src`（strict）：77 个源码文件 0 错误。
- **Wiki 升级 W3 验收通过（2026-12-17）**：
  - 落地独立零向量 `WikiService`、`export_wiki_skill_zip`（反导出 `SKILL.md` + `references/` ZIP）、20 个 `/v1/wiki/*` REST 端点、标准 Wiki MCP Server（默认 6 只读 + `--allow-wiki-write` 3 受控写 + `wiki://` Resources/Templates + 4 Prompts）、`--mode wiki-only | hybrid | rag-only` CLI 及 `.agents/skills/meow-wiki/SKILL.md`。
  - 升级 `WikiIngestEngine` 章节级实体扇出捕获（命中标题自动纳入完整章节正文与排查步骤）。
  - `uv run pytest -v`：53/53 全绿（1.56s，0 告警）；`uv run ruff check src tests evals`：0 错误；`uv run mypy src`（strict）：81 个源码文件 0 错误。
- **Wiki 升级 W4 & W5 终验通过（2026-12-17）**：
  - **W4**：落地 `ModelContextHandleRegistry`（`handles.py` 防悬空 handle）、`WikiHotBrainRetriever`（`rag_bridge.py` 实现 `PluginWikiBoost` 双轨热脑联动并接入 `ServiceContainer` `aux_retriever="wiki_hot_brain"`）、`WikiService.resume_approved_edit` 与 `POST /v1/wiki/approvals/{ticket_id}/resume`（JCS+Ed25519 + Pinned Key 5 项原子校验，篡改/过期/重放统一拒绝为 HTTP 403）。
  - **W5**：扩展 `GenAITelemetryRecorder`（`REGISTERED_WIKI_OPS` 与 `record_wiki_span`），落地 `evaluate_wiki_five_kpis` 与 `run_wiki_verifier_five_probes`（`wiki_eval.py`）以及回归评测门禁。
  - **全量终验**：`uv run pytest -v` **56/56 全绿（1.68s，0 告警）**，20/20 系统 0-RAG 基准 `pass^3 = 1.0`、`avg_hops <= 5.0`、`lint_issues = 0`、5 项硬 KPI 与 Verifier 5 探针全绿；`uv run ruff check src tests evals` 0 错误；`uv run mypy src`（strict）**84 个源码文件 0 错误**。
- **D3 架构彻底解耦（2026-12-18）**：
  - 将内嵌 LLM Wiki 完整拆分迁移至同级独立模板 **[MeowWiki](../MeowWiki)**（端口 `:8020`），并彻底移除 `src/meowrag/wiki/`、`wiki_router.py`、`wiki_server.py`、`wiki_eval.py` 与旧内嵌测试。
  - 新增解耦外部适配器 `src/meowrag/integrations/wiki_client.py`（`RemoteWikiHotBrainClient`），实现 `GraphOrTreeRetrieverProtocol`、保留 WeKnora `pre_boost_score` 拒答底线并在 `SixStepRerankPipeline` 强检、外部 Wiki 不可达时自动降级跳过不拖垮主 RAG。
  - **瘦身后终验**：`uv run pytest -v` **45/45 全绿**，`uv run ruff check src tests` **0 错误**，`uv run mypy src`（strict）**68 个源码文件 0 错误**。
