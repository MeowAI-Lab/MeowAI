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
- **Phase A 解析与安全摄取加固（2026-12-23）**：
  - 修复 `HybridDocumentParser` DOCX 表格脱离章节（按 `<w:body>` 顺序交错解析并探测无样式标题锚点）、PDF 表格区域 bbox 去重与阅读顺序交错、以及 `fitz`/`python-docx` 解析 `asyncio.to_thread` 非阻塞化。
  - 升级 `chunk_markdown_document` 提取 `<!-- page:N -->` 回填 `Chunk.page_no` 并剥离注释，支持超长表复制表外计量单位与表头、HTML `<table>` 保护与编号步骤防腰斩。
  - 新增二进制/ZIP 上传端点 `POST /v1/documents/upload`（流式 413 限流 + `safe_extract_zip_bytes` + ACL 防越权），`IngestionWorker` 自动清除隐藏控制符并在命中间接注入时自动降级 `TaintLevel.UNTRUSTED`，无 `fitz` 时 PDF 元数据剥离改用等长空格保留 `xref` 偏移。
- **Phase B 版面还原、清洗、复杂表与流式持久化（2026-12-23）**：
  - 新增独立清洗器 `ingestion/cleaner.py`（标准库结构化 HTML→Markdown 并保留合并单元格 HTML `<table>`、跨页页眉/页脚/页码/水印与目录/版权页过滤、`.tex` 源码直解）及复杂表格插件 `ingestion/parsers/table_extractors.py`（`PyMuPDFTableExtractor`、`PdfPlumberTableExtractor` 自动 lattice/stream、`format_merged_cells_html`）。
  - 升级 `HybridDocumentParser` 支持双指标页级探针（字符数 + 大图面积占比）、双栏 `Δx` 重排、字号聚类 H1/H2/H3、`.pptx` 源格式优先钩子与 `StreamingDocumentParserProtocol.iter_parse_pages()` 逐页流式防 OOM。
  - `IngestionWorker` 从存储预热旧 Chunk 向量实现重启后增量复用；`ServiceContainer.startup()` 接入 8 探针 `VectorSpaceProvenanceGate` 持久化基线自检。
- **Phase C 表格/FAQ 分库、标量过滤、Track 0 SQL 闭环与标准联邦检索（2026-12-23）**：
  - 新增 `ingestion/tabular_ingestor.py`：FAQ 模式按行切分且仅向量化问题列（防长答案稀释相似度，同步预热 `System1Router` 公开 FAQ 缓存）；目录模式自动提取数值/字符串标量列至 `Chunk.metadata["attrs"]`。
  - 升级 `retrieval/query_intelligence.py` 过滤 AST 支持受控 `attr.<key>` 数值/标量预过滤与 PG/SQLite 参数化 SQL 编译；在 `AgenticRAGHarness` 中静态接入只读 `kb_sql_query` 工具（受 8 项 SQL 守卫与逐字引用校验保护）。
  - 新增标准 External Knowledge API 客户端 `integrations/external_kb.py`（`POST /retrieval`，SSRF + 独立 Key + 熔断降级 + `pre_boost_score`）并升级 `OptionalPluginRegistry.federated_retrievers` 支持多源并发联邦召回。
- **Phase D 多模态图片入库双路线与冷热分层图片库（2026-12-23）**：
  - 扩展 `ImageAssetRef`、`Citation.image_assets`、`MediaAssetStore` 与 `MultimodalEmbeddingProvider` Protocol，并落地防路径穿越的 `InMemoryMediaAssetStore` / `LocalFileMediaAssetStore`。
  - 新增 `ingestion/image_ingestor.py`：支持 DOCX/PDF 抽图 → 可选预处理钩子（纠偏/去红章）→ EXIF 剥离 → 路线 ①（存媒体库 + VLM 文本化向量入库 + 结构化 `image_url` 引用，严守 `VerbatimCitationGate` 防外泄红线）与路线 ②（跨模态以图搜图），以及实现 `GraphOrTreeRetrieverProtocol` 的冷热分层 `TieredImageLibrary`。
- **Stage 2 切块策略与索引增强全量落地（Phase 2A–2D，2026-12-24）**：
  - Phase 2A：统一 `seeding.py`/`memory_store.py`/`postgres/store.py` 三端 `index_text`；修复 PG `plainto_tsquery` 全 AND 召回坑为安全 OR `to_tsquery` 并新增 `ensure_hnsw_index`；标量 `metadata_filter` 下推三套存储 `search_hybrid` 索引层预过滤；`OpenAICompatibleRAGEmbedding` 启用非对称 `role` 前缀/分批/截断；双语 8 探针 + `query` 角色血统门禁；`chunking.py` 补齐 Python AST 函数/类边界切分、LaTeX 原子保护（强设 `overlap=0`）、块间 prose 重叠、中文逗号次级拆分与跨页续段选项。
  - Phase 2B：新增 `ingestion/hierarchical_chunker.py`（Parent-Child 父子块、Sentence-Window 句子窗口与 `expand_retrieved_context` 自动去重折叠展开），接入 `IngestionWorker` 与 `AgenticRAGHarness`。
  - Phase 2C：新增 `ingestion/enricher.py`（带 `prompt_cache_key` 复用的 `ContextualRetrievalEnricher`、`SummaryIndexingEnricher`、`Q2PMultiVectorEnricher` 1:N Multi-Vector 与 `CompositeChunkEnricher`）；`IngestionWorker` 自动联动图/树辅助索引器；`PageIndexTreeRetriever`/`LightweightGraphRAGRetriever` 新增 `rebuild_from_store` 重启重建与安全跨角色社区分桶。
  - Phase 2D：新增 `ingestion/semantic_chunker.py`（`SemanticChunker` 句向量谷值切分与 `CoherenceSegmentMerger` 可插拔 NSP 跨段合并）及 `SQLiteKnowledgeStore` `full_authorized` 全授权稠密扫描模式。
- **Stage 3 Embedding、存储选型与增量同步全量落地（Phase 3A–3D，2026-12-24）**：
  - Phase 3A：将 `validate_embedding_provider` 归口至 `embedding_guard.py` 并在 `ServiceContainer.startup()` 无条件强制执行；新增生成/推理模型误配拦截与 8 探针各向异性坍缩检测；补齐 PG16 `store_metadata`/`get_document_chunks`/RLS `admin`/HNSW 查询参数；移除 REST 重复辅助索引并补全 `DELETE` 全量联邦索引与独立向量库清理；三端保留未归一化原始匹配分。
  - Phase 3B：新增 `RedisStreamIngestionQueue`（`XREADGROUP`/`XAUTOCLAIM`/DLQ Stream）；Worker 支持 DLQ 原始字节落盘保护（`raw_blob_uri`）、告警钩子与 `replay_dlq_job`；REST 新增 `async_mode` 与 `/v1/admin/ingestion/dlq` 查看/重放端点；修复 `local_blob.py` 并发临时文件名冲突并支持生产容器持久化目录。
  - Phase 3C：`OpenAICompatibleRAGEmbedding` 支持 `prefix`/`gemini_task_type`/`input_type` 3 种非对称协议；SQLite 升级为向下兼容的紧凑 `float32` BLOB 向量存储；新增 `storage/blob/s3_blob.py`（S3/MinIO 适配器）与 `System1Router` Redis 8 分布式热 FAQ 镜像/失效钩子。
  - Phase 3D：新增 `ingestion/reindex.py` 与 `meowrag reindex` 蓝绿全量重刷 CLI，以及 `evals/metrics.py` 中 SimANS 过渡环困难负例三元组挖掘出口。
- **Stage 4 在线查询理解、路由与安全前置过滤全量落地（Phase 4A–4D，2026-12-24）**：
  - Phase 4A：统一 `RequestContext.can_access_roles` 与 `SQLiteKnowledgeStore._sql_acl_clause` 的同租户 `admin` 语义；过滤 AST `contains` 补齐 SQL LIKE 通配符转义（`ESCAPE '\'`）与 `updated_at` ISO-8601 预校验；GraphRAG / PageIndex / ExternalKnowledgeAPIClient 与 `loop.py` 补齐 `category`/`metadata_filter`/`X-Meow-Acl-Roles` 前置下推；打通 `QueryPlanner` 原始问句锚定（`build_retrieval_queries`）与 `asyncio.gather` 并行 RAG-Fusion；打通 `System1Router` 6 路路由到 `ServiceContainer` 与 `AgenticRAGHarness`。
  - Phase 4B：新增独立模块 `retrieval/query_transform.py`（`QueryRewriter` 多轮指代消解与口语纠偏、`QueryExpander` 领域同义词典扩展、`SelfQueryExtractor` 自然语言→参数化 `FilterGroup` 且严格 `AND` 单调收紧、`HyDEGenerator` 概念问答假设文档生成与精确编号/微调模型防误触发门禁），全面集成至 `QueryPlanner` 与 `RetrievalLedger`。
  - Phase 4C：加固 `System1Router` 语义缓存全部红线（`is_faq_cache_eligible` 拦截否定词/写意图/订单流水号/实时库存/个性化/过滤请求、本地条目短 TTL、可选向量余弦 `≥ 0.93` 与 Redis 8 `route_async` 双向回源读取），并在 `execute_query()` 入口短路前强制执行直接提示注入校验。
  - Phase 4D：MCP `kb_search`/`kb_ask` 对齐 `metadata_filter` 与并行多子查询；`SessionStore.get_authorized_history()` 挂接 `scrub_revoked_evidence` 实现跨轮次权限撤销自动擦除，REST `/v1/query` 与 `/v1/query/stream` 自动透传 `session_id`；`config.py` 新增 Stage 4 配置项。
- **Stage 5 多路混合召回、精排与后检索提纯全量落地（Phase 5A–5D，2026-12-24）**：
  - Phase 5A：修复 `SixStepRerankPipeline` 降级回退 RRF 时批内归一化导致 `score_floor` 失效的隐患（检查 `raw_dense_cosine`/`raw_lexical_score` 真实信号），支持可配置送排池上限与 `max_chunks_per_doc`；修复 `HttpRAGReranker` 喂完整正文（防 FAQ/Q2P 丢失答案语义）+ 非法分保护与 Sigmoid logit 归一化；`apply_recency_decay` 补齐 naive datetime UTC 安全归一化与 `recency_exempt` 经典文档豁免；增强 `MockRerankerProvider` 精确符号与否定极性冲突感知。
  - Phase 5B：新增独立模块 `retrieval/post_retrieval.py`，完整闭环 6 步后检索提纯严格协作顺序：① 前置内容去重/压池 `deduplicate_candidates` → ② Cross-Encoder 精排 → ③ 截断前时效衰减 → ④ 向量融合 MMR（`mmr_select_hybrid`）或长文档 RSE 连续段动态缝合（`extract_relevant_segments`）→ ⑤ 按需引用保真抽取式压缩（`compress_evidence_context`，100% 兼容 `VerbatimCitationGate` 且保留 `kb_fetch` 全文展开）→ ⑥ `LongContextReorder`。
  - Phase 5C：新增独立模块 `retrieval/advanced_scoring.py`，提供零重依赖的 `SparseVectorProvider`/`LearnedSparseRetriever`（SPLADE / BGE-M3 稀疏词权通道，含严格前置过滤）与 `TokenVectorProvider`/`colbert_maxsim_score`/`ColBERTLateInteractionReranker`（ColBERT Token 级 MaxSim 晚交互精排器）。
  - Phase 5D：新增 Stage 5 `RAGSettings` 配置项并贯通 `ServiceContainer`、`AgenticRAGHarness` 与 `ChunkHandleRegistry`。
- **2026-12-24（Stage 6 上下文编排、接地生成与防幻觉/防注入护栏 Phase 6A–6D）**：
  - Phase 6A：`UnicodeAndInjectionProcessor` 按 `tool_call_id` 缓存稳定 128-bit Nonce 幂等围栏（消除多轮 Prompt Cache 击穿）+ 全量外源数据边界声明 + 闭合标签逃逸与注入正则加固；`VerbatimCitationGate` 修复 PII 占位符引用误杀、新增陌生外链与危险 URI 拦截、防极短停用词投机引用与 `page_no`/`line_range`/`image_assets` 自动回填；`OpenAICompatibleRAGModel` 支持 JSON `answer` 解包与行内编号引用解析。
  - Phase 6B：新增前置零 LLM 拒答门（`enable_pre_llm_refusal_gate`，精排低于 `score_floor` 零调用直接短路拒答）；新增独立轻量 NLI 忠实度门禁 [nli_gate.py](src/meowrag/retrieval/nli_gate.py)（数字/代码篡改检测、否定极性翻转拦截 + 可插拔 `NLIEntailmentProvider`）。
  - Phase 6C：新增独立多模式长证据响应合成器 [synthesizer.py](src/meowrag/harness/synthesizer.py)（`stuff` / `refine` / `compact` / `tree_summarize` / `auto`），全流程守恒 Prompt Cache、硬预算与逐字+NLI 双门禁。
  - Phase 6D：补齐 `compaction.py` Step 3 `micro_compact_tool_history` 与中英混排精确 Token 估算（含 `thinking_blocks`），贯通多轮历史注入、控制面 Tier-3 开关（`forced_fallback_model` / `force_human_escalation`）与 Stage 6 `RAGSettings`。
- **2026-12-24（Stage 7 量化评测、故障排障与持续运维飞轮 Phase 7A–7D）**：
  - Phase 7A：扩展 [metrics.py](src/meowrag/evals/metrics.py) 支持分级 `ndcg_at_k`、Judge 防闭合标签逃逸、生成侧 **RAG Triad**（`faithfulness_score`/`answer_relevance_score`/`context_precision_score`）、**RGB 四维鲁棒性** 与 **ARES 95% 统计置信区间**；统一 [audit.py](src/meowrag/observability/audit.py) PII 扫描规则并补全 [telemetry.py](src/meowrag/observability/telemetry.py) `kb_sql_query` 白名单、`p95/p99` 及 `summary()`。
  - Phase 7B：增强 `RetrievalLedger`（`recall slice` 原始分、丢弃统计、Prompt 摘要）；新增独立诊断模块 [diagnostics.py](src/meowrag/evals/diagnostics.py)（低召回三步排障漏斗 + 12 类标准故障矩阵 `P01–P12`）并升级 [macro_evals.py](evals/macro_evals.py)。
  - Phase 7C：新增运营自进化飞轮 [flywheel.py](src/meowrag/observability/flywheel.py)（持久化 `FeedbackStore`、自动知识盲区聚类 `cluster_knowledge_blind_spots`、黄金集导出），将 `telemetry` 与 `flywheel` 接入 `ServiceContainer.execute_query()`，新增 5 个薄运维/反馈 REST 端点。
  - Phase 7D：新增统一黄金集跑分器 [runner.py](src/meowrag/evals/runner.py)（兼容 RAGAS JSONL 导出与 Keep/Revert 棘轮）与 `meowrag eval` CLI 子命令。
- **2026-12-24（Stage 8 独立 MeowOntology + Okapi BM25 + 高阶 Agentic 范式 Phase 8A–8E）**：
  - 独立平级项目：`MeowOntology`（`:8050`，四元组对象/有向关系/因果规则/L1-L2 动作绑定 + SQLite WAL + FastAPI），`MeowRAG` 经 [ontology_client.py](src/meowrag/integrations/ontology_client.py) 零耦合接入。
  - Phase 8A–8B：新增独立 Okapi BM25 模块 [bm25.py](src/meowrag/retrieval/bm25.py)；升级 [graph_rag.py](src/meowrag/storage/adapters/graph_rag.py) 路径剪枝防爆炸并在 `loop.py` 暴露 `kb_graph_global`；新增 [text2sql_rag.py](src/meowrag/retrieval/text2sql_rag.py)（ER/公式库 RAG + `ChainOfTableExecutor`）并扩展 `SafeReadOnlySQLTrack` 多宽表注册。
  - Phase 8C & 8E：新增 [agentic_paradigms.py](src/meowrag/harness/agentic_paradigms.py)（CRAG 状态机、Self-RAG 四维自省、双触发 FLARE、TC-RAG 栈式异常出栈清脏上下文并接入 `loop.py`）与 [training_export.py](src/meowrag/evals/training_export.py)（RAFT / Search-R1 离线样本构造器）。
- **2026-12-24（Stage 9 跨进程原子 REST API + 条件 MCP 扩展 + 运维 CLI 补全 Phase 9A–9C）**：
  - Phase 9A：新增 `ServiceContainer.retrieve_evidence()` 与 REST 纯检索（`POST /v1/retrieval` + External Knowledge 兼容 `POST /retrieval`）、文档只读探索（`GET /v1/documents/{doc_id}`、`/outline`、`/content`、`POST /v1/documents/grep`）及表格/FAQ 专用入库（`POST /v1/tabular/ingest`）。
  - Phase 9B：新增可开关原子能力 API（`POST /v1/parse`、`/v1/chunk`、`/v1/rerank`、`/v1/verify`、`/v1/sql/query`、`/v1/graph/global-search`，由 `enable_atomic_apis` 控制）与条件注册 MCP 工具（`kb_sql_query`、`kb_graph_global`）。
  - Phase 9C：升级 `cli.py`（`serve`/`mcp-stdio` 增补 `--ontology-url` 与 `--aux-retriever`；新增 `ingest`、`query`、`doctor`、`export-training` 离线运维子命令）。
