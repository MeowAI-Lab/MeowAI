# MeowRAG

企业级知识检索 / Agentic RAG 通用服务模板：通过同一套零重型框架领域内核，覆盖 **Stages 1–9 全链路生产级 RAG 工程能力与原子中台 API**，同时对外提供 **REST API（+ SSE/AG-UI）**、**标准 MCP Server（Streamable HTTP `/mcp` + `Stdio`）** 与 **离线运维 CLI**。

> [!NOTE]
> - 独立企业级 LLM Wiki 位于同级仓库 **[MeowWiki](../MeowWiki)**（端口 `:8020`），通过轻量解耦的 [wiki_client.py](src/meowrag/integrations/wiki_client.py)（`RemoteWikiHotBrainClient`）按需调用（保留 WeKnora `pre_boost_score` 拒答底线不变量，故障自动降级）。
> - 独立企业业务本体底座位于同级仓库 **[MeowOntology](../MeowOntology)**（端口 `:8050`），通过轻量解耦的 [ontology_client.py](src/meowrag/integrations/ontology_client.py)（`RemoteOntologyClient`）按需对接对象检索、多跳遍历、因果规则、L1/L2 动作门禁与 Text2SQL Schema Hints（零共享表、逐请求 JWT、Fail-Closed 动作校验）。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 阶段 / 能力模块 | 当前状态 | 核心模块与说明 |
| --- | --- | --- |
| **阶段 1 · 文档解析、清洗与异构分库** | `Production-Ready` | [hybrid_parser.py](src/meowrag/ingestion/parsers/hybrid_parser.py)（页级双指标探针、双栏重排、字号聚类标题树、DOCX 顺序保真、流式防 OOM）、[cleaner.py](src/meowrag/ingestion/cleaner.py)、[table_extractors.py](src/meowrag/ingestion/parsers/table_extractors.py)、[tabular_ingestor.py](src/meowrag/ingestion/tabular_ingestor.py)（FAQ 仅索引问题列 + 结构化目录双写）、[image_ingestor.py](src/meowrag/ingestion/image_ingestor.py)（冷热图片库 + 路线①/②）、`POST /v1/documents/upload` 二进制/ZIP 安全上传与 [external_kb.py](src/meowrag/integrations/external_kb.py) 标准 `POST /retrieval` 联邦接入。 |
| **阶段 2 · 切块策略与索引增强** | `Production-Ready` | [chunking.py](src/meowrag/ingestion/chunking.py)（CJK 递归切块、代码/LaTeX `overlap=0`、标题路径注入、表头与单位复制、步骤防腰斩）、[hierarchical_chunker.py](src/meowrag/ingestion/hierarchical_chunker.py)（Parent-Child / Sentence-Window / Doc Tree）、[semantic_chunker.py](src/meowrag/ingestion/semantic_chunker.py)、[enricher.py](src/meowrag/ingestion/enricher.py)（Contextual Retrieval / Q2P / Summary / Multi-Vector / NSP 合并）。 |
| **阶段 3 · Embedding 治理、存储与增量同步** | `Production-Ready` / `Local-Reference` | [embedding_guard.py](src/meowrag/ingestion/embedding_guard.py)（非对称 `document`/`query` 角色约束、启动 `"ping"` 维度探活、8 探针向量空间血统校验）、[reindex.py](src/meowrag/ingestion/reindex.py)（双写重刷与 CDC/DLQ 回放）、[sqlite_store.py](src/meowrag/storage/sqlite_store.py)、[postgres/store.py](src/meowrag/storage/postgres/store.py)（PG16 `pgvector`+FTS+RLS）与 [redis/streams.py](src/meowrag/storage/redis/streams.py)。 |
| **阶段 4 · 在线查询理解、路由与安全预过滤** | `Production-Ready` | [query_transform.py](src/meowrag/retrieval/query_transform.py)（Rewrite / Expand / Self-Query 单调收紧 / 受控 HyDE）、[query_intelligence.py](src/meowrag/retrieval/query_intelligence.py)（Multi-Query / Decomposition / 参数化过滤 AST）、[router.py](src/meowrag/harness/router.py)（实体/否定词/写意图免疫的高优 FAQ 短路）、强制 JWT 提取租户与索引层 Pre-Filtering。 |
| **阶段 5 · 多路混合召回、精排与后检索提纯** | `Production-Ready` | [bm25.py](src/meowrag/retrieval/bm25.py)（独立纯算法 `OkapiBM25Index`）、[advanced_scoring.py](src/meowrag/retrieval/advanced_scoring.py)（SPLADE/ColBERT 扩展协议）、[rerank.py](src/meowrag/retrieval/rerank.py) & [post_retrieval.py](src/meowrag/retrieval/post_retrieval.py)（去重 → Cross-Encoder 精排 → 截断前时效衰减 → MMR / RSE 二选一 → 上下文压缩 → `LongContextReorder` → Score Floor）。 |
| **阶段 6 · 上下文编排、接地生成与护栏** | `Production-Ready` | 固定前置 System Prompt + 静态工具数组保证 Prompt Cache 命中、[injection.py](src/meowrag/security/injection.py)（FIDES 128-bit 幂等 Nonce 围栏）、前置零 LLM 拒答门、[citation_gate.py](src/meowrag/retrieval/citation_gate.py)（逐字引用 + PII 占位等价 + 外链防外泄）、[nli_gate.py](src/meowrag/retrieval/nli_gate.py)（轻量化 NLI 数值/极性核验）与 [synthesizer.py](src/meowrag/harness/synthesizer.py)（Stuff / Refine / Compact / Tree Summarize）。 |
| **阶段 7 · 量化评测、排障与运营飞轮** | `Production-Ready` | [metrics.py](src/meowrag/evals/metrics.py)（Recall@K / Precision@K / MRR / NDCG@K / RAG Triad / RGB 抗噪拒答）、[diagnostics.py](src/meowrag/evals/diagnostics.py)（三步低召回排障漏斗 + P01–P12 故障矩阵）、[flywheel.py](src/meowrag/observability/flywheel.py)（反馈与盲区聚类）与 [runner.py](src/meowrag/evals/runner.py)（黄金集批量跑分 + RAGAS 导出 + Keep/Revert 棘轮 + `meowrag eval` CLI）。 |
| **阶段 8 · 高阶范式、GraphRAG、Text2SQL 与本体对接** | `Production-Ready` | [graph_rag.py](src/meowrag/storage/adapters/graph_rag.py)（路径剪枝 + 社区摘要 + `kb_graph_global` 工具）、[text2sql_rag.py](src/meowrag/retrieval/text2sql_rag.py) & [sql_track.py](src/meowrag/retrieval/sql_track.py)（ER/公式库 RAG + 零 `eval` Chain-of-Table + 多表 8 项静态 SQL 守卫）、[agentic_paradigms.py](src/meowrag/harness/agentic_paradigms.py)（CRAG / Self-RAG / 双触发 FLARE / TC-RAG 异常出栈）、[ontology_client.py](src/meowrag/integrations/ontology_client.py) 与 [training_export.py](src/meowrag/evals/training_export.py)（RAFT / Search-R1 离线数据集构造器）。 |
| **阶段 9 · 跨进程原子中台 API、条件 MCP 与运维 CLI** | `Production-Ready` | [router.py](src/meowrag/transports/rest/router.py)（纯检索 `POST /v1/retrieval` + External Knowledge `POST /retrieval`、文档探索 `GET /v1/documents/{id}`/`/outline`/`/content`、`POST /v1/documents/grep`、`POST /v1/tabular/ingest`、可开关原子 API `/v1/parse`·`/chunk`·`/rerank`·`/verify`·`/sql/query`·`/graph/global-search`）、[mcp/server.py](src/meowrag/transports/mcp/server.py)（条件注册 `kb_sql_query`/`kb_graph_global`）与 [cli.py](src/meowrag/cli.py)（`ingest`/`query`/`doctor`/`reindex`/`eval`/`export-training` + `--ontology-url`/`--aux-retriever`）。 |

## 核心设计红线

- **核心零重依赖**：`domain/` 与核心管道零重型框架依赖；`--extra pdf`、`--extra docling`、`--extra graph`、`--extra storage` 按需安装，缺库严格 Fail-Closed。
- **纵深安全与硬预算**：Per-Run `Fraction` Fail-Closed 硬预算（不重算 `reasoning_tokens`）、双端 Fail-Closed PII 脱敏、FIDES 污点围栏、JCS+Ed25519 双权威审批回执、OAuth 2.1/RFC 9728·8707 + DNS Rebinding 防护、外部 MCP Host SHA-256 防 Rug-Pull、3 级 Kill Switch。
- **零内置示例的纯净通用模板**：默认启动完全空白的租户实例；业务语料与结构化只读表统一由外部业务包通过 `ServiceContainer.create_local_offline(...)` 或 REST/MCP 摄取 API 注入。

## 快速开始

```bash
# 1. 同步本地开发与服务依赖（根目录 .python-version 锁定 uv 托管 Python 3.11.15）
uv sync --extra dev --extra security --extra server

# 2. 运行全量 125 项离线单测、契约测试、安全回归与双协议联调（零 API 费用、零 Docker）
uv run pytest -v
uv run ruff check src tests
uv run mypy src

# 3. 启动 HTTP 服务（可按需连接独立 MeowWiki :8020、MeowOntology :8050 或挂载 GraphRAG）
uv run meowrag serve 127.0.0.1 8000
uv run meowrag serve --wiki-url http://127.0.0.1:8020 --ontology-url http://127.0.0.1:8050 --aux-retriever graph_rag 127.0.0.1 8000

# 4. 离线运维 CLI（批量入库 / 纯检索排障 / 一键体检 / 黄金集评测 / 训练数据导出）与 MCP Stdio
uv run meowrag doctor
uv run meowrag ingest --path ./docs --sqlite-path .meowrag_state.db
uv run meowrag query "故障码排查" --search-only --sqlite-path .meowrag_state.db
uv run meowrag eval --help
uv run meowrag export-training --help
uv run meowrag mcp-stdio
```

研发宪法与实施记录详见 [AGENTS.md](AGENTS.md)、[PLANS.md](PLANS.md) 与 [incident_response.md](deploy/runbooks/incident_response.md)。
