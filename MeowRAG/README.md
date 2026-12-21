# MeowRAG

企业级知识检索 / Agentic RAG 通用服务模板：通过同一套零重型框架领域内核，同时对外提供 **REST API（+ SSE/AG-UI）** 与 **标准 MCP Server（Streamable HTTP `/mcp` + `Stdio`）**。

> [!NOTE]
> 独立企业级 LLM Wiki 现已完整拆分至同级仓库 **[MeowWiki](../MeowWiki)**（端口 `:8020`）。`MeowRAG` 通过轻量解耦的 [wiki_client.py](src/meowrag/integrations/wiki_client.py)（`RemoteWikiHotBrainClient`）按需调用外部 `MeowWiki` 实现“上层 Wiki 热脑 + 下层 Hybrid RAG”双轨融合（保留 WeKnora `pre_boost_score` 拒答底线不变量，且外部 Wiki 宕机时自动降级跳过）。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| 租户/ACL 预过滤、JWT/RBAC、SQL 隔离、Kill Switch、SSRF 防护 | `Production-Ready` | 通过 HTTP 负向安全门禁与零域泄漏校验。 |
| OpenAI-Compat Chat / Embedding / Rerank HTTP 适配、真实 PDF/DOCX/Docling/远端 MinerU 解析插件 (`MEOWRAG_PARSER_MODE`)、`MeowRAG ↔ MeowWiki` 独立受众 JWT 桥、GraphRAG 社区摘要与 PageIndex 嵌套树束搜索 | `Production-Ready` | 按需安装可选 extras：`--extra pdf`、`--extra docling`、`--extra graph`；缺解析库时严格 Fail-Closed。 |
| PG16 (`pgvector`+FTS+RLS) + Redis 8 Streams 生产装配 (`ServiceContainer.create_from_settings`) & SQLite WAL 本地持久化 | `Production-Ready` / `Local-Reference` | 配置 `DATABASE_URL`/`REDIS_URL` + `uv sync --extra storage` 自动切 PG16+Redis8；零配置默认本地 SQLite/Memory。 |

## 核心特性

- **零框架领域内核**：Python 3.11+ / Pydantic v2 纯异步单一实现，FastAPI 与 FastMCP 4.x 仅作最薄协议适配层并共享单 `lifespan`。
- **双档存储**：生产环境 `PostgreSQL 16 (pgvector + FTS + RLS) + Redis 8 + MinIO`（[docker-compose.yml](docker-compose.yml)）；本地开发与 CI 内置零 Docker `InMemoryKnowledgeStore` 与持久化 `SQLiteKnowledgeStore`，共享 4 套 Conformance 契约测试。
- **双引擎检索 + 6 步精排 + 逐字引用门禁**：Hybrid Search（强制索引层 Pre-Filtering）→ RRF(`k=60`) → Cross-Encoder → 截断前时效衰减 → MMR → `LongContextReorder` → Score Floor（严格校验 `pre_boost_score`）；搭配防 ReDoS 只读文档探索器（`kb_outline`/`kb_fetch`/`kb_grep`）与 `VerbatimCitationGate`。
- **可选增强模块（Protocol + 插件骨架 + 可运行实现）**：
  1. **外部 MeowWiki 热脑通道 (`RemoteWikiHotBrainClient`)**（[wiki_client.py](src/meowrag/integrations/wiki_client.py)：零共享表、零 Token Passthrough、保留 `pre_boost_score` 防穿透拒答线、断路降级）
  2. **GraphRAG + PageIndex 扩展检索**（[graph_rag.py](src/meowrag/storage/adapters/graph_rag.py) & [page_index.py](src/meowrag/storage/adapters/page_index.py)）
  3. **混合页级文档解析器**（[hybrid_parser.py](src/meowrag/ingestion/parsers/hybrid_parser.py)）
  4. **Track 0 只读确定性 SQL 守卫**（[sql_track.py](src/meowrag/retrieval/sql_track.py)：8 项静态 SQL 守卫 + 租户强制隔离）
- **纵深安全、硬预算与运维**：Per-Run `Fraction` Fail-Closed 硬预算（`max_retries=0`，不重算 `reasoning_tokens`）、双端 Fail-Closed PII 脱敏、FIDES 污点围栏、JCS+Ed25519 双权威审批回执、OAuth 2.1/RFC 9728·8707 + DNS Rebinding 防护、外部 MCP Host SHA-256 防 Rug-Pull、3 级 Kill Switch/Capability Shedding。
- **零内置示例的纯净通用模板**：默认启动完全空白的租户实例；业务语料与结构化只读表统一由外部业务包通过 `ServiceContainer.create_local_offline(initial_documents=..., initial_sku_rows=...)` 或 REST/MCP 摄取 API 注入。

## 快速开始

```bash
# 1. 同步全量本地开发与服务依赖
uv sync --extra dev --extra security --extra server

# 2. 运行全量 45 项离线单测、契约测试、安全回归与双协议联调（零 API 费用、零 Docker）
uv run pytest -v
uv run ruff check src tests
uv run mypy src

# 3. 启动 HTTP 服务（可选 --wiki-url 连接独立 MeowWiki :8020）
uv run meowrag serve 127.0.0.1 8000
uv run meowrag serve --wiki-url http://127.0.0.1:8020 127.0.0.1 8000

# 4. 以标准 MCP Stdio 模式接入外部 Agent（日志纯走 stderr）
uv run meowrag mcp-stdio
```

研发宪法与实施记录详见 [AGENTS.md](AGENTS.md)、[PLANS.md](PLANS.md) 与 [incident_response.md](deploy/runbooks/incident_response.md)。
