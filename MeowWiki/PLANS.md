# MeowWiki 实施计划活文档（ExecPlans）

## 架构基线
从 `MeowRAG` 彻底物理拆分独立企业级 LLM Wiki 服务模板 `MeowWiki`（`:8020`），并完成 `MeowRAG`、`MeowGate`、`MeowFlow`、`MeowHarness` 全生态四大兄弟模板的标准化调用打通：
- **核心引擎**：SQLite WAL+FTS5 / PG16+Redis 8 + Obsidian 双向 Vault + 3 层防缩水合并 + WeKnora 表格行/质量守卫 + SurfSense 绝对尺度混合融合 + QMD 0-LLM `/probe` & `BEGIN EXCLUSIVE` 锁 + `IngestCommitCoordinator` + 游标分批 2 阶 Lint + 多视图/Mermaid 修复编译 + `SKILL.md` ZIP 反向导出 + Codex `thread_polluted` 门禁。
- **跨模板契约**：零共享库表、零进程内强依赖、零 Token Passthrough、W3C `traceparent` 透传、独立 `aud` 服务凭证。

## Progress

- [x] **Decoupling Blueprint Approved**：完成 `MeowRAG` 源码排查与 69 份知识文档审计，确认 4 项拆分决策。
- [x] **D0**：建立独立 `MeowWiki` 脚手架与自包含 `domain/`、`security/`、`transports/auth.py`、`data/`。
- [x] **D1**：迁入 14 个核心 Wiki 模块并落地 8 项高阶生产升级（`write_guards.py`、`locks.py`、`multi_view.py`、SurfSense `/probe`、游标分批 Lint、`POST /v1/wiki/raw/sessions`、`POST /v1/wiki/revisions/{version}/rollback`、远端 `RemoteRagFallbackClient`）。
- [x] **D2**：独立 `:8020` REST+SSE / Stateless MCP / A2A v1.0 / `MeowWikiClient` SDK / `meowwiki` CLI / 生产部署包与全量测试。
- [x] **D3**：彻底瘦身 `MeowRAG`（移除 `src/meowrag/wiki/`、`wiki_router.py`、`wiki_server.py`、`wiki_eval.py` 及旧内嵌测试），换装薄远端 `RemoteWikiHotBrainClient` 并在 `SixStepRerankPipeline` 强保 `pre_boost_score` 拒答底线。
- [x] **D4**：补齐 `MeowGate`（`RouteTarget.MEOWWIKI` + `RemoteMeowWikiProbeAdapter`）、`MeowFlow`（`MeowWikiConnector` / `MeowWikiReadTool` / `MeowWikiGovernanceAdapter` + Saga Rollback）、`MeowHarness`（`MeowWikiKnowledgeTool` / `MeowWikiSkillPuller` / `MeowWikiPostmortemWriter` 防 ASI06）三大模板适配层与契约测试。
- [x] **D5**：五仓库（`MeowWiki` / `MeowRAG` / `MeowGate` / `MeowFlow` / `MeowHarness`）全量 `pytest` / `ruff` / `mypy --strict` 与 CLI 演示终验全绿。

## Outcomes（纯零示例模板全量终验）

| 仓库 | 默认端口 | `pytest` | `ruff check` | `mypy --strict` | CLI 入口 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **MeowWiki** | `:8020` | 10 passed | 0 errors | 0 issues | `meowwiki info` / `serve` / `mcp-stdio` |
| **MeowRAG** | `:8000` | 45 passed | 0 errors | 0 issues | `meowrag serve` / `mcp-stdio` |
| **MeowGate** | `:8095` | passed | 0 errors | 0 issues | `meowgate info` / `route` / `serve` |
| **MeowFlow** | `:8010` | passed | 0 errors | 0 issues | `meowflow info` / `serve` |
| **MeowHarness** | `:8090` | passed | 0 errors | 0 issues | `meowharness info` / `run` / `serve` |
