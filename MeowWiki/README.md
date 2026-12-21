# MeowWiki

**独立企业级复利型 LLM Wiki & Knowledge-as-Code 通用服务模板**（默认端口 `:8020`）。

从 `MeowRAG` 彻底物理拆分，零向量库强依赖，开箱支持 **SQLite WAL+FTS5** / **PG16+Redis 8** 与 **Obsidian 双向 Markdown Vault** 同步，通过 **REST+SSE / Stateless MCP（HTTP `/mcp` & `Stdio`）/ A2A v1.0 / 轻量 `MeowWikiClient` SDK** 为 `MeowRAG`、`MeowGate`、`MeowFlow`、`MeowHarness` 四大兄弟模板提供统一的知识图谱与 `SKILL.md` 编译底座。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| 租户/ACL SQL 预过滤、Vault 路径穿越隔离、YAML Alias Bomb 防护、Kill Switch 鉴权 | `Production-Ready` | 已通过安全与 HTTP 负向门禁。 |
| 非 ASCII/中文防碰撞 Slug、`retract` 实体页确定性重建、防缩水/表格行守卫、Ed25519 回执、`PostgresWikiStore` (PG16 FTS+RLS) | `Production-Ready` | 零向量库即可稳定编译与撤回溯源；配置 `DATABASE_URL` + `uv sync --extra storage` 可直连 PG16。 |
| SQLite WAL + FTS5 权威存储、Obsidian 双向 Vault、五视图编译、`SKILL.md` 导出 | `Local-Reference` | 单机零 Docker 开箱持久化。 |

## 核心能力与 8 项生产级强化

- **零向量三层内核**：不可变 `raw/` 源仓 + SQLite WAL/FTS5（本地零 Docker）或 PG16 RLS 权威存储 + 双向 Obsidian Vault（[store.py](src/meowwiki/wiki/store.py)、[vault.py](src/meowwiki/wiki/vault.py)）。
- **防缩水与结构化写守卫**（[write_guards.py](src/meowwiki/wiki/write_guards.py)）：3 层 70% 防缩水合并、WeKnora 表格行 0 丢失校验、64 字符循环/膨胀校验、续写重叠裁剪与 OpenDeepWiki Mermaid 语法自动修复。
- **并发与事务锁**（[locks.py](src/meowwiki/wiki/locks.py)）：QMD `SidecarExclusiveLock`（SQLite `BEGIN EXCLUSIVE`，永不 unlink 锁文件）、`CanonicalVaultMutationCoordinator` 与 `IngestCommitCoordinator`。
- **0-LLM 探测与多视图编译**（[search.py](src/meowwiki/wiki/search.py)、[multi_view.py](src/meowwiki/wiki/multi_view.py)）：SurfSense 绝对尺度 `POST /v1/wiki/probe` 0-LLM 短路、`mindmap`/`timeline`/`cards`/`claims`/`index_tree` 五视图编译、Codex `thread_polluted` 防 ASI06 写回门禁。
- **游标分批 Linter & Saga 回滚**（[linter.py](src/meowwiki/wiki/linter.py)、[wiki_router.py](src/meowwiki/transports/rest/wiki_router.py)）：200 条游标分批 2 阶 Lint（0–100 健康分 + 模糊断链修复建议）与 `POST /v1/wiki/revisions/{version}/rollback` 供 `MeowFlow` LIFO Saga 补偿。
- **多形态对外接口与生态适配**：
  - `MeowRAG`（`:8000`）：[wiki_client.py](../MeowRAG/src/meowrag/integrations/wiki_client.py)（热脑通道 + `pre_boost_score` 拒答底线 + 断路降级）。
  - `MeowGate`（`:8095`）：[wiki_probe_adapter.py](../MeowGate/src/meowgate/engines/routing/wiki_probe_adapter.py)（`RouteTarget.MEOWWIKI` + `/v1/wiki/probe` 0-LLM 路由）。
  - `MeowFlow`（`:8010`）：[wiki_slot.py](../MeowFlow/src/meowflow/harness/extensions/wiki_slot.py)（`chunk://` 证据读取 + `propose→HITL plan_hash→commit→Saga rollback`）。
  - `MeowHarness`（`:8090`）：[wiki_connector.py](../MeowHarness/src/meowharness/vehicles/extensibility/wiki_connector.py)（L0 知识工具 + `SKILL.md` ZIP 安全拉取 + 反 ASI06 复盘回写）。

## 快速开始

```bash
# 1. 同步依赖
uv sync --extra dev --extra security --extra server

# 2. 全量本地离线验收（零 Docker、零 API 费用）
uv run pytest -v
uv run ruff check src tests
uv run mypy src

# 3. CLI 信息与服务启动（纯零示例模板，默认空白实例）
uv run meowwiki info
uv run meowwiki serve 127.0.0.1 8020
uv run meowwiki mcp-stdio --allow-wiki-write
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急手册 [incident_response.md](deploy/runbooks/incident_response.md)。
