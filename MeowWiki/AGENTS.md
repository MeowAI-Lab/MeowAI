# AGENTS.md — MeowWiki 工程研发宪法

## 核心定位
`MeowWiki` 是从 `MeowRAG` 彻底物理拆分的**独立企业级复利型 LLM Wiki 与知识编译服务模板**（默认端口 `:8020`）：
- **零 RAG 强耦合**：自带 SQLite WAL + FTS5（本地零 Docker）/ PG16 + Redis 8（生产）+ Obsidian 双向 Markdown Vault 同步；
- **零共享数据库 / 零 Token Passthrough**：通过标准 REST+SSE、Stateless MCP（2026-07-28 HTTP & Stdio）、A2A Card 与轻量 `MeowWikiClient` SDK 为 `MeowRAG`、`MeowGate`、`MeowFlow`、`MeowHarness` 提供统一知识底座。

## 核心红线（融合 8 大开源 Wiki 源码审计教训）
1. **三层隔离**：`SCHEMA.md`（规则宪法）/ `raw/`（只读原始真值，硬禁 LLM 篡改）/ `wiki/`（编译知识图谱）；所有外部与编译内容视为非信任数据（`FIDES` 污点分级）。
2. **三层防丢失合并 + 行/质量守卫**：Frontmatter 集合并集 + 70% 防缩水回退 + `human_locked` 与 `type/title/created` 硬锁定 + WeKnora 表格行身份守卫（整页改写 0% 丢行）+ 退化复读/异常膨胀（>16K 且 >4×）拒写。
3. **绝对尺度检索与强信号短路**：CTE/RLS 租户预过滤（严禁后过滤防跨租户饥饿）+ 绝对词项覆盖率与精确余弦混合 + QMD 0-LLM `/probe`（`top>=0.85 && gap>=0.15`），全 Unicode/CJK Bigram 安全。
4. **崩溃安全并发锁与串行提交**：QMD Sidecar `BEGIN EXCLUSIVE` 锁（永不 `unlink` 锁文件）+ `IngestCommitCoordinator` 并发准备/按启动顺序串行提交 `index.md`/`log.md`。
5. **游标分批低内存 Lint**：`batch=200` + `list_all_slugs` 投影，根治万页全量加载 OOM；叠加 Levenshtein+Bigram 断链修复建议。
6. **默认只读 MCP + 双权威加密回执**：默认仅暴露只读工具；写入须 `--allow-wiki-write` 且经提案 + JCS/Ed25519 双权威回执（Pinned Key Registry，严禁信任回执内嵌公钥）+ 乐观锁 `expected_base_revision`；支持 `MeowFlow` Saga 幂等回滚。
7. **反 `ASI06` 污染会话写回门禁**：凡 `thread_polluted=True` 或未过 Verifier 的 Agent 会话，硬拒写入 `proposals` 与 `raw/sessions`。
8. **安全零妥协**：零 Shell 工具、零全局 `os.environ` 修改、`Path.resolve().is_relative_to()` + `O_NOFOLLOW`、`fnmatch` 敏感文件过滤、OAuth 2.1 + RFC 9728/8707 禁 Token Passthrough、DNS-Pinning SSRF、有界 LRU+TTL 缓存（键不含明文 Token）。
9. **全绿门禁**：每次变更必过 `uv run pytest -v`、`uv run ruff check src tests`、`uv run mypy src`、`uv run meowwiki info`。
