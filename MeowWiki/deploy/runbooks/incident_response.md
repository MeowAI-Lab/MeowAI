# MeowWiki 生产应急响应手册（Runbook）

## 1. 紧急止血开关
- **关闭 MCP 写工具**：默认不传 `--allow-wiki-write`，任何变更只走只读或审批提案。
- **开启 Kill Switch**（`wiki_service.control_plane`）：秒级拒绝新写入与 Dreaming 批编译，保只读查询与 `wiki://` Resource 可用。

## 2. 常见异常排查
- **`WIKI_DROPPED_TABLE_ROWS` / `WIKI_REWRITE_QUALITY_FAIL`**：LLM 改写丢行或循环复读已被写前守卫拦截，原页面未受损，请检查输入源文档或降低单次合并块大小。
- **`WIKI_POLLUTED_SESSION_DENY`（ASI06）**：外部 Agent 会话接触过未受信任工具输出或未通过 Verifier，已自动拒绝写回；需人工核验后另开干净源文档入库。
- **`WIKI_LOCK_BUSY`**：另一编译进程正持有 Sidecar `BEGIN EXCLUSIVE` 锁；**严禁手动 `rm` 锁文件**（OS 在进程异常退出后自动释放）。
- **Saga 补偿回滚**：调用 `POST /v1/wiki/revisions/{version}/rollback`（请求体 `{"slug": "<slug>"}`）即可幂等恢复至 `base_revision`。
