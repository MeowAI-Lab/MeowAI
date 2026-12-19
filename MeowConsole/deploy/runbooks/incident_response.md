# MeowConsole 应急响应手册（Incident Response Runbook）

## 1. 4 步止血处置流程（Ch20 §20.9）
1. **秒级止损**：登录 `/ops`（需 `admin` 角色）切换至 `global_kill`（全局冻结所有新推理与挂起审批 `resume_approval`）或使用单工具 `Capability Shedding` 仅禁用异常 L2 写工具，保留 L0 知识检索在线。
2. **取证与吊销**：导出 `/api/approvals` 不可篡改双权威 Ed25519 审计链与 `/api/ops/health` W3C `traceparent` 列表；在 `PinnedKeyRegistry` / KMS 中立即吊销泄露或异常 `keyId`。
3. **EMILIA 不确定态对账**：严禁对处于 `INDETERMINATE_RECONCILE_REQUIRED` 的审批单盲目重放；必须先核对远端 ERP/数据库实态，再选择 `verify_remote_status` 或带幂等键的 `compensate_rollback`。
4. **复盘回归**：48 小时内将故障样本（如新型 BiDi 欺骗、Rug-Pull、SSE 断链或提示注入）沉淀进 `tests/security/` 与 Playwright 黄金回归门禁。
