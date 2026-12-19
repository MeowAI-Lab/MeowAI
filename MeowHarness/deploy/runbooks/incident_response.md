# MeowHarness 应急响应手册（Runbook）

1. **秒级止血**：写工具异常优先开启二级 `POST /v1/admin/kill-switch {"level": "tool_shedding"}`（热卸写工具保 L0 读）；注入扩散或计费异常立即触发 `global_kill`。
2. **凭据与沙箱清理**：吊销网关虚拟 Key 与出网隧道令牌；归档 Vault 前先归档全部 Credentials；核查 `PendingStartJournal` 清理任何孤儿容器/MicroVM。
3. **事件溯源审计**：保留全部失败重试轨迹（`metadata_only` ZDR 脱敏），运行 `run_two_stage_security_audit()`，必要时通过 `WorkspaceCheckpointer.restore()` 回滚工作区。
4. **48h 无责复盘**：Open/Axial Coding 沉淀至 `tests/security/` 与 `.agents/hooks/hooks.json`，防止同错重演。
