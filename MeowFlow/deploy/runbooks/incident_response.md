# MeowFlow 生产应急响应手册（Incident Response Runbook）

## 1. 四步标准止血与处置流程（SOP）
1. **秒级止血（Kill Switch / Tool Capability Shedding）**：
   - 仅写工具异常时，优先激活二级 **Tool Capability Shedding**（热卸载 L1/L2 写工具，无损保留 L0 只读问答与检索）：
     `POST /v1/admin/kill-switch {"level": "tool_shedding", "reason": "<incident_id>"}`
   - 出现提示注入扩散、凭据疑似泄露或异常计费风暴时，立即激活一级 **Global Kill Switch**：
     `POST /v1/admin/kill-switch {"level": "global_kill", "reason": "<incident_id>"}`
2. **取证与凭据吊销**：
   - 立即吊销受影响租户的模型网关虚拟 Key 与出网隧道令牌；
   - **归档红线**：归档托管密钥库（Vault）前，**必须先归档其下全部 `credentials` 再归档 `vault`**，防止悬空有效凭据残留！
   - 导出 OTel Trace 与失败重试轨迹（默认 `metadata_only` 脱敏，不丢弃任何失败轨迹），执行离线 2 阶段安全审计 `run_two_stage_security_audit()`。
3. **幂等对账与 LIFO Saga 补偿**：
   - 核对 `EffectLedger` 中全部 `PENDING_UNCERTAIN` 记录（`ApprovalIndeterminateError` 阻断的线程严禁盲目重放）；
   - 对账 `IdempotencyOutbox` 与 `SagaOrchestrator.reconciliation_queue`，确认所有失败补偿均已完成人工冲正。
4. **48 小时无责复盘与防再犯固化**：
   - 执行 Open/Axial Coding 定位根因；
   - 强制沉淀至少 1 条离线确定性回归用例至 `tests/security/` 或 `tests/eval_gates/`，并更新 OPA / `.agents/hooks/pre_tool_guard.json`。
