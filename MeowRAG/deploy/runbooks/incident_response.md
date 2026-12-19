# MeowRAG LLMOps 事故应急与三级止血手册（Runbook）

## 一、三级零发版动态止血开关（秒级生效）

| 级别 | 开关接口 | 适用场景 | 业务影响 |
|---|---|---|---|
| **一级：全局 Kill Switch** | `POST /v1/admin/kill-switch` (`{"active": true, "reason": "..."}`) | 发现跨租户数据泄露、严重 PII 脱敏失效、预算失控 | 立即暂停全部问答与工具执行，返回 `503` 维护提示 |
| **二级：按工具热降级（Capability Shedding）** | `POST /v1/admin/shedding` (`{"tool_name": "kb_propose_update", "shed": true}`) | 某个写工具、外部 MCP 或高耗能深度检索异常 | **保留 100% L1 只读知识检索（`kb_search`/`kb_grep`/`kb_fetch`）核心业务不中断** |
| **三级：切备模 / 人工兜底** | 切换 `config` 备模槽位或启用人工升级标志 | 主模型厂商 429/5xx 区域性故障或安全误拒风暴 | 自动降级至轻量备模、纯检索片段直出或人工工单 |

## 二、事故四步标准响应 SOP

1. **T+0 分钟 · 秒级止血**：优先评估是否可通过二级热降级保住只读检索；涉及越权、泄露或失控扣费直接拍下一级全局 Kill Switch。
2. **T+15 分钟 · 取证与凭证轮换**：
   - 运行离线 2 阶段安全审计（`meowrag.observability.audit.run_two_stage_security_audit`）定位受影响 `run_id`、`tenant_id` 与工具调用链；
   - 立即吊销疑似泄露的网关 Virtual Key / Pinned Key；清理 Vault 时严格遵守**先归档 `credentials` 再归档 `vault`**。
3. **T+2 小时 · 幂等核账与补偿**：基于 `Fraction` 精确账单日志与 `idempotency_key` 核对异常扣费或挂起审批单，执行幂等补偿或回滚。
4. **T+48 小时 · 复盘固化入回归集**：将触发本次事故的脱敏 Prompt/Trace 强制写入 `tests/regression/` 与 `evals/datasets/`，通过 Keep/Revert 棘轮验证防复发后再解除降级。
