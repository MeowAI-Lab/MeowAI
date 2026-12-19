# MeowGate 生产应急响应手册（Runbook）

## 1. 三级零发版止血开关（Kill Switch）
1. **L1 全局熔断**（`kill_switch.global_kill = True`）：秒级拒绝新入站请求，阻断故障扩散。
2. **L2 按泳道降载**（`kill_switch.shed_lanes.add("batch")` / `"judge"`）：保核心路由与安全守门员，临时卸载批处理或旁路裁判。
3. **L3 强制人工回退**（`kill_switch.force_human_fallback = True`）：路由器全部安全落入 `HUMAN_REVIEW`。

## 2. 典型异常排查 SOP
- **Prompt Cache 命中率骤降 > 15%**：检查 `PromptCachePolicyManager.alerts`，比对 `system_prefix` 字节差异，排查是否泄漏时间戳/UUID 或 15-RPM 桶溢出。
- **预算锁触发 Fail-Closed（`budget.blocked == True`）**：上游超时/中断导致预扣未释放；先核查上游账单流水与 `trace_id`，确认无重复扣费后再创建新 Run 预算实例。
- **DLQ 深度 > 0**：检查 `BatchItemResult.error_code`；永久业务错/安全拒答不重跑，修完上游数据或 Schema 后定向回放 DLQ。
- **PII 网关返回 `[REDACTED]` 告警**：PII 识别后端故障已按 Fail-Closed 保护拦截，严禁临时切 Fail-Open 放明文；优先恢复脱敏服务。

## 3. 48 小时无指责复盘铁律
每次线上事故须把脱敏后的坏样本回流至 `evals/promptfooconfig.yaml` 与 `tests/security/` 回归门禁，形成闭环。
