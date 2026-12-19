# MeowGate 实施计划活文档（ExecPlans）

## 架构基线
构建企业级「轻量无循环 / System-1 决策与批处理 + 前置路由器 / 守门员 / 低成本裁判」通用服务模板 `MeowGate`：
- **核心骨架**：单次/极简无循环管道 + 原生 System-1 决策原语 + Strict JSON Schema 校验修复 + 7 阶强弱路由校准 + 50% 折扣 Batch API 与 `WorkflowJournal` + 三层缓存/双桶限流/`Fraction` 硬预算/跨厂商容灾。
- **侧车形态**：原生 Python Sidecar SDK（零延迟直插 `MeowFlow` / `MeowHarness`）+ 无状态 REST/SSE/JSONL + Stateless MCP Server（2026-07-28 HTTP & Stdio）+ A2A Card。
- **纯净零示例模板**：`build_default_sidecar()` 默认空白冷启动；行业 FAQ、正则规则与原型词典由外部业务包显式注入（`custom_faqs` / `custom_rules` / `custom_prototypes` / `custom_category_map`）。

## Progress

- [x] **Blueprint Approved**：完成 6 个参考目录 69 份文档全面盘点与 5 项决策确认。
- [x] **S0**：脚手架、`AGENTS.md` / `PLANS.md` / 零框架领域内核（`domain/`）、脚本化离网测试替身（`testing/`）。
- [x] **S1**：System-1 非生成决策原语（首 Token `logprobs` / `NOUL` / `CHOICE` / Temperature Scaling）+ 跨厂商 Strict Schema 转换器 + `<think>` 剥离 + `!has_unterminated_string` 有界修复自愈闸门 + SchemaFlow 4 门禁 + JSONL 流。
- [x] **S2**：确定性优先 MIME/页探针路由 + Path A 绝对像素 Crop（严禁 `0–1` 浮点）+ EXIF/PDF/DICOM 硬剥离 + 发票算术对账 + 离线 Policy Compiler 与 0-LLM 合规规则引擎。
- [x] **S3**：三层缓存（L1 深拷贝内容哈希 / L2 `_cache_off` + 15-RPM 分桶 / L3 实体+否定词+租户守卫语义缓存 + 3s 合并）+ 5 槽位隔离 + 双桶原子限流 + `Fraction` 5 窗硬预算 + 不可变快照跨厂商 429/529/Refusal 容灾网关。
- [x] **S4**：7 阶强弱路由（含 FTS5 `>=0.85/gap>=0.15` 强信号短路 & 冲突门禁 `margin<0.15`）+ 无循环微管道（Cascade/Parallel/Voting/Skeptic/Single-Shot RAG）+ 双轨批处理（Online Micro-Batch + 50% Batch API + `WorkflowJournal`/DLQ + TOON 二分回退 + `IngestCommitCoordinator` + Batch vs Cached 成本顾问）。
- [x] **S5**：安全守门员（8 编码 128 字符重叠流式脱敏 + 流尾 flush + Fail-Closed PII + 盲工具输出审批器 + 并行护栏强杀 + 合规话术兜底）+ 低成本去偏裁判（128-bit Nonce + 宿主重算总分 + A/B 翻转 + Cache-First + `stop_hook_block_cap` + Cohen's Kappa + 修正 `pass@k` + Bradley-Terry + 4 探针）+ OTel `traceparent` 单边记账与尾部采样 + REST/NDJSON + Stateless MCP（2026-07-28）+ A2A + Sidecar SDK + CLI。
- [x] **S6**：Promptfoo 模板 + 探索→固化编译器 + 6 类噪声测试集 + 生产部署包（Docker/Nginx/K8s/Runbook/双 Job CI）+ 全量 CI 终验。

## Outcomes

- `uv run pytest -v`：**13 passed in 0.63s**（unit / contract / security / integration / eval_gate 全绿）
- `uv run pytest -m "security or contract" -v`：**5 passed in 0.43s**
- `uv run pytest -m eval_gate -v`：**1 passed in 0.43s**
- `uv run ruff check src tests`：**All checks passed!**（0 errors, 0 warnings）
- `uv run mypy src`：**Success: no issues found in 37 source files**（`strict = true`）
- `uv run meowgate info`：退出码 0，输出 `pure_template` 元信息
