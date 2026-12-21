# MeowGate

**企业级「轻量无循环 / System-1 决策与批处理 + 前置路由器 / 守门员 / 低成本裁判」通用服务模板**。

承接企业 60%–70% 不应进入 Agent Loop 的高频 AI 需求（工单分类、意图路由、合同/票据多模态结构化抽取、0-LLM 合规初审、百万条离线清洗），同时通过 **Python Sidecar SDK / REST+SSE+JSONL / Stateless MCP（2026-07-28）/ A2A v1.0** 充当 `MeowFlow` 与 `MeowHarness` 的前置路由器、盲输出安全守门员与低成本去偏裁判。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| 签名 Bearer 鉴权（拒绝伪造头）、Kill Switch 鉴权与 Fail-Closed 枚举、出站文件元数据剥离 | `Production-Ready` | 全量覆盖 HTTP 安全负向测试。 |
| OpenAI-Compatible 路由/裁判传输层 + 永不耗尽的确定性本地路由器 | `Production-Ready` | 默认 `create_app()` 连续请求零 500，填 Key 秒切真实模型。 |
| 磁盘 SQLite WAL 离线批处理持久化、WorkflowJournal/DLQ 与 0-LLM 合规引擎 | `Local-Reference` | 通过 `MEOWGATE_SQLITE_PATH` / `--sqlite-path` 支持重启后读取批处理状态与结果。 |
| 云端 OpenAI / Anthropic / Gemini 50% 异步 Batch API 提交适配器 | `Extension-Hook` | 预留 `ProviderBatchProtocol`，按实际云厂商凭据启用。 |

## 六大无循环核心引擎（`src/meowgate/engines/`）

1. `extraction/`：确定性优先 MIME/页探针路由、Path A 绝对像素 Crop（严禁 `0–1` 浮点）、JPEG EXIF / PDF / DICOM 元数据硬剥离、发票算术对账、离线 Policy Compiler + 0-LLM 合规规则引擎。
2. `structured/`：原生 System-1 决策原语（首 Token `logprobs` / `NOUL` / `CHOICE` / Temperature Scaling）、跨厂商 `JsonSchemaTransformer`、启动期 `lint_strict_schema`、`<think>` 剥离、`!has_unterminated_string` 门控修复、最多 1–2 次有界重试、SchemaFlow 4 门禁与 NDJSON/JSONL 流。
3. `gateway/`：三层缓存（L1 深拷贝内容哈希 / L2 `_cache_off` + 15-RPM 哈希分桶 / L3 实体+否定词+租户守卫语义缓存 + 3s 请求合并）、5 槽位隔离、双桶原子限流（RPM+TPM）、`Fraction` 5 窗硬预算（`UnpricedModelError` 与超时 Fail-Closed 锁）及不可变快照跨厂商 429/529/Refusal 容灾。
4. `routing/`：7 阶强弱路由漏斗（L0 规则/MIME → L1 FTS5 强信号短路 → L2 原型 → L3 System-1 校准+冲突门禁 → Verifier 级联升级）、无循环微管道（Parallel Sectioning / Voting / Fresh-Context Skeptic / 0-Loop 单次 RAG）。
5. `batch/`：Online Micro-Batch（优先级队列 + 保序 `ordered_map` + TOON 合批自动二分回退）+ 50% 折扣 Offline Batch API（OpenAI/Anthropic/Gemini）+ 零依赖崩溃可恢复 `WorkflowJournal`（`O_CREAT|O_EXCL` + `flock` + DLQ + `IngestCommitCoordinator` + Batch vs Cached 成本顾问）。
6. `sidecar/`：安全守门员（8 编码 128 字符重叠流式脱敏 + 流尾 flush + Fail-Closed PII + 盲工具输出审批器 + 并行输入护栏强杀 + 合规话术兜底）+ 低成本去偏裁判（128-bit Nonce + 宿主重算总分 + A/B 翻转 + Cache-First `judge_cached()` + `stop_hook_block_cap` + Cohen's Kappa + 修正 `pass@k` + Bradley-Terry + 4 探针）。

## 快速开始与常用命令

```bash
# 1. 安装依赖
uv sync --extra dev --extra security --extra server

# 2. 全量质量门禁（13 tests / 0 ruff / 37 files strict mypy）
uv run pytest -v
uv run ruff check src tests
uv run mypy src

# 3. 查看模板信息与单条路由测试（纯零示例模板，规则通过 custom_faqs/custom_rules 注入）
uv run meowgate info
uv run meowgate route "示例工单文本"

# 4. 启动多协议无状态服务（REST + NDJSON + A2A + Stateless MCP HTTP）
uv run meowgate serve --host 127.0.0.1 --port 8095

# 5. 启动零 stdout 污染的本地 MCP Stdio Server
uv run meowgate mcp-stdio
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急手册 [incident_response.md](deploy/runbooks/incident_response.md)。
