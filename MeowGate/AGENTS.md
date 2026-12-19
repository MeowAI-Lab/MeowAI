# AGENTS.md — MeowGate 工程研发宪法

## 核心定位
`MeowGate` 是企业级**「轻量无循环 / System-1 决策与批处理 + 前置路由器 / 守门员 / 低成本裁判」**通用服务模板：
- 零 Agent Loop 编排税，零重型图编排框架依赖；
- 单核纯异步实现（严禁手写 sync/async × stream 4× 镜像代码）；
- 同时承接 60%–70% 高频独立业务请求（分类/路由/多模态票据合同抽取/0-LLM 合规初审/百万级 50% 折扣批处理）并作为 `MeowFlow` 与 `MeowHarness` 的三大侧车插头（Pre-Router / Gatekeeper / Cheap Judge）。

## 20 条不可违背工程红线
1. **绝不建无界循环**：Schema 校验修复最多 1–2 次有界重试，严禁演变为自由 ReAct Agent Loop。
2. **确定性优先**：凡能用正则、MIME、页探针、SQL/公式、0-LLM 规则引擎或 FTS5 强信号解决的，绝不唤醒 LLM。
3. **神经符号双轨**：算术、金额对账、外键存在性由纯 Python 代码锁定；LLM 严禁改写确定性数值。
4. **结构化输出铁律**：决策/路由/裁判 Schema 中 `evidence/reason` 必在 `verdict/label/score` 之前；启动期必过 `lint_strict_schema`。
5. **Falsy 与 Bool 红线**：绝不用 `if obj:` 吞掉合法的 `0`/`False`/`""`；显式拦截 `isinstance(v, bool)` 冒充 `int`/`float`。
6. **截断与拒答前置拦截**：先判 `stop_reason`（HTTP 200 `refusal` 0 重试；`length/max_tokens` 严禁盲目 `jsonrepair` 或续拼，须过 `!has_unterminated_string` 门控）。
7. **状态机修复禁暴力替换**：剥离 `<think>` 后仅用状态机级修复 + `allow_nan=False` + 丢键检查 + 二次完整 Schema 校验。
8. **置信度必校准**：绝不轻信自报分数；经 Temperature Scaling `T` + 冲突门禁（`p1 - p2 < 0.15`）分流。
9. **批处理默认单条隔离**：默认 1-item-per-call 防串单与 Induction Head 复读；TOON 微合批必做 `item_id` 全覆盖核验与二分回退单条。
10. **断点续传不丢付费结果**：`WorkflowJournal` 使用 `O_CREAT|O_EXCL`、`fcntl.flock`、跨进程 SHA-256（禁 `hash()`）及 `gather(..., return_exceptions=True)`。
11. **三层缓存防碰撞与悖论**：L1 键必含 `(tenant, model, prompt_ver, schema_hash, input, params)`；L2 含 `_cache_off` 定价开关与 15-RPM 哈希分桶；L3 语义缓存默认关闭且必配 Entity/否定词/租户守卫。
12. **洋葱顺序与防重试倍增**：`Cache → Retry → RateLimit(RPM+TPM) → CircuitBreaker → Provider`，且强制下游 SDK `max_retries=0`。
13. **精准 `Fraction` 预算**：未知价格 `UnpricedModelError` Fail-Closed；`output_tokens` 已含 `reasoning_tokens` 禁双重计费；失败重试全量计账；超时/异常 `block()` 不释放预扣。
14. **不可变快照切备**：跨厂商 429/529/Refusal 切备前清洗私有缓存头与损坏思考块。
15. **Fail-Closed 安全门控**：PII 故障必返 `[REDACTED]`；EXIF/PDF 批注出站硬剥离；流式 8 编码脱敏必配 128 字符 overlap + 流尾 flush；安全审批必用零工具盲输出上下文。
16. **去偏置与抗注入裁判**：128-bit 随机 Nonce 围栏 + 二元 Rubric + 宿主重算总分 + Pairwise 双次翻转 + Cache-First `judge_cached()` + `stop_hook_block_cap` + Cohen's Kappa 校准。
17. **防 IDOR 与单边记账**：`tenant_id` 仅取自服务端 JWT；OTel 仅单边记账防 2×；默认 `content_mode="metadata_only"`。
18. **不污染 Stdio / 全局环境**：MCP Stdio 严禁写 `stdout`；异步协程严禁阻塞事件循环或修改全局 `os.environ`。
19. **异常脱敏与恒定验签**：清理 `__cause__` 与 `__context__`；所有签名/HMAC 一律 `hmac.compare_digest`。
20. **全绿门禁**：每次提交必须通过 `uv run pytest -v`、`uv run ruff check src tests`、`uv run mypy src`、`uv run meowgate info`。
