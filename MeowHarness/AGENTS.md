# MeowHarness 研发宪法（AGENTS.md）

> 严格 ≤ 100 行；若文档与磁盘源码或测试冲突，以源码与测试为准。

## 1. 架构灵魂（Pure Harness）
- **0 图编排框架**：极简原生异步 `while` 主循环（`core/loop.py` + `dispatch.py` / `recovery.py` / `session.py`）+ 八大重型外围载具。
- **零框架锁定**：`src/meowharness/domain/` 严禁引入 FastAPI、FastMCP、LangGraph 或外部模型 SDK。
- **外部真值法则**：凡涉及文件/代码/状态修改，严禁模型口头宣称完工，必须过强制外部 Verifier `Stop` 门禁。

## 2. 10 条不可违背的工程铁律
1. **唯一续跑真值**：必须以 `has_tool_use(response)` 驱动循环，绝不单凭 `stop_reason == "tool_use"`。
2. **单一安全总闸**：Tool、CodeAct/PTC、Subagent、Skill、Browser 100% 穿透统一 Hooks/Policy/HITL/Budget/FIDES 总闸。
3. **PlanMode 双档隔离与缓存协同**：默认 `preserve_static_tool_prefix=True`（锁死静态 `tools` 前缀零击穿缓存，同时由 `Policy/PreToolUse` 物理阻断写工具与副作用 Shell），高敏场景可开启 `preserve_static_tool_prefix=False` 彻底隐藏写工具；任何计划修改均校验 `plan_hash` 自动吊销旧审批。
4. **Prompt Cache 前缀锁**：静态 System + 固定排序 `tools` 不可突变；动态提醒/`@file`/Todo Recap/TeamClock 仅追加至尾部；实时监测字节级前缀 Diff 与命中骤降。
5. **压缩 4 不变量**：全口径水位（`input + cache_read + cache_write`）、BFS 工具对闭包、防 413 边界截断与 `<original_question>` 顶置、反安全遗忘与反递归摘要锁。
6. **精准 `Fraction` 美元硬预算**：预扣 + `max_retries=0` + **严禁重算 `reasoning_tokens`** + 异常 Fail-Closed 保留挂起预扣。
7. **双权威密码学审批**：JCS+Ed25519 只认带外 `PinnedKeyRegistry` + SQLite 持久化防重放墓碑，拒绝内联公钥与 Confused Deputy。
8. **真沙箱与零密钥计算面**：`LocalPythonExecutor`/`git worktree`/`killpg` 非安全边界；`O_NOFOLLOW` + 6 旗标 Docker + CoreDNS 收紧 + 出网凭据代理。
9. **OTel GenAI 7 铁律**：重放去重、`MaybeHallucinated`、流式 `UNSET` 正常态、单侧计费、per-`anext`、`metadata_only` ZDR、尾采样与 OTLP 导出。
10. **供应链与双 Job CI**：`exclude-newer = "7 days"`；不可信 PR CI 严禁同 Job 混放 `API_KEY` 与 `contents: write`。

## 3. 必跑门禁
```bash
uv run pytest -v && uv run ruff check src tests && uv run mypy src && uv run meowharness info
```
