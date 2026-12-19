# MeowFlow 研发宪法（AGENTS.md）

> 本文档严格控制在 100 行以内；当文档与真实磁盘源码、测试或 CI 冲突时，以源码与测试为准。

## 1. 架构定位（第一性原理）
- **宏观流程写死，局部能力插拔**：外层确定性状态图 + 持久化引擎锁死鉴权、审批、幂等落库与补偿；中层正交 `CapabilityBus` 插拔全部 Harness 零件；底层按需挂载统一零密钥 `Workspace / Sandbox`。
- **零框架锁定**：`src/meowflow/domain/` 严禁引入 FastAPI、FastMCP、Temporal、LangGraph 或任何外部模型 SDK。
- **异步单一内核**：全核心逻辑均为原生 `async` 单一实现，严禁复制同步/异步/流式多份循环。

## 2. 不可违背的 10 条工程铁律
1. **重放确定性**：状态图节点严禁直调 `datetime.now()`、`uuid4()`、`random` 或直接外部 IO；必须经 `ClockPort`/`IdGenPort`/`RngPort` 与受控 Activity。
2. **`interrupt()` 零副作用首行门控**：凡含 `interrupt()` 的节点不得包含任何非幂等外部写操作，写入必须置于下游幂等节点。
3. **单一强制执行切面**：Tool Call、PTC/CodeMode 回调、子代理、Skill 脚本与 Browser 必须 100% 穿透中层 `CapabilityBus`（Policy/HITL/Budget/Actor），零旁路。
4. **Prompt Cache 前缀锁死**：静态 System Prompt 与固定排序 `tools` 不可在运行中突变；动态提醒/时钟/待办仅追加至最新用户尾注。
5. **精准美元硬预算 Fail-Closed**：采用 `fractions.Fraction` 预扣 + 底层 `max_retries=0`；**绝不将 OpenAI `reasoning_tokens` 重复叠加到 `output_tokens`**；异常/超时锁死预扣不释放。
6. **双权威密码学审批**：验证 JCS+Ed25519 回执仅认带外 **Pinned Key Registry**，绝不信任内联 `public_key`；在 `run` 与 `resume` 双端执行 Hook 防 TOCTOU。
7. **FIDES 污点与双端 Fail-Closed PII**：打破致命三要素；PII 网关异常强制返回 `[REDACTED]`；异常边界必须显式清洗 `__context__` 防凭据泄露。
8. **OTel GenAI 反踩坑**：重放去重、`MaybeHallucinated` 枚举白名单、流式 `UNSET` 属正常态、`SERVER`/`CLIENT` 单侧计费、默认 `metadata_only`。
9. **零密钥计算面与真沙箱**：`LocalPythonExecutor`/`git worktree`/`killpg` 均非安全边界；路径校验强制 `Path.resolve().is_relative_to(root)`；云沙箱必在 `try...finally` 销毁。
10. **供应链与双 Job CI**：`uv` 强制 `exclude-newer = "7 days"`；绝不在同一不可信 PR CI Job 中同时放 `API_KEY` 与 `contents: write`。

## 3. 必跑校验命令
```bash
uv run pytest -v
uv run ruff check src tests
uv run mypy src
```
