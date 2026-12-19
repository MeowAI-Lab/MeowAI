# MeowHarness 实施计划活文档（ExecPlans）

## 架构基线
构建「纯 Harness（0 图框架 · 极简原生异步 `while` 循环 + 八大重型外围载具）」企业级通用服务模板 `MeowHarness`：
- **双运行形态**：交互式会话（CLI / 无头 `-p` / REST+SSE·AG-UI / ACP+FastMCP HTTP & Stdio）+ 可选常驻守护 Daemon（Heartbeat / Cron `dry_run=True` / 慢工具后台卸载 `<task_notification>`）
- **零 Docker 默认工作区**：`LocalWorkspaceFS`（`O_NOFOLLOW` 防符号链接 + 线程私有读前写后）+ AST PageRank `RepoMap` + 3-Parent Git Stash + 5 档零密钥可插拔沙箱（含 Bus 门控 PTC）+ 零凭据出网代理（DNS Pinning SSRF）
- **纯净零示例模板**：不内置具体行业示范脚本；通过 `PureHarnessLoop` + 8 大外围载具提供开箱即用的 PlanMode / ActMode / Verifier 自愈模板框架。

## Progress

- [x] **Architecture Plan Approved**: 完成覆盖全部 6 个参考目录（69 份文档）的蓝图评审并确认全部 5 项决策。
- [x] **H0**：脚手架、`AGENTS.md` / `PLANS.md` / `.agents/`、零框架领域内核、不可变事件溯源 `session.v1.jsonl` + SQLite FTS5 BM25 与 4 类 `Scripted*` 替身。
- [x] **H1**：极简原生异步 `while` 主循环（`PureHarnessLoop` + 单一治理主脊 + Hard Abort / Steer）+ 载具 1（`LocalWorkspaceFS` / 互斥补丁路由 / AST PageRank `RepoMap` / 3-Parent Git Stash / 5 档沙箱与 Bus 门控 PTC / DNS-Pinning SSRF 与零凭据出网代理 / SafeArchiveGuard）。
- [x] **H2**：载具 2（分层压缩 + Prompt Cache 稳定性监控 + Bedrock/Qwen/Anthropic/OpenAI 缓存提示 + Sawtooth + SpillStore + 4 阶段 BFS 闭包 + TOON）+ 载具 7（`Fraction` 五窗硬预算 + Fail-Closed Hold 锁 + Doom-Loop + 5 槽位 + 安全 JSON 修复 + 4 层容灾跨厂商清洗 + 7 层路由）。
- [x] **H3**：载具 3（10 生命周期 Hooks + 6 权限模式含 PlanMode + Shell 7 级 AST / Local+OPA Shadow / ConSecA + 0–1000 信任阶梯 + JCS/Ed25519 双权威回执与防重放 + 3 级 Kill Switch + FIDES / Fail-Closed PII / 8 变体 SecretScrubber / JPEG EXIF 剥离）。
- [x] **H4**：载具 4（`SKILL.md` L1→L3 懒加载与 PyYAML Lexer 防 Alias-Bomb + `.agents/rules` + 防 Rug-Pull 64 字符 MCP Host + 外挂 `MeowRAG` `chunk://N` 证据槽与向量谱系校验 + 双时间轴记忆防遗忘复活）+ 载具 5（Isolated / KV-`fork` 子代理 + TaskDAG + 宿主独占 Worktree + 宿主邮箱 + 盲审 `CONTESTED`）+ 载具 6（强制外部真值 Verifier + 7 态 Stop 门禁 + 128-bit Nonce Rubric + Harbor 4 探针）。
- [x] **H5**：载具 8（OTel GenAI 7 大反陷阱铁律 + 尾部采样 + `$/completed task`）+ 可选常驻 Daemon（Heartbeat / Cron `dry_run=True` / `AsyncDaemonInbox` / `ToolOffloadManager`）+ 多形态服务面（CLI / Headless `-p` / REST+SSE·AG-UI / ACP / FastMCP HTTP & Stdio / OAuth RFC 9728·8707 / DNS Rebinding 防护 / 可选 Browser 槽）。
- [x] **H6**：PlanMode + Verifier 自愈闭环验证、反作弊评测飞轮（`evals/flywheel.py` + `evals/promptfooconfig.yaml`）、生产交付包（`Dockerfile` / `docker-compose.yml` / `deploy/nginx.conf` / `deploy/k8s.yaml` / `deploy/runbooks/incident_response.md` / `.github/workflows/ci.yml`）与全量终验。

## Outcomes

- `uv run pytest -v`：**14 passed in 0.82s**（覆盖 unit / contract / security / integration / eval_gate 五类套件）
- `uv run ruff check src tests`：**All checks passed!**（0 errors, 0 warnings）
- `uv run mypy src`：**Success: no issues found in 43 source files**（`strict = true`）
- `uv run meowharness info`：退出码 0，输出纯模板双形态能力清单
- `uv run meowharness run -p "Check workspace health" --output-format json --permission-mode dontAsk`：退出码 0，无头 JSON 模式正常运行
