# MeowConsole 实施计划活文档（ExecPlans）

## 架构基线
构建与后端语言解耦的「全栈流式交互前端 + HITL 审批控制面」纯零示例通用服务模板 `MeowConsole`（主站 `:3000` + MCP Apps 外层独立隔离源 `:3001`），一套 React 19 / Next.js 16.5.3 外壳 80%+ 复用并原生对接 7 套后端（4 个交互页面 + 18 个无状态 BFF Route Handlers）。

## Progress

- [x] **F0**：项目脚手架、`AGENTS.md`/`PLANS.md`、零依赖共享契约（AG-UI 1.0 + `UIMessage` v2、HMAC/Ed25519 类型、引用与冲突类型、BigInt 精确成本、增量 Partial JSON、A2UI 校验器、安全清洗与 Mermaid 修复）。
- [x] **F1**：无状态 BFF（Cookie/CSRF/Origin 守卫、生产登录/登出端点与 `MEOWCONSOLE_RUNTIME_MODE` 严格生产 vs `local_demo` 分离、零 Token Passthrough 独立 `aud` 换发、Node 原生 SQLite WAL 持久化事件日志与重启恢复、`Last-Event-ID` 无丢帧 SSE、7 套后端协议适配器）。
- [x] **F2**：前端 3D `(ts/seq/epoch)` 收敛状态机、单调 `revision` Barge-In、残缺 AST 流式 Markdown（零 `dangerouslySetInnerHTML`）、Thinking 块、工具折叠卡 + Spill-URI 抽屉、Subagent 时间线、Hard Abort / Steer（含 `ownerId` 校验）/ Lossless Fork / Session Browser。
- [x] **F3**：密码学 HITL 审批控制面（HMAC-SHA256 挑战 + JCS/Ed25519 双权威 `PinnedKeyRegistry` + 7 项 `resume_approval` 重验 + SoD 防自批 + 审批端 PII 脱敏 + Diff Trojan Source BiDi 高亮 + PlanMode 锁 + 诚实远程状态核验 EMILIA 对账 + 审批后 SSE 终态收敛防死锁 + Async Inbox）。
- [x] **F4**：引用溯源侧边栏（`chunk://` 句柄与 snake_case 引用数组归一、PDF 0–1000 BBox 视觉高亮、Ragas 逐字核验、`PreBoostScore`、`CONTESTED` 人类裁决）、`MeowWiki` 多视图/图谱（`out_links` 构边、行号剥离、`?slug=` 深度路由）/Lint/`SKILL.md` 导出工作台与用户记忆隐私面板（RTBF + `ownerId` 隔离）。
- [x] **F5**：MCP Apps（SEP-1865）独立 Origin `:3001` 双层 iframe 隔离宿主 + SHA-256 防 Rug-Pull + 严格外层/内层防 RCDATA 走私 CSP + `postMessage` JSON-RPC 桥 + 反向 L2 工具经 Host 本地加密 HITL 审批 + 动态 MCP App 注册表。
- [x] **F6**：BigInt 微美元成本表、OTel W3C `traceparent`（流式自动落库 `SERVER` Span）、显式反馈采集、Admin 3 级止损控制台、A11y/合规标识、生产部署包（Dockerfile/Nginx/Compose/K8s/CI/Runbook）与全量安全加固回归测试。

## Outcomes

- `npm run typecheck`（`tsc --noEmit`，`strict: true` + `noUncheckedIndexedAccess`）：**0 errors**
- `npm run lint`（ESLint + `react/no-danger: error`）：**0 errors, 0 warnings**
- `npm run test`（Vitest 测试套件：单测 / React DOM 渲染 / 安全攻防 / 7 后端契约 / SQLite 重启恢复 / 生产登录与 HITL 闭环回归）：**100% 通过**
- `npm run build`（Next.js 16.5.3 Turbopack 生产构建）：**4 交互页面（`/`、`/inbox`、`/wiki`、`/ops`）+ 18 BFF Route Handlers 全绿**
