# MeowConsole 实施计划活文档（ExecPlans）

## 架构基线
构建与后端语言解耦的「全栈流式交互前端 + HITL 审批控制面」纯零示例通用服务模板 `MeowConsole`（主站 `:3000` + MCP Apps 外层独立隔离源 `:3001`），一套 React 19 / Next.js 15 外壳 80%+ 复用并原生对接 7 套后端。

## Progress

- [x] **F0**：项目脚手架、`AGENTS.md`/`PLANS.md`、零依赖共享契约（AG-UI 1.0 + `UIMessage` v2、HMAC/Ed25519 类型、引用与冲突类型、BigInt 精确成本、增量 Partial JSON、A2UI 校验器、安全清洗与 Mermaid 修复）。
- [x] **F1**：无状态 BFF（Cookie/CSRF/Origin 守卫、零 Token Passthrough 独立 `aud` 换发、Node 原生 SQLite WAL 持久化事件日志、`Last-Event-ID` 无丢帧 SSE、WebSocket 降级、7 套后端协议适配器）。
- [x] **F2**：前端 3D `(ts/seq/epoch)` 收敛状态机、单调 `revision` Barge-In、残缺 AST 流式 Markdown（零 `dangerouslySetInnerHTML`）、Thinking 块、工具折叠卡 + Spill-URI 抽屉、Subagent 时间线、Hard Abort / Steer / Lossless Fork / Session Browser。
- [x] **F3**：密码学 HITL 审批控制面（HMAC-SHA256 挑战 + JCS/Ed25519 双权威 `PinnedKeyRegistry` + 7 项 `resume_approval` 重验 + SoD 防自批 + 审批端 PII 脱敏 + Diff Trojan Source BiDi 高亮 + PlanMode 锁 + EMILIA 对账 + Async Inbox）。
- [x] **F4**：引用溯源侧边栏（`chunk://` 句柄流式解码、PDF 0–1000 BBox 视觉高亮、Ragas 逐字核验、`PreBoostScore`、`CONTESTED` 人类裁决）、`MeowWiki` 多视图/图谱/Lint/`SKILL.md` 导出工作台与用户记忆隐私面板（RTBF）。
- [x] **F5**：MCP Apps（SEP-1865）独立 Origin `:3001` 双层 iframe 隔离宿主 + SHA-256 防 Rug-Pull + 严格 CSP + `postMessage` JSON-RPC 桥 + 反向 L2 工具经 Host HITL 审批 + 动态 MCP App 注册表。
- [x] **F6**：BigInt 微美元成本表、OTel W3C `traceparent`、显式反馈采集、Admin 3 级止损控制台、A11y/合规标识、生产部署包（Dockerfile/Nginx/Compose/K8s/CI/Runbook）与双源端到端终验。

## Outcomes（2026-12-18 F0 → F6 全量终验通过）

- `npm run typecheck`（`tsc --noEmit`，`strict: true` + `noUncheckedIndexedAccess`）：**0 errors**
- `npm run lint`（ESLint + `react/no-danger: error`）：**0 errors, 0 warnings**
- `npm run test`（Vitest 4 测试套件：单测 / React DOM 渲染 / 安全攻防 / 5 后端契约）：**22/22 passed (728ms)**
- `npm run build`（Next.js 15.5.31 生产构建）：**Compiled in 1.34s，7 页面 + 14 BFF Route Handlers 全绿**
- **双源实时端到端冒烟实测（`:3000` 主站 + `:3001` 独立外层沙箱代理）**：**8/8 全通过**（`:3001` CSP 隔离代理、4 页面 `X-Frame-Options: DENY`、`HttpOnly` 会话 Cookie、SSE `X-Accel-Buffering: no` 首帧 ping 与 `Last-Event-ID: 3` 无丢帧补发、SoD 自批拦截 `403` → 独立审批人双权威 Ed25519 签批 `200` → 重放拦截 `409`、MCP App 未授权工具 `403` 与合法 L2 报价单转 HITL、Admin Kill Switch Pre-Stream `503`）。
