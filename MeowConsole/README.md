# MeowConsole

**全栈流式交互前端 + 加密 HITL 审批控制面**通用服务模板（主站 `:3000` + 独立外层 MCP Apps 隔离沙箱源 `:3001`）。

基于 **Next.js 15（App Router + 无状态 BFF）+ React 19 + TypeScript Strict + Tailwind CSS v4**，通过 **AG-UI 1.0 / Vercel `UIMessageStream` v2 统一协议适配层**，让一套纯净零示例前端外壳 80%+ 代码复用并无缝切换对接 `MeowRAG`（`:8000`）、`MeowWiki`（`:8020`）、`MeowFlow`（`:8010`）、`MeowHarness`（`:8090`）、`MeowGate`（`:8095`）、`MeowVoice`（`:8030`）与 `MeowHub`（`:8040`）。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| 默认禁用的开发切角路由、同租户 `ownerId` 会话隔离、零 `dangerouslySetInnerHTML` 安全渲染、Playwright 纯模板 E2E | `Production-Ready` | 覆盖外链防泄密、XSS/Mermaid 拦截、RBAC 与身份隔离。 |
| 真实两步 SSE 消费与断流报错、真实多后端 HITL 审批回传（含 EMILIA 失败对账）、7 后端并行 Kill Switch 广播 | `Production-Ready` | 与后端真实协议闭环，杜绝假成功与伪造终态。 |
| Node SQLite/内存事件日志与本地会话状态存储 | `Local-Reference` | 零外部依赖单实例可跑。 |
| 企业 OIDC/SSO 登录、分布式 Redis/Postgres 多副本会话与 SSE 扇出 | `Extension-Hook` | 按多副本生产部署需求对接外部 IdP 与共享存储。 |

## 核心能力

- **无状态零信任 BFF 与 5 后端归一**：`HttpOnly` 会话 Cookie + CSRF + Origin 防护、零前端密钥、零 Token Passthrough（按目标后端独立签发 RFC 8707 `aud` 短时凭证）、Pre-Stream 401/403/429/503 真实状态码门禁。
- **无丢帧流式与双向控制**：Node 原生 SQLite WAL / Redis 持久化事件日志、`Last-Event-ID` 补发（Subscribe→Replay→Dedup）、首帧 `: ping` + 15s 保活、`X-Accel-Buffering: no`、3D `(ts/seq/epoch)` 收敛 Reducer、单调 `revision` Barge-In、工具单调秩、WebSocket 降级、Hard Abort / Mid-Flight Steer / Lossless `fork_session`。
- **零 `dangerouslySetInnerHTML` 安全渲染**：残缺 AST 流式 Markdown、URL 协议白名单、`ALLOWED_IMG_HOSTS` 外链图片防数据外泄拦截器、OpenDeepWiki Mermaid 语法自动修复 + Cline 线性 SVG `click` 拦截、跨分片 `<think>` 缓冲防断裂、终端 ANSI/OSC 52 清洗、A2UI 校验器（环路/白名单/降级）。
- **密码学 HITL 审批控制面**：HMAC-SHA256 无状态 UI 挑战 + JCS (RFC 8785) + Ed25519 (RFC 8032) 双权威 `PinnedKeyRegistry` + 7 项 `resume_approval` 原子重验（Kill Switch / Capability Shedding / SoD 禁自批 / TTL Fail-Closed / 乐观锁 / `plan_hash` / 单次幂等与 EMILIA 不确定态对账）+ 审批端 Fail-Closed PII 脱敏 + **Diff Trojan Source `U+202E` BiDi 高亮告警**。
- **引用溯源与 Wiki 多视图工作台**：`chunk://N` 句柄流式解码与孤儿剥离、Ragas 逐字核验、WeKnora `PreBoostScore`、PageIndex PDF 0–1000 BBox 视觉定位、Cognee `CONTESTED` 事实冲突人工裁决、用户记忆 RTBF 物理遗忘、`MeowWiki` 知识图谱/五视图/Lint 100/`SKILL.md` 反导出。
- **MCP Apps (SEP-1865) 双层 Iframe 隔离沙箱**：独立 Origin (`:3001`) 外层代理页核验 SHA-256 防 Rug-Pull + 严格 CSP → 嵌套内层 `sandbox="allow-scripts"` 不透明沙箱 → `postMessage` 反向工具调用经宿主白名单与加密 HITL 审批。
- **FinOps 精确成本 & 3 级止损运维面**：`BigInt` 微美元精确计费（防 `reasoning_tokens` 2× 双算）、OTel W3C `traceparent`（流式 `UNSET` 不误报、`SERVER` 单侧计费、`metadata_only`）、显式/隐式反馈采集与 Admin 3 级止损控制台。

## 快速开始

```bash
# 1. 安装依赖
npm install

# 2. 运行全量静态检查、单测/安全/契约测试与生产构建
npm run typecheck
npm run lint
npm run test
npm run build

# 3. 本地双源开发启动（纯净空白前端壳，按需对接已启动的后端服务）
npm run dev:sandbox   # 终端 1：启动独立外层 MCP Apps 隔离源 (:3001)
npm run dev           # 终端 2：启动主站与 BFF (:3000)
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急手册 [incident_response.md](deploy/runbooks/incident_response.md)。
