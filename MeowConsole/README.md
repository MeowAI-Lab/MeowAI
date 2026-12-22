# MeowConsole

**全栈流式交互前端 + 加密 HITL 审批控制面**通用服务模板（主站 `:3000` + 独立外层 MCP Apps 隔离沙箱源 `:3001`）。

基于 **Next.js 16.5.3（App Router + 18 个无状态 BFF Route Handlers）+ React 19 + TypeScript Strict + Tailwind CSS v4**，通过 **AG-UI 1.0 / Vercel `UIMessageStream` v2 统一协议适配层**，让一套纯净零示例前端外壳 80%+ 代码复用并无缝切换对接 `MeowRAG`（`:8000`）、`MeowWiki`（`:8020`）、`MeowFlow`（`:8010`）、`MeowHarness`（`:8090`）、`MeowGate`（`:8095`）、`MeowVoice`（`:8030`）与 `MeowHub`（`:8040`）。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| 生产认证闭环（`POST /api/auth/login` + `POST /api/auth/logout`、严格 `production` Fail-Closed vs 显式 `local_demo` 演示模式、OIDC 反向代理信任头校验 + 口令登录 UI） | `Production-Ready` | 生产默认拒绝弱密钥与自动建会话，401 自动呈现登录门禁；本地 Compose 可通过 `MEOWCONSOLE_RUNTIME_MODE=local_demo` 显式启用演示模式。 |
| 默认禁用的开发切角路由、同租户 `ownerId` 隔离（会话 / Run Abort & Steer / 记忆 / 冲突 / Spill Blob）、零 `dangerouslySetInnerHTML` 安全渲染、Playwright 纯模板 E2E | `Production-Ready` | 覆盖外链图片防泄密、XSS/Mermaid/RCDATA CSP 拦截、最小权限签发 `v1.*` Bearer（严禁 approver 提权为 admin）与身份隔离。 |
| 真实两步 SSE 消费与断流报错、真实多后端 HITL 审批闭环（含可配置超时、审批后 SSE 终态收敛防死锁、诚实远程 EMILIA 对账）、7 后端并行 Kill Switch 广播 | `Production-Ready` | 与后端真实协议闭环，杜绝 digest 失配、审批后死锁与伪造 `EXECUTED` 回执。 |
| Node SQLite WAL 重启恢复事件日志（自动建目录 + 恢复 `seq`/`terminalRuns`）与单实例内存会话状态存储 | `Local-Reference` | 零外部依赖单实例可跑，进程重启不冲突。 |
| 分布式 Redis/Postgres 多副本共享会话、审批账本与跨节点 SSE 扇出 | `Extension-Hook` | 按多副本高可用生产部署需求接入共享存储与消息总线。 |

## 核心能力

- **无状态零信任 BFF 与 7 后端归一（18 个 BFF Route Handlers）**：`HttpOnly` 会话 Cookie + 强制 CSRF (`timingSafeEqual`) + 严格 Origin 白名单防护、生产登录/登出端点（OIDC 反向代理信任头 + 口令登录）、零前端密钥、零 Token Passthrough（为 `MeowFlow`/`MeowHarness`/`MeowGate`/`MeowVoice`/`MeowHub` 签发严格按角色收敛的 `v1.*` RFC 8707 `aud` 短时凭证，为 `MeowRAG`/`MeowWiki` 签发 HS256 JWT）、Pre-Stream 401/403/429/503 真实状态码门禁。
- **无丢帧流式与双向控制**：Node 原生 SQLite WAL 持久化事件日志（启动自动建父目录并恢复 `MAX(seq)` 与终态集合）、`Last-Event-ID` 补发（Subscribe→Replay→Dedup）、首帧 `: ping` + 15s 保活、`X-Accel-Buffering: no`、3D `(ts/seq/epoch)` 收敛 Reducer、单调 `revision` Barge-In、工具单调秩、Hard Abort / Mid-Flight Steer（含 `ownerId` 权限校验）/ Lossless `fork_session`。
- **零 `dangerouslySetInnerHTML` 安全渲染**：残缺 AST 流式 Markdown、URL 协议白名单、`ALLOWED_IMG_HOSTS` 外链图片防数据外泄拦截器（支持点击显式授权加载 HTTPS 图片）、OpenDeepWiki Mermaid 语法自动修复 + Cline 线性 SVG `click` 拦截、跨分片 `<think>` 缓冲防断裂、终端 ANSI/OSC 52 清洗、A2UI 校验器（环路/白名单/降级）。
- **密码学 HITL 审批控制面**：HMAC-SHA256 无状态 UI 挑战 + JCS (RFC 8785) + Ed25519 (RFC 8032) 双权威 `PinnedKeyRegistry` + 7 项 `resume_approval` 原子重验（Kill Switch / Capability Shedding / SoD 禁自批 / TTL Fail-Closed / 乐观锁 / `plan_hash` / 单次幂等与远程状态核验 EMILIA 对账）+ 审批端 Fail-Closed PII 脱敏 + **Diff Trojan Source `U+202E` BiDi 高亮告警**。
- **引用溯源与 Wiki 多视图工作台**：`chunk://N` 句柄流式解码与 snake_case/camelCase 引用统一归一、孤儿剥离、Ragas 逐字核验、WeKnora `PreBoostScore`、PageIndex PDF 0–1000 BBox 视觉定位、Cognee `CONTESTED` 事实冲突人工裁决、用户记忆 RTBF 物理遗忘（按 `ownerId` 隔离）、`MeowWiki` 知识图谱（`out_links` 构边、行号剥离、`?slug=` 深度直达）/五视图/Lint 100/`SKILL.md` 反导出。
- **MCP Apps (SEP-1865) 双层 Iframe 隔离沙箱**：独立 Origin (`:3001`) 外层代理页核验 SHA-256 防 Rug-Pull + 严格 CSP（含 `base-uri 'none'` 与防 RCDATA/属性走私的内层 CSP 注入器）→ 嵌套内层 `sandbox="allow-scripts"` 不透明沙箱 → `postMessage` 反向工具调用经宿主白名单与本地加密 HITL 审批（绝不误发往外部后端）。
- **FinOps 精确成本 & 3 级止损运维面**：`BigInt` 微美元精确计费（防 `reasoning_tokens` 2× 双算）、OTel W3C `traceparent`（每次流式运行自动记录 `SERVER` Span，流式 `UNSET` 不误报、`metadata_only`）、显式/隐式反馈采集与 Admin 3 级止损控制台。

## 快速开始

```bash
# 1. 安装依赖
npm install

# 2. 运行全量静态检查、单测/安全/契约测试与生产构建
npm run ci

# 3. 本地双源开发启动（纯净空白前端壳，按需对接已启动的后端服务）
npm run dev:sandbox   # 终端 1：启动独立外层 MCP Apps 隔离源 (:3001)
npm run dev           # 终端 2：启动主站与 BFF (:3000)
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急手册 [incident_response.md](deploy/runbooks/incident_response.md)。
