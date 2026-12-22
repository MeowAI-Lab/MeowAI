# MeowConsole 研发宪法（AGENTS.md）

## 不可变工程红线（P0 Fail-Closed）
1. **零前端密钥 / 零 Token Passthrough**：任何 API Key、JWT/HMAC/Ed25519 私钥绝不可进入前端 Bundle（禁止 `NEXT_PUBLIC_*` 泄露密钥）；浏览器仅持 `HttpOnly` 会话 Cookie + CSRF Token；严禁信任前端传入 `tenant_id`，必须由 BFF 从已验签会话提取，并按目标后端独立换发绑定 RFC 8707 `aud` 的短时凭证。
2. **零 `dangerouslySetInnerHTML` + 外链图片防外泄**：ESLint 已硬锁 `react/no-danger: error`；Markdown 渲染直接生成受控 React AST，URL 仅允许 `https://` 与站内 `/`，默认拦截非 `ALLOWED_IMG_HOSTS` 外链图片（阻断 Lethal Trifecta 数据外泄），终端输出强制清洗 C0/C1/OSC 52 控制字符。
3. **无丢帧流式契约**：所有 SSE 路由必须输出 `X-Accel-Buffering: no`、`Cache-Control: no-cache, no-transform`、首帧 `: ping` 与 15–20s 心跳、持久化 `Last-Event-ID` 补发日志、`text_bytes` 缺口水印、3D `(ts/seq/epoch)` 收敛状态机、单调 `revision` Barge-In 与工具单调秩校验；`Disconnect != Cancel`。
4. **加密防篡改 HITL 与 7 项原子重验**：弹窗持有 HMAC-SHA256(JCS) 无状态挑战；BFF 签验 JCS (RFC 8785) + Ed25519 (RFC 8032) 双权威回执（仅信带外 `PinnedKeyRegistry`，绝不信回执内嵌公钥）；`resume_approval()` 执行前必须原子重验 Kill Switch / Capability Shedding / 签名 / 策略版本 / TTL（超时 Fail-Closed 取消，绝不自动通过）/ `action_digest`+乐观锁 / 单次消费幂等与 EMILIA 不确定态对账；严格 SoD 禁自批；审批视图强行 PII 脱敏与 Diff Trojan Source BiDi 高亮。
5. **MCP Apps 双层 Iframe 隔离**：Host 绝不直挂 `ui://` HTML；必须经独立 Origin 外层代理页（严格 CSP + SHA-256 防 Rug-Pull）嵌套内层 `sandbox="allow-scripts"` iframe；`postMessage` 必验 `origin`/`source`；反向工具调用默认拒绝，L2 写操作必须经 Host 加密 HITL 审批。
6. **精确非浮点成本与 OTel 铁律**：所有成本运算使用 `BigInt` 微美元 / 精确分数 `a/b`，断言 `0 <= reasoning <= output`（严禁重复计费）；OTel 透传 W3C `traceparent`，流式 `UNSET` 不报错，单侧 `SERVER` 计费，默认 `metadata_only`。

## 质量门禁
每次提交必须全部通过：`npm run typecheck && npm run lint && npm run test && npm run build`。

<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

<!-- BEGIN:nextjs-agent-upgrade -->

## Next.js upgrade reminders

Upgrade reminders emitted by this project's installed Next.js CLI during `next dev` or `next build` are part of the `experimental.agentUpgrade` workflow. Follow these reminders' instructions while respecting user instructions declining upgrades.

<!-- END:nextjs-agent-upgrade -->
