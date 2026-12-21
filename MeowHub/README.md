# MeowHub — 企业级「多 Harness 统一托管网关」通用服务模板（`:8040` / `:8041`）

`MeowHub` 是企业级 AI 模板矩阵的第 8 根（终极平台层）支柱，参考 **Vercel AI SDK `HarnessV1`** 与 **OpenHands Agent Canvas**，面向企业内部研发平台统一托管 **Claude Code、Codex、Gemini CLI、OpenHands / ACP 生态代理、以及自研 `MeowHarness` / `MeowFlow`**。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| Fail-Closed 启动密钥/CORS 红线、SCIM 离职鉴权、Kill Switch 鉴权/Fail-Closed、Managed Hard Locks、Docker 环境变量对齐 | `Production-Ready` | 全量通过安全与默认启动门禁（默认项目名已清理为中性 `default-project`）。 |
| `:8041` 真实 HTTP 零凭据出站转发代理 (`MEOWHUB_PROXY_FORWARD_MODE=live`，含 3xx 重定向阻断与 8 编码响应 DLP) 与真实外部 CLI 子进程流式桥 (`SubprocessCliHarnessBridge`) | `Production-Ready` | 自动隔离 `$HOME`、清洗宿主机密钥、64 KiB `stderr` 封顶、超时 `SIGKILL` 进程组。 |
| `HarnessV1` 本地参考适配器、FinOps/SOC2 审计、本地隔离沙箱与代理策略评估引擎 | `Local-Reference` | 双端口 `:8040`/`:8041` 零 Docker 可跑。 |

## 核心架构特性

- **统一 `HarnessV1` 契约与 7 大适配器**：
  - 统一纳管 `claude-code`、`codex`、`gemini-cli`、`acp-openhands`、`meowharness`、`meowflow`、`scripted`
  - **Ed25519 挑战-应答桥认证**（仅公钥入沙箱，私钥锁宿主机）+ 6 档权限跨 Harness 精准映射 + 7 项不可覆盖企业 Managed Hard Locks + 全适配器原生 `doReadHistory` 游标回放 + 750s Serverless 时间片切片
  - 内置针对性生产 Bug 防御：Claude 多延迟审批补偿与 `refreshToken` 剥离、Codex 模型钉扎与有界 `stderr`、Gemini 防 `*-flash` 静默重写与 `ConSecA` 初始化校验、OpenHands/ACP 独立 `$HOME` 隔离与禁 `curl | bash`、Mastra `git cat-file` 反 PR 投毒 `AGENTS.md`
- **零凭据沙箱平面与出站代理网闸（`:8041`）**：
  - `NetworkSandboxSession.restricted()` 降权句柄隔离、7 后端矩阵与 `token_in_sandbox` 显式审计、流式字节计数防 ZIP 炸弹、Agno 安全 Bare-Git Diff 读回、Python `BaseException.__context__` 凭据清洗、Orphan Sandbox Reaper、Harbor 双容器对抗验证器
  - `:8041` 网闸实现 `meowhc_` 占位符边际置换、AWS SigV4 重签、RFC 8693 短期换票、Dial-Time DNS Pinning（阻断 RFC1918 / `169.254.169.254` / AWS IMDSv6 `fd00:ec2::254` / RFC 6052 NAT64 / DoH）、`OPTIONS *` 改写、8 编码流式 DLP 脱敏
- **安全治理、团队 FinOps 账单与不可篡改审计**：
  - 5 级 OPA 策略引擎（`[0,999]` 防溢 tier + 平行兄弟调用双重评估防单轮拆单绕过）+ FIDES 污点流 + Tool Rug-Pull 指纹
  - 8 态服务端权威加密 HITL（UTF-16 RFC 8785 JCS + JSON 数组 HMAC-SHA256 + Ed25519 双签收据 + 外置 `PinnedKeyRegistry`）
  - Deny-by-Default RBAC + **SCIM 2.0 离职秒杀**（原子墓碑 + 级联吊销 Virtual Key/Vault 绑定 + 强杀活跃沙箱）
  - 两阶段精确 `Fraction` 预扣硬配额（LLM Token + 沙箱算力 TCO 7 维 Chargeback、`reasoning <= output`、`SERVER`-only OTel & `ReattachedTrace`、双轨哈希链审计 + SOC2 证据包、3 级 Kill Switch）
  - 跨 `(Model, Harness)` 精确超几何 `pass@k` / `pass^k` 评测门禁与 4 探针校验

## 快速上手（零 Docker / 零付费 API）

```bash
uv sync --extra dev
uv run meowhub info
uv run meowhub eval --trials 3
uv run meowhub serve --port 8040        # 控制面
uv run meowhub serve-proxy --port 8041  # 零凭据出站代理网闸
```

## CI 验证门禁

```bash
uv run pytest -v
uv run ruff check src tests
uv run mypy src
```
