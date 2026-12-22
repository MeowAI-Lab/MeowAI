# MeowAI-python Architecture & Operational Contracts

`MeowAI-python` is a 9-repository enterprise AI service template suite composed of **1 shared Layer-0 foundation library (`MeowCore`)**, **7 independent Python backend templates**, and **1 full-stack Next.js streaming control plane (`MeowConsole`)**.

---

## 1. Five-Layer Architecture

| Layer | Repository | Default Port(s) | Responsibility |
| :--- | :--- | :--- | :--- |
| **Layer 0** | `MeowCore` | Library (0 network hops) | RFC 8785 UTF-16 JCS, HMAC-SHA256 UI Challenge, Ed25519 Dual-Authority Receipts, AES-256-GCM, IMDSv6 SSRF & 8-Encoding Streaming DLP, Exact `Fraction` FinOps, Pure-ASGI HTTP Governance (`DnsRebindingGuardMiddleware`, IP Pre-Auth Rate Limit, `MCPBearerAuthMiddleware` + `ContextVar`, Fail-Closed `/metrics`), OTLP/HTTP Export, Golden Eval Runner |
| **Layer 1** | `MeowConsole` | `:3000` (UI/BFF), `:3001` (Sandbox Proxy) | Full-stack streaming UI, AG-UI 1.0 SSE consumer, cryptographic HITL approval control plane, MCP Apps double-iframe isolation, unified Kill-Switch ops console |
| **Layer 1** | `MeowVoice` | `:8030` | Real-time full-duplex audio/video gateway (WebRTC / SIP-PSTN / S2S / Cascade / Dual-Brain / VAD barge-in) |
| **Layer 2** | `MeowHub` | `:8040` (Control Plane), `:8041` (Egress Proxy) | Multi-harness hosting gateway (7 `HarnessV1` adapters), zero-credential outbound egress proxy, team FinOps & SCIM offboarding |
| **Layer 3** | `MeowGate` | `:8095` | System-1 loop-free gateway: fast routing, strict JSON extraction, 50%-discount async cloud batch processing, calibrated cheap judge |
| **Layer 3** | `MeowFlow` | `:8010` | Deterministic `StateGraph` orchestration, durable checkpointing (SQLite WAL / PostgreSQL / Temporal), pluggable harness, HITL interrupt/resume |
| **Layer 3** | `MeowHarness` | `:8090` | Pure minimal `while`-loop coding/research harness with sandboxed workspace, compaction, hooks, plan mode, and mandatory verifier |
| **Layer 4** | `MeowRAG` | `:8000` | Enterprise hybrid retrieval (SQLite FTS5 / PG16 `pgvector` + FTS + RLS), document ingestion, rerank circuit breaker, Agentic RAG + Stateless MCP |
| **Layer 4** | `MeowWiki` | `:8020` | Zero-RAG enterprise LLM Wiki (SQLite WAL / PG16), Obsidian vault sync, 5-view compilation, `SKILL.md` export, Stateless MCP |

---

## 2. Cross-Service Security & Governance Invariants

1. **Strict Single-Repo Isolation (`ADR-001`)**:
   - No sibling backend may import or depend on another sibling backend; only `meowcore` may be imported directly. Cross-service calls use HTTP/REST or Stateless MCP (`/mcp`) over the network.
   - Enforced on every PR by `scripts/check_domain_purity.py`.
2. **Defense-in-Depth ASGI Middleware Order (Starlette LIFO)**:
   - Outermost: `DnsRebindingGuardMiddleware` — RFC 3986 `Host` allowlist (handles IPv6 `[::1]:8000`, includes `host.docker.internal`, exempts `/healthz`, `/readyz`, `/v1/health` for Kubernetes Kubelet Pod-IP probes, fails closed on empty/malformed `Host`).
   - Middle: `TenantRateLimitAndMetricsMiddleware` — pre-auth rate limiting keyed strictly by peer IP (never trusting unverified `X-Tenant-Id` / `X-Org-Id` / `Authorization` headers), with matched route templates and `__unmatched__` 404 cardinality collapse for Prometheus metrics.
   - Inner: `MCPBearerAuthMiddleware` — verifies sync/async Bearer verifiers, binds the verified principal to `scope["state"]["mcp_principal"]` and `MCP_PRINCIPAL_CTX` (`ContextVar`) with `try/finally` reset.
3. **Fail-Closed Production Environment Resolution**:
   - `resolve_strict_environment()` checks service-specific `*_ENVIRONMENT` / `*_ENV` / `*_PROFILE` and global `MEOW_ENV` / `MEOW_ENVIRONMENT` with anti-downgrade precedence (any non-dev value enforces production fail-closed checks).
   - `MeowBaseSettings` propagates global `MEOW_ENV`, `MEOW_HMAC_SECRET`, `MEOW_TELEMETRY_PRIVACY_MODE`, `MEOW_ZDR_ENFORCED`, and `MEOW_INFERENCE_GEO` across all subclasses while preserving `MEOW<SVC>_*` overrides.
   - `GET /metrics` fails closed (HTTP 503) in non-dev environments if `MEOW_METRICS_BEARER_TOKEN` is unset or weak.
   - `GET /readyz` returns HTTP 503 when `StandardKillSwitchLevel.GLOBAL_KILL` is active or the readiness probe returns `False`.
4. **Cross-Language Cryptographic Parity**:
   - `MeowCore/contracts/jcs_hmac_golden_vectors.json` locks byte-for-byte RFC 8785 UTF-16 JCS canonicalization and stateless HMAC-SHA256 UI challenge verification between Python `MeowCore` and TypeScript `MeowConsole`.

---

## 3. Infrastructure & Deployment Topologies

- **Zero-Docker Local Dev**: `./scripts/dev_up.sh <kit>` starts services in topological dependency order (`wiki -> rag -> gate -> flow -> harness -> voice -> hub-proxy -> hub -> console-sandbox -> console`), and `./scripts/dev_down.sh` recursively terminates full process trees.
- **Docker Compose**: Root `docker-compose.yml` uses `COMPOSE_DATABASE_URL` / `COMPOSE_REDIS_URL` (`postgres:5432` / `redis:6379` with Redis `--requirepass`), binds all host ports to `127.0.0.1:`, isolates each SQLite backend onto its own named volume, and runs `meowconsole-sandbox-proxy` on `:3001` alongside `meowconsole` on `:3000`.
- **Live Read-Only Verification**: `make smoke-live` (`python3 scripts/smoke_live.py`) probes `/healthz`, `/readyz` (with Pod-IP `Host`), and DNS-rebinding `403` enforcement across all 10 live ports.
