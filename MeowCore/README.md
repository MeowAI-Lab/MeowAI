# MeowCore — Enterprise AI Shared Engineering Foundation

`MeowCore` is a **pure shared Python library** (NOT a standalone microservice and NOT a business repo) providing the cross-cutting security, cryptography, FinOps billing, observability, governance, model-gateway hygiene, protocol standardization, and evaluation primitives shared across the entire `MeowAI` template suite (`MeowRAG`, `MeowWiki`, `MeowFlow`, `MeowHarness`, `MeowGate`, `MeowVoice`, `MeowHub`) plus cross-language JSON contracts & golden vectors verified against `MeowConsole` (TypeScript/Next.js).

## Design Principles

1. **Pure Library, Zero Network Hop**: Imported directly in-process via `[tool.uv.sources] meowcore = { path = "../MeowCore", editable = true }`, preserving single-repo detachability (switch to wheel/Git tag in 1 line when exporting any template standalone). See [ADR-001: MeowCore Architectural Boundaries](docs/ADR-001-meowcore-boundaries.md).
2. **Zero Business Logic / Zero Domain Corpus**: Contains zero domain-specific fixtures or workflows.
3. **Cross-Language Byte Parity**: `contracts/jcs_hmac_golden_vectors.json` locks byte-for-byte parity between Python `meowcore.crypto` and TypeScript `MeowConsole/src/server/crypto/jcs.ts` + `receipts.ts` (RFC 8785 UTF-16 JCS, SHA-256 canonical digests, stateless HMAC-SHA256 UI challenges).
4. **Fail-Closed By Construction**: Every invariant (key length validation, IMDSv6/NAT64 SSRF blocking, 8-encoding streaming DLP, Fail-Closed PII redaction, `UnpricedModelError`, `reasoning_tokens <= output_tokens`, `UNSET != ERROR`, `SERVER`-only billing, exact hypergeometric `pass@k` / `pass^k`) is enforced in one canonical source of truth.

## Capability Readiness Matrix

| Capability | Status | Notes |
| --- | --- | --- |
| RFC 8785 JCS / HMAC / Ed25519 / AES-256-GCM / Golden Vectors | `Production-Ready` | Byte-level parity verified against `MeowConsole` (TS). |
| IMDSv6/CGNAT/6to4 SSRF Guard, 8-Enc DLP, Fail-Closed `MeowBaseSettings`, Signed Bearer Auth | `Production-Ready` | Enforced across all 7 backend templates. |
| Unified OpenAI-Compatible HTTP Adapters (Chat/Stream/Embedding/Rerank) | `Production-Ready` | Zero inner retries (`inner_llm_max_retries == 0`); toggle via `MEOW_LLM_PROVIDER`. |
| OTLP/HTTP JSON Exporter (`OtlpHttpSpanExporter`), Persistent SQLite WAL FinOps Store (`SqliteTeamFinOpsStore`), Golden Eval Runner (`GoldenEvalRunner`) | `Production-Ready` | Zero extra deps for OTLP/HTTP JSON (`OTEL_EXPORTER_OTLP_ENDPOINT`); native OTel SDK via `uv sync --extra otel`. |
| External KMS/HSM & Distributed Redis Rate Limiter | `Extension-Hook` | Activate on demand when deploying multi-replica production clusters. |

## Module Map

| Module | Shared Primitives |
| --- | --- |
| `meowcore.config_base` | `MeowBaseSettings` fail-closed startup guard (key length, no `CORS * + credentials`, `metadata_only`, `inner_llm_max_retries == 0`) |
| `meowcore.crypto` | UTF-16 RFC 8785 `canonicalize_jcs`, `sha256_jcs_hex`, `b64url_encode/decode`, `issue_hmac_ui_challenge` / `verify_hmac_ui_challenge`, injective JSON-array HMAC, `Aes256GcmVaultCipher`, `PinnedKeyRegistry`, Ed25519 Dual-Authority Receipts |
| `meowcore.security` | `DialTimeDnsPinningGuard` (`fd00:ec2::254` IMDSv6, RFC 6052 NAT64, 6to4/Teredo, numeric IPv4 obfuscation, DoH/DoT block), `strip_cross_host_redirect_headers`, `EightEncodingStreamRedactor`, `FailClosedPiiRedactor`, `resolve_contained_path`, `safe_extract_zip_streaming`, `read_sandbox_git_diff_safely`, `raise_redacted_without_context`, `ToolRugPullGuard` |
| `meowcore.billing` | Two-phase `Fraction` `TeamFinOpsLedger` + `QuotaReservation`, `UnpricedModelError`, `BudgetExceededError`, `AtomicBoundedRateLimiter`, `DrfFairScheduler` |
| `meowcore.observability` | `MeowTelemetryCollector` (`metadata_only`, `UNSET != ERROR`, `SERVER`-only, `ReattachedTrace`), `DualTrackAuditTrail` (NUL/C0 stripping + hash chain + SOC2 evidence bundle) |
| `meowcore.governance` | `StandardKillSwitchLevel` + `StandardKillSwitchController` (accepts both `{level, reason}` and legacy `{active: bool}`), `FiveTierOpaPolicyEngine` (`[0,999]` + parallel sibling double-eval + `shadow()`), 8-state `ApprovalStatus`, `CrashSafeToolEffectLedger` |
| `meowcore.protocol` | `MeowErrorEnvelope`, `format_agui_sse`, `parse_org_and_trace_headers`, optional `mount_standard_ops_routes()` (`GET /healthz` + `POST /v1/admin/kill-switch`) |
| `meowcore.llm_gateway` | `UnifiedModelRouter` (verbatim reasoning passback, cross-provider fallback header stripping, sharded `prompt_cache_key`, ZDR & `inference_geo`) |
| `meowcore.evaluation` | Exact Chen et al. `exact_pass_at_k`, exact Yao et al. `exact_pass_hat_k`, `cohens_kappa`, `run_four_verifier_probes` |

## Development & Verification

```bash
uv sync --extra dev
uv run ruff check src tests
uv run mypy src
uv run pytest -v
```
