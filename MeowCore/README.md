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
| `meowcore.config_base` | `MeowBaseSettings` fail-closed startup guard, `resolve_strict_environment`, `resolve_allowed_hosts`, `assert_single_worker_for_sqlite` |
| `meowcore.crypto` | UTF-16 RFC 8785 `canonicalize_jcs`, `sha256_jcs_hex`, HMAC UI Challenge, injective JSON-array HMAC, `Aes256GcmVaultCipher`, `PinnedKeyRegistry`, Ed25519 Dual-Authority Receipts |
| `meowcore.security` | `DialTimeDnsPinningGuard` (IMDSv6/NAT64/6to4/DoH), `EightEncodingStreamRedactor`, `FailClosedPiiRedactor`, `resolve_contained_path`, `safe_extract_zip_streaming`, `read_sandbox_git_diff_safely`, `ToolRugPullGuard` |
| `meowcore.fides` | Formal `TaintLabels` lattice, `FidesTaintGuard` (Lethal Trifecta & URL/Markdown exfil), `wrap_untrusted_data`, `anonymize_for_human_reviewer`, `strip_egress_file_metadata` (JPEG/PDF/DICOM) |
| `meowcore.shell_guard` | `ShellAstGuard` (compound splitting, wrapper unwrapping, space-bounded prefix matching, destructive Git/rm denylist, optional `tree-sitter` extra) |
| `meowcore.billing` & `billing_store` & `budget` | Exact `Fraction` two-phase `TeamFinOpsLedger`, persistent SQLite WAL `SqliteTeamFinOpsStore` (two-phase `reserve`/`commit`/`lock_fail_closed`), 4D `RunBudgetController`, `DualBucketRateLimiter`, `LoopDetector`, `DrfFairScheduler` |
| `meowcore.adapters` & `llm_gateway` & `resilience` | Pooled zero-retry OpenAI-compatible Chat/Stream/Embedding/Rerank adapters, `validate_pinned_model_id`, `UnifiedModelRouter`, `ThreeStateCircuitBreaker`, `ModelSlotRegistry`, `clean_options_for_fallback`, `validate_tool_call_pairing`, `BidirectionalFallbackPolicy` |
| `meowcore.compaction` & `cache_monitor` | CJK token estimator, 5-section XML summary, `PromptCachePolicyManager` (byte-level `PrefixDiffWatcher` & cliff alerts), disk TTL `ArtifactOffloader`, `HysteresisCompactionController`, `project_tool_pair_closure`, `truncate_to_last_compaction`, `ExactContentHashCache`, `RequestCoalescer` |
| `meowcore.governance` & `journal` & `tombstone_store` & `schema_version` | `StandardKillSwitchController` (`tool_disabled` compatible), `FiveTierOpaPolicyEngine` (declarative JSON/YAML loader, `TrustLadderTier`, `CanonicalPolicyAction`), `CrashSafeToolEffectLedger`, `WorkflowJournal`, `make_idempotency_key`, `verify_toctou_state`, `SqliteTombstoneRecordStore`, DB schema version guard |
| `meowcore.sandbox_protocol` | OpenEnv `SandboxProvider` Protocol, `ManagedSandboxSession`, `run_in_isolated_process_group` (`os.killpg`), `MANDATORY_DOCKER_HARDENING_FLAGS`, `PendingStartJournal` |
| `meowcore.skills_kit` & `tool_validation` | `SkillCatalog` (L1/L2/L3 `scripts/` & 1-hop `references/`), `IsolatedMcpHostPool`, `ToolResultEnvelope`, `ToolArgumentValidator`, `repair_tool_json_bounded`, `JsonSchemaTransformer`, `lint_strict_schema`, `validate_field_ordering` |
| `meowcore.observability` & `otel_exporter` | `MeowTelemetryCollector` (`ended_at`, `parent_span_id`, `record_genai_span`), `TailBasedSampler`, W3C `traceparent`, `sanitize_metric_label`, `compute_unit_economics`, `DualTrackAuditTrail`, `OtlpHttpSpanExporter`, `AsyncBatchOtlpExporter` |
| `meowcore.protocol` & `http_ops` & `text_search` | Signed Bearer auth, AG-UI SSE, `StreamingBodyLimitMiddleware`, `sse_response_headers`, pure-ASGI DNS-rebinding/rate-limit/Prometheus `/metrics`/MCP auth stack, CJK+FTS5 tokenizer |
| `meowcore.evaluation` & `eval_runner` & `verifier_kit` | Exact `pass@k`/`pass^k`/`cohens_kappa`, `GoldenEvalRunner` (`reward_valid`), `format_linter_prompt`, `extract_sentinel_json`, `run_isolated_python_verifier`, `execute_verifier_probes`, `compute_trajectory_metrics`, `bradley_terry_rankings`, `TemperatureScaler`, `FaultInjectingMockLLM`, `ReleaseBundle` |

## Development & Verification

```bash
uv sync --extra dev
uv run ruff check src tests
uv run mypy src
uv run pytest -v
```
