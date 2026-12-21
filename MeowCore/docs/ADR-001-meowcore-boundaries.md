# ADR-001: `MeowCore` Architectural Boundaries (What Belongs in Core vs. What Permanently Stays in Template Repos)

- **Status**: Accepted (Wave 3 · 2026-12-19)
- **Scope**: `MeowCore` + all 7 Python template services (`MeowRAG`, `MeowWiki`, `MeowFlow`, `MeowHarness`, `MeowGate`, `MeowVoice`, `MeowHub`) + `MeowConsole` (TypeScript/Next.js)

---

## 1. Context & Problem

As the `MeowAI` pure template suite grew to 8 independent templates plus 1 shared library (`MeowCore`), two opposing failure modes emerged:

1. **Copy-Paste Drift (Too Little in `MeowCore`)**: Hand-rolled copies of RFC 8785 JCS, SSRF IP filtering, PII regexes, HMAC approval challenges, kill-switch enum normalizers, and Bearer admin checks drifted across repos (causing real bugs such as `1e-07` JCS drift, CGNAT/6to4 SSRF bypass, and silent `NORMAL` kill-switch fallback).
2. **Monolith Creep (Too Much in `MeowCore`, explicitly rejecting `CORE-03`)**: Merging heterogeneous execution architectures (RAG retrieval loops, Wiki compilation, deterministic `StateGraph` orchestration, `PureHarnessLoop`, System-1 pre-routing, realtime audio pipelines, multi-harness PTY hosting) into a single "god runtime" inside `MeowCore` would destroy `MeowAI`'s foundational promise: **every template repo can be copied out and deployed independently with zero unwanted coupling**.

This ADR locks the permanent architectural redline between `MeowCore` and each template repository.

---

## 2. Decision: Strict Layer-0 Primitives Only

### 2.1 What **MUST** Live in `MeowCore` (Canonical Single Source of Truth)

`MeowCore` is a **pure, zero-network-hop Python library** (plus cross-language JSON golden contracts) strictly limited to **domain-agnostic, cross-cutting engineering primitives**:

| Category | Canonical Modules in `MeowCore` | Enforcement / Parity Rule |
| --- | --- | --- |
| **Cryptography & Wire Integrity** | `meowcore.crypto` (`canonicalize_jcs`, `sha256_jcs_hex`, `issue_hmac_ui_challenge`, `verify_hmac_ui_challenge`, `sign_approval_hmac_array`, `Aes256GcmVaultCipher`, Ed25519 `PinnedKeyRegistry`, dual-authority receipts) | Locked byte-for-byte with `MeowConsole` (TS) via `contracts/jcs_hmac_golden_vectors.json`. |
| **Security & Egress Defenses** | `meowcore.security` (`is_forbidden_ip`, `validate_url_ssrf`, `DialTimeDnsPinningGuard`, `EightEncodingStreamRedactor`, `FailClosedPiiRedactor`, `PII_PATTERNS`, `strip_invisible_unicode`, `resolve_contained_path`, `safe_extract_zip_streaming`, `ToolRugPullGuard`) | All services MUST delegate SSRF/IP checks, invisible-Unicode stripping, and base PII patterns here. |
| **Auth, Ops & Wire Contracts** | `meowcore.protocol`, `meowcore.governance` (`issue_signed_bearer_token`, `verify_signed_bearer_token`, `make_bearer_admin_dependency`, `StandardKillSwitchLevel`, `normalize_kill_switch_level`, `mount_standard_ops_routes`, `MeowErrorEnvelope`, `format_agui_sse`) | All 7 backends MUST expose `GET /healthz`, `GET /readyz`, and admin-gated `POST /v1/admin/kill-switch` using `normalize_kill_switch_level` (fail-closed on unknown levels). |
| **Fail-Closed Configuration** | `meowcore.config_base` (`MeowBaseSettings`, `validate_production_secret`, `is_dev_environment`, `resolve_allowed_hosts`) | Every service `Settings` class MUST inherit `MeowBaseSettings` and use `resolve_allowed_hosts` for DNS-rebinding middleware. |
| **Unified Model HTTP Adapters & Hygiene** | `meowcore.adapters`, `meowcore.llm_gateway` (`OpenAICompatibleChatAdapter`, `OpenAICompatibleEmbeddingAdapter`, `HttpRerankAdapter`, `resolve_llm_provider_mode`, `UnifiedModelRouter`) | Enforces `inner_llm_max_retries == 0` globally; switches cleanly via `MEOW_LLM_PROVIDER=scripted\|openai_compat`. |
| **FinOps, OTel Privacy & Eval Math** | `meowcore.billing`, `meowcore.observability`, `meowcore.evaluation` (`TeamFinOpsLedger`, `AtomicBoundedRateLimiter`, `MeowTelemetryCollector`, `exact_pass_at_k`, `exact_pass_hat_k`, `bernoulli_pass_pow_k`) | Exact `Fraction` billing (`SERVER`-only, `reasoning_tokens <= output_tokens`), `metadata_only` privacy default, unambiguous hypergeometric vs. Bernoulli pass metrics. |

### 2.2 What **MUST NEVER** Enter `MeowCore` (Permanent Non-Goals)

The following **permanently stay inside their respective template repositories** and MUST NEVER be merged into `MeowCore`:

1. **Execution Loops & Orchestration Engines**: `MeowFlow`'s `StateGraph`/Checkpointer/Saga engine, `MeowHarness`'s `PureHarnessLoop`/PlanMode/Daemon, `MeowGate`'s 7-stage pre-router & batch engine.
2. **Knowledge & Storage Engines**: `MeowRAG`'s hybrid search/chunking/ingestion/RRF pipeline, `MeowWiki`'s raw-source compilation/Obsidian Vault sync/write guards.
3. **Media & Platform Hosting Planes**: `MeowVoice`'s VAD/barge-in/WebRTC/SIP media pipeline, `MeowHub`'s `HarnessV1` multi-CLI hosting & egress proxy plane.
4. **Domain-Specific Business Logic, Prompts, Schemas, or Example Corpora**: Neither `MeowCore` nor any template repo may bundle fictional vertical business examples (enforced by `scripts/check_domain_purity.py`).
5. **Cross-Sibling Direct Python Imports**: No template repo may import another sibling template package (`meowrag`, `meowwiki`, `meowflow`, `meowharness`, `meowgate`, `meowvoice`, `meowhub`). Sibling communication occurs exclusively over HTTP/REST, AG-UI SSE, A2A, or Stateless MCP (enforced automatically by `check_single_repo_isolation()` in `scripts/check_domain_purity.py`).

---

## 3. Single-Repo Detachment Guarantee

Any template repository (e.g., `MeowRAG` or `MeowFlow`) can be extracted into a standalone repository at any time by:

1. Copying the template directory out of `MeowAI/`.
2. Changing `[tool.uv.sources]` in `pyproject.toml` from `meowcore = { path = "../MeowCore", editable = true }` to a versioned Git tag or internal PyPI wheel (`meowcore = { git = "...", tag = "v0.1.0" }`).
3. Running `uv sync` — zero code changes required.

---

## 4. Consequences & Automated CI Enforcement

- **Purity & Isolation Gate** (`scripts/check_domain_purity.py`): Fails CI on any cross-sibling Python import or domain/example leak.
- **Golden Cross-Language Parity** (`MeowCore/tests/test_meowcore_full.py` & `MeowConsole/tests/contract/meowcore-golden-parity.test.ts`): Fails CI if Python and TypeScript JCS/HMAC outputs ever diverge by a single byte.
- **Default Boot & Security Negative Gates** (`test_default_boot_smoke.py` + `test_http_security_negative.py` in all 7 backend repos): Fails CI if any service breaks `/healthz`, `/readyz`, Docker host allowlisting, `MeowBaseSettings` inheritance, or fail-closed auth/kill-switch behavior.
