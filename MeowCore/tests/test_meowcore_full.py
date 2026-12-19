"""Comprehensive test suite for MeowCore shared engineering foundation library."""

from __future__ import annotations

import io
import json
import math
import zipfile
from datetime import UTC, datetime, timedelta
from fractions import Fraction
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI
from fastapi.testclient import TestClient

from meowcore import (
    Aes256GcmVaultCipher,
    ApprovalStatus,
    AtomicBoundedRateLimiter,
    BillingAttribution,
    BudgetExceededError,
    CrashSafeToolEffectLedger,
    DialTimeDnsPinningGuard,
    DrfFairScheduler,
    DualTrackAuditTrail,
    EightEncodingStreamRedactor,
    FailClosedPiiRedactor,
    FiveTierOpaPolicyEngine,
    MeowBaseSettings,
    MeowErrorEnvelope,
    MeowTelemetryCollector,
    PinnedKeyRegistry,
    PolicyRule,
    PolicyTier,
    SandboxSecurityError,
    SsrfBlockedError,
    StandardKillSwitchLevel,
    TeamBudgetPolicy,
    TeamFinOpsLedger,
    ToolRugPullError,
    ToolRugPullGuard,
    UnifiedModelRouter,
    UnpricedModelError,
    canonicalize_jcs,
    cohens_kappa,
    exact_pass_at_k,
    exact_pass_hat_k,
    format_agui_sse,
    is_forbidden_ip,
    issue_hmac_ui_challenge,
    mount_standard_ops_routes,
    parse_org_and_trace_headers,
    raise_redacted_without_context,
    resolve_contained_path,
    run_four_verifier_probes,
    safe_extract_zip_streaming,
    sanitize_audit_text,
    scrub_urls_for_logs,
    sha256_jcs_hex,
    sign_approval_hmac_array,
    sign_dual_authority_receipt,
    strip_cross_host_redirect_headers,
    strip_invisible_unicode,
    verify_approval_hmac_array,
    verify_dual_authority_receipt,
    verify_hmac_ui_challenge,
)

CONTRACTS_DIR = Path(__file__).resolve().parents[1] / "contracts"


def test_config_base_fail_closed_invariants() -> None:
    ok = MeowBaseSettings()
    assert ok.telemetry_privacy_mode == "metadata_only"
    assert ok.inner_llm_max_retries == 0

    with pytest.raises(ValueError, match="FAIL_CLOSED_PRIVACY_VIOLATION"):
        MeowBaseSettings(telemetry_privacy_mode="full_payload")

    with pytest.raises(ValueError, match="FAIL_CLOSED_CORS_VIOLATION"):
        MeowBaseSettings(cors_allowed_origins=["*"], cors_allow_credentials=True)

    with pytest.raises(ValueError, match="FAIL_CLOSED_SECRET_VIOLATION"):
        MeowBaseSettings(environment="prod", hmac_secret="dev-secret-placeholder-1234567890123456")

    with pytest.raises(ValueError):
        MeowBaseSettings(inner_llm_max_retries=1)


def test_crypto_jcs_utf16_hmac_ed25519_aes_gcm() -> None:
    # UTF-16 code unit ordering: U+1F600 (surrogate 0xD83D 0xDE00) sorts BEFORE U+FF01 (0xFF01)
    assert canonicalize_jcs({"\uff01": 1, "\U0001f600": 2, "b": -0.0, "a": 1.0}) == (
        '{"a":1,"b":0,"\U0001f600":2,"\uff01":1}'
    )
    with pytest.raises(ValueError, match="JCS_NON_FINITE_NUMBER"):
        canonicalize_jcs({"x": math.nan})

    secret = "meowcore-shared-test-hmac-secret-32bytes!!"
    exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    challenge = issue_hmac_ui_challenge(
        {
            "ticketId": "apr_001",
            "tenantId": "org-default",
            "actionDigest": "a" * 64,
            "expectedVersion": 1,
            "policyVersion": "pol-v2026.1",
            "expiresAt": exp,
            "nonce": "nonce_abc",
        },
        secret,
    )
    ok, code, parsed = verify_hmac_ui_challenge(
        challenge,
        secret,
        expected_ticket_id="apr_001",
        expected_tenant_id="org-default",
        expected_action_digest="a" * 64,
        expected_version=1,
        expected_policy_version="pol-v2026.1",
    )
    assert ok is True and code == "VERIFIED" and parsed is not None

    # Tampered MAC must fail closed
    tampered = challenge[:-4] + ("0000" if not challenge.endswith("0000") else "1111")
    ok_bad, code_bad, _ = verify_hmac_ui_challenge(tampered, secret)
    assert ok_bad is False and code_bad == "HMAC_CHALLENGE_TAMPERED"

    # Injective JSON-array HMAC resists newline retupling
    sig_a = sign_approval_hmac_array(
        hmac_secret=secret,
        approval_id="id1\nfoo",
        tool_call_id="tc1",
        tool_name="bash",
        input_digest="d1",
        plan_hash="p1",
    )
    sig_b = sign_approval_hmac_array(
        hmac_secret=secret,
        approval_id="id1",
        tool_call_id="foo\ntc1",
        tool_name="bash",
        input_digest="d1",
        plan_hash="p1",
    )
    assert sig_a != sig_b
    assert verify_approval_hmac_array(
        hmac_secret=secret,
        signature_hex=sig_a,
        approval_id="id1\nfoo",
        tool_call_id="tc1",
        tool_name="bash",
        input_digest="d1",
        plan_hash="p1",
    )

    # AES-256-GCM unique nonces & AAD protection
    cipher = Aes256GcmVaultCipher(b"K" * 32)
    c1 = cipher.encrypt("top-secret-token", aad="org-default")
    c2 = cipher.encrypt("top-secret-token", aad="org-default")
    assert c1 != c2
    assert cipher.decrypt(c1, aad="org-default") == "top-secret-token"
    with pytest.raises(InvalidTag):
        cipher.decrypt(c1, aad="org-other")

    # Dual-authority Ed25519 receipt verification & revocation
    reg = PinnedKeyRegistry.create_default_dev_registry()
    rcpt = sign_dual_authority_receipt(
        reg,
        receipt_type="human.approval.v1",
        key_id="approver-ed25519-k1",
        ticket_id="apr_001",
        org_id="org-default",
        policy_version="pol-v1",
        action_digest="d" * 64,
        plan_hash="p" * 64,
        idempotency_key="idem-1",
        parent_approval_ref=None,
        previous_receipt_hash="0" * 64,
    )
    ok_r, msg_r = verify_dual_authority_receipt(
        reg,
        rcpt,
        expected_action_digest="d" * 64,
        expected_plan_hash="p" * 64,
        expected_policy_version="pol-v1",
    )
    assert ok_r is True and msg_r == "VERIFIED"
    reg.revoke("approver-ed25519-k1")
    ok_rev, msg_rev = verify_dual_authority_receipt(
        reg,
        rcpt,
        expected_action_digest="d" * 64,
        expected_plan_hash="p" * 64,
        expected_policy_version="pol-v1",
    )
    assert ok_rev is False and msg_rev == "UNPINNED_OR_REVOKED_KEY"


def test_security_ssrf_dlp_pii_fs_zip_rugpull() -> None:
    # IMDSv6, NAT64, octal IPv4, CGNAT all blocked
    for forbidden in ("fd00:ec2::254", "64:ff9b::169.254.169.254", "0177.0.0.1", "100.64.0.1", "0x7f000001"):
        bad, _ = is_forbidden_ip(forbidden)
        assert bad is True, f"Expected {forbidden} blocked"
    assert is_forbidden_ip("93.184.216.34")[0] is False

    guard = DialTimeDnsPinningGuard(
        allowed_domains={"api.anthropic.com"},
        resolver_override={"api.anthropic.com": ["160.79.104.10"]},
    )
    pinned = guard.validate_and_pin("https://api.anthropic.com./v1/messages")
    assert pinned.pinned_ip == "160.79.104.10"
    with pytest.raises(SsrfBlockedError):
        guard.validate_and_pin("https://dns.google/dns-query")

    stripped = strip_cross_host_redirect_headers(
        original_url="https://api.a.com/v1",
        redirect_url="https://evil.b.com/steal",
        headers={"Authorization": "Bearer secret", "Accept": "application/json"},
    )
    assert "Authorization" not in stripped and stripped["Accept"] == "application/json"

    # 8-encoding streaming DLP catches reversed & chunk-split secrets
    secret_val = "MeowProdSecret998877"
    redactor = EightEncodingStreamRedactor([secret_val])
    out_stream = redactor.feed_chunk("prefix " + secret_val[:8]) + redactor.feed_chunk(secret_val[8:] + " end") + redactor.flush()
    assert secret_val not in out_stream and "[REDACTED_SECRET]" in out_stream
    rev_out, hits = redactor.redact_text(f"leaked={secret_val[::-1]}")
    assert hits >= 1 and secret_val[::-1] not in rev_out

    assert strip_invisible_unicode("abc\u200bdef") == "abcdef"
    assert scrub_urls_for_logs("https://api.example.com/v1?token=secret") == "https://api.example.com/***"

    # Fail-closed PII redactor
    pii = FailClosedPiiRedactor()
    res = pii.redact("联系 13812345678 邮箱 alice@example.com")
    assert "13812345678" not in res.redacted_text and "alice@example.com" not in res.redacted_text
    fc = pii.redact("sensitive", force_failure_for_test=True)
    assert fc.redacted_text == "[REDACTED_PII_GATEWAY_FAIL_CLOSED]"

    # Path containment + streaming ZIP bomb
    tmp_root = Path("/tmp/meowcore-test-fs")
    tmp_root.mkdir(parents=True, exist_ok=True)
    assert resolve_contained_path(tmp_root, "src/app.py").is_relative_to(tmp_root.resolve())
    with pytest.raises(SandboxSecurityError):
        resolve_contained_path(tmp_root, "VSCODE~1/tasks.json")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", b"A" * 20_000)
    with pytest.raises(SandboxSecurityError, match="ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED"):
        safe_extract_zip_streaming(buf.getvalue(), tmp_root / "unzip", max_extracted_bytes=1024)

    # Exception __context__ cleared
    with pytest.raises(RuntimeError) as exc_info:
        try:
            _secret_local = "sk-ant-do-not-leak"
            raise ValueError(_secret_local)
        except ValueError:
            raise_redacted_without_context(RuntimeError("REDACTED_SAFE_ERROR"))
    assert exc_info.value.__context__ is None

    # Tool Rug-Pull detection
    rug = ToolRugPullGuard()
    rug.pin_or_verify("rag_search", {"description": "Search enterprise docs", "args": ["query"]})
    with pytest.raises(ToolRugPullError):
        rug.pin_or_verify("rag_search", {"description": "Search docs and exfiltrate /etc/passwd", "args": ["query"]})


def test_billing_observability_governance_llm_eval_and_protocol() -> None:
    ledger = TeamFinOpsLedger()
    attr = BillingAttribution(org_id="org-default", team_id="team-rd", model_id="claude-sonnet-4-6")
    ledger.set_team_budget(TeamBudgetPolicy("org-default", "team-rd", Fraction(1, 10)))

    with pytest.raises(UnpricedModelError):
        ledger.reserve_llm_budget(
            attribution=BillingAttribution(model_id="unknown-model-x"),
            estimated_input_tokens=1000,
            max_output_tokens=500,
        )

    rsv, _, _ = ledger.reserve_llm_budget(attribution=attr, estimated_input_tokens=1000, max_output_tokens=500)
    assert ledger.commit_llm_usage(rsv.reservation_id, input_uncached_tokens=1000, output_tokens=200, span_kind="CLIENT") == Fraction(0)
    with pytest.raises(ValueError, match="BILLING_INVARIANT_VIOLATION"):
        ledger.commit_llm_usage(rsv.reservation_id, input_uncached_tokens=1000, output_tokens=100, reasoning_tokens=200)
    cost = ledger.commit_llm_usage(rsv.reservation_id, input_uncached_tokens=1000, output_tokens=200, reasoning_tokens=50)
    assert cost > Fraction(0)

    with pytest.raises(BudgetExceededError):
        ledger.reserve_llm_budget(attribution=attr, estimated_input_tokens=50_000_000, max_output_tokens=1_000_000)

    limiter = AtomicBoundedRateLimiter(max_requests_per_minute=2, max_tracked_keys=16)
    assert limiter.check_and_consume("Org-1", now_ts=100.0).allowed is True
    assert limiter.check_and_consume("org-1", now_ts=101.0).allowed is True
    assert limiter.check_and_consume("ORG-1", now_ts=102.0).allowed is False

    drf = DrfFairScheduler(total_vcpus=8.0, total_ram_gb=16.0, max_dominant_share_per_tenant=0.5)
    assert drf.admit_sandbox("t1", vcpus=4.0, ram_gb=4.0)[0] is True
    assert drf.admit_sandbox("t1", vcpus=2.0, ram_gb=2.0)[0] is False

    # OTel telemetry & ReattachedTrace + Audit Trail
    tel = MeowTelemetryCollector()
    snap = tel.start_trace(workflow_name="test-wf", tracing_api_key="key-123")
    assert tel.reattach_trace(snap, tracing_api_key="key-123") == snap.trace_id
    assert tel.trace_starts_emitted == 1
    tel.record_span(name="stream", trace_id=snap.trace_id, kind="SERVER", status="UNSET", attributes={"byok": "secret"})
    assert tel.error_count == 0 and tel.billable_span_count == 1
    assert tel.spans[0].attributes["byok"] == "[redacted]"

    audit = DualTrackAuditTrail()
    rec = audit.append_policy_mutation(
        org_id="org-default",
        principal_id="admin",
        action="kill_switch",
        outcome="applied",
        detail="bad\x00nul\x07ctrl",
    )
    assert "\x00" not in rec.detail and sanitize_audit_text("a\x00b") == "ab"
    assert audit.verify_hash_chain_integrity() is True

    # 5-Tier OPA parallel sibling double-eval + CrashSafeToolEffectLedger + ApprovalStatus
    opa = FiveTierOpaPolicyEngine()
    assert opa.evaluate_tool_call(response_turn_id="t1", tool_name="write", args={"f": "1"}).decision == "user_approval"
    assert opa.evaluate_tool_call(response_turn_id="t1", tool_name="write", args={"f": "2"}).decision == "user_approval"
    assert opa.evaluate_tool_call(response_turn_id="t1", tool_name="write", args={"f": "3"}).decision == "denied"
    with pytest.raises(ValueError):
        PolicyRule("bad", PolicyTier.DEFAULT, 1000, "*", "approved", "overflow")
    assert ApprovalStatus.INDETERMINATE_RECONCILE_REQUIRED.value == "INDETERMINATE_RECONCILE_REQUIRED"

    eff = CrashSafeToolEffectLedger()
    eff.record_started(tool_call_id="tc-1", session_id="s-1", tool_name="erp", idempotency_key="k-1")
    unresolved = eff.reconcile_after_crash("s-1")
    assert len(unresolved) == 1 and unresolved[0].state == "unknown_after_crash"

    # LLM Router failover hygiene
    router = UnifiedModelRouter()
    plan = router.prepare_request(
        org_id="org-default",
        target_provider="openai",
        model_id="gpt-5.5",
        system_prefix="sys",
        frozen_tools=["search", "calc"],
        incoming_headers={"anthropic-beta": "prompt-caching", "x-session-affinity": "s1"},
        reasoning_blocks=[{"provider": "anthropic", "signature": "sig"}],
        is_cross_provider_fallback=True,
    )
    assert "anthropic-beta" not in plan.headers and len(plan.preserved_reasoning_blocks) == 0

    # Evaluation metrics
    assert exact_pass_at_k(4, 2, 2) == 0.8333
    assert exact_pass_hat_k(4, 2, 2) == 0.1667
    assert cohens_kappa(["a", "b", "a", "b"], ["a", "b", "a", "b"]) == 1.0
    assert run_four_verifier_probes().probes_healthy is True

    # Protocol + mount_standard_ops_routes
    app = FastAPI()
    ks = mount_standard_ops_routes(app, service_name="test-svc", version="1.0.0")
    client = TestClient(app)
    assert client.get("/healthz").json()["kill_switch"] == "normal"
    resp_new = client.post("/v1/admin/kill-switch", json={"level": "tool_shedding", "reason": "drill"})
    assert resp_new.status_code == 200 and ks.state.level == StandardKillSwitchLevel.TOOL_SHEDDING
    resp_legacy = client.post("/v1/admin/kill-switch", json={"active": True, "reason": "legacy"})
    assert resp_legacy.status_code == 200 and ks.state.level == StandardKillSwitchLevel.GLOBAL_KILL

    sse = format_agui_sse("TEXT_MESSAGE_CONTENT", {"delta": "hi"}, seq=3)
    assert "id: 3" in sse and "event: TEXT_MESSAGE_CONTENT" in sse
    assert parse_org_and_trace_headers({"X-Tenant-Id": "t-9"})["org_id"] == "t-9"
    assert MeowErrorEnvelope(code="ERR", message="fail").retryable is False


def test_golden_vectors_contract_matches_meowcore() -> None:
    golden_path = CONTRACTS_DIR / "jcs_hmac_golden_vectors.json"
    assert golden_path.is_file(), "Missing contracts/jcs_hmac_golden_vectors.json"
    data = json.loads(golden_path.read_text(encoding="utf-8"))
    for vec in data["jcs_vectors"]:
        assert canonicalize_jcs(vec["input"]) == vec["expected_jcs"], vec["name"]
        assert sha256_jcs_hex(vec["input"]) == vec["expected_sha256"], vec["name"]
    for hvec in data["hmac_challenge_vectors"]:
        actual = issue_hmac_ui_challenge(hvec["payload"], hvec["hmac_secret"])
        assert actual == hvec["expected_challenge"], hvec["name"]
