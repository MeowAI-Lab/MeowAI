"""Tests for Two-Phase Fraction FinOps Billing, DRF Limiter, Model Router, OTel ReattachedTrace & Audit."""

from __future__ import annotations

from fractions import Fraction

import pytest

from meowhub.billing import (
    AtomicBoundedRateLimiter,
    BudgetExceededError,
    DrfFairScheduler,
    TeamBudgetPolicy,
    TeamFinOpsLedger,
    UnifiedModelRouter,
    UnpricedModelError,
)
from meowhub.config import HubSettings
from meowhub.integrations import EnterpriseMcpKnowledgeGateway
from meowhub.models import BillingAttribution, KillSwitchLevel
from meowhub.observability import (
    CrashSafeToolEffectLedger,
    DualTrackAuditTrail,
    HubKillSwitchController,
    HubTelemetryCollector,
)


@pytest.mark.billing
def test_two_phase_fraction_finops_reasoning_invariant_tco_and_unpriced_fail_closed() -> None:
    ledger = TeamFinOpsLedger()
    ledger.set_team_budget(
        TeamBudgetPolicy(
            org_id="org-default",
            team_id="fw",
            monthly_hard_cap_usd=Fraction("0.05"),
            soft_warn_ratio=Fraction(4, 5),
        )
    )
    attr = BillingAttribution(org_id="org-default", team_id="fw", model_id="claude-sonnet-4-6")

    # Unknown model fails closed
    with pytest.raises(UnpricedModelError):
        ledger.reserve_llm_budget(
            attribution=BillingAttribution(org_id="org-default", team_id="fw", model_id="unknown-model"),
            estimated_input_tokens=100,
            max_output_tokens=100,
        )

    # Concurrent reservations prevent overshoot (fixes Pydantic AI post-response concurrent overshoot!)
    r1, _, _ = ledger.reserve_llm_budget(attribution=attr, estimated_input_tokens=1000, max_output_tokens=2000)
    with pytest.raises(BudgetExceededError):
        ledger.reserve_llm_budget(attribution=attr, estimated_input_tokens=1000, max_output_tokens=2000)

    # CLIENT span never bills; reasoning_tokens > output_tokens raises ValueError!
    assert ledger.commit_llm_usage(r1.reservation_id, input_uncached_tokens=500, output_tokens=200, span_kind="CLIENT") == Fraction(0)
    with pytest.raises(ValueError, match="BILLING_INVARIANT_VIOLATION"):
        ledger.commit_llm_usage(
            r1.reservation_id, input_uncached_tokens=500, output_tokens=100, reasoning_tokens=150, span_kind="SERVER"
        )

    actual = ledger.commit_llm_usage(
        r1.reservation_id,
        input_uncached_tokens=500,
        cache_read_tokens=1000,
        output_tokens=200,
        reasoning_tokens=80,
        span_kind="SERVER",
    )
    assert actual > Fraction(0)
    # Replay idempotency: second commit returns same actual without adding duplicate entry
    assert ledger.commit_llm_usage(r1.reservation_id, input_uncached_tokens=500, output_tokens=200) == actual

    # Sandbox compute TCO rolled into same team chargeback report
    tco = ledger.charge_sandbox_tco(attribution=attr, vcpu_seconds=60.0, ram_gb_seconds=120.0, egress_gb=0.01)
    assert tco > Fraction(0)
    report = ledger.chargeback_report(org_id="org-default")
    assert report["entries_count"] == 2 and report["by_category_usd"]["sandbox_tco"] > 0


@pytest.mark.billing
def test_rate_limiter_drf_router_otel_reattached_trace_audit_and_acl_revocation() -> None:
    # Bounded atomic rate limiter fails closed on saturation (fixes LightRAG 10k fail-open!)
    rl = AtomicBoundedRateLimiter(max_requests_per_minute=2, max_tracked_keys=16)
    assert rl.check_and_consume("t1", now_ts=10.0).allowed is True
    assert rl.check_and_consume("T1", now_ts=11.0).allowed is True  # case-insensitive consistent!
    assert rl.check_and_consume("t1", now_ts=12.0).allowed is False

    # DRF prevents noisy neighbor exceeding 50% cluster share
    drf = DrfFairScheduler(total_vcpus=8.0, total_ram_gb=32.0, max_dominant_share_per_tenant=0.5)
    assert drf.admit_sandbox("org-default/fw", vcpus=4.0, ram_gb=8.0)[0] is True
    assert drf.admit_sandbox("org-default/fw", vcpus=2.0, ram_gb=4.0)[0] is False

    # Model router strips foreign cache_control & foreign reasoning on cross-provider fallback
    router = UnifiedModelRouter(zdr_enforced=True, inference_geo="cn-shanghai")
    plan = router.prepare_request(
        org_id="org-default",
        target_provider="openai",
        model_id="gpt-5.5",
        system_prefix="SYS",
        frozen_tools=["read", "write"],
        incoming_headers={"anthropic-beta": "prompt-caching", "x-session-affinity": "s1"},
        reasoning_blocks=[{"provider": "anthropic", "signature": "sig1"}],
        is_cross_provider_fallback=True,
    )
    assert "anthropic-beta" in plan.stripped_incompatible_fields
    assert plan.preserved_reasoning_blocks == [] and plan.zdr_enforced is True

    # OTel ReattachedTrace verifies key hash without duplicate trace_start; UNSET != ERROR
    otel = HubTelemetryCollector()
    snap = otel.start_trace(workflow_name="wf1", tracing_api_key="trace-secret")
    assert otel.trace_starts_emitted == 1
    assert otel.reattach_trace(snap, tracing_api_key="trace-secret") == snap.trace_id
    assert otel.trace_starts_emitted == 1  # Zero duplicate trace_start!
    with pytest.raises(PermissionError):
        otel.reattach_trace(snap, tracing_api_key="wrong-key")
    sp = otel.record_span(name="turn", trace_id=snap.trace_id, kind="SERVER", status="UNSET", attributes={"byok": {"api_key": "k"}})
    assert sp.is_error is False and sp.attributes["byok"] == "[redacted]"

    # Dual-track audit NUL stripping + tamper-evident hash chain + SOC2 bundle
    audit = DualTrackAuditTrail()
    r = audit.append_policy_mutation(org_id="org-default", principal_id="u1", action="k", outcome="ok", detail="bad\x00nul")
    assert "\x00" not in r.detail
    audit.append_access_decision(org_id="org-default", principal_id="u1", action="r", outcome="allow", detail="ok")
    assert audit.export_soc2_evidence_bundle(org_id="org-default")["hash_chain_intact"] is True

    # Crash-safe ToolEffectRecord + 3-level Kill Switch + Dify cross-turn ACL revocation erasure
    effects = CrashSafeToolEffectLedger()
    effects.record_started(tool_call_id="tc9", session_id="s1", tool_name="deploy", idempotency_key="ik9")
    unresolved = effects.reconcile_after_crash("s1")
    assert len(unresolved) == 1 and unresolved[0].state == "unknown_after_crash"

    ks = HubKillSwitchController()
    ks.set_level(KillSwitchLevel.GLOBAL_KILL, "drill")
    assert not ks.state.allow_any_execution()

    mcp_gw = EnterpriseMcpKnowledgeGateway(HubSettings())
    ev = mcp_gw.query_enterprise_knowledge(tenant_id="org-default", question="402")
    assert len(ev) == 2
    mcp_gw.revoke_document_acl("wiki/runbooks/err-sys-402")
    erased = mcp_gw.strip_revoked_historical_evidence(ev)
    assert all(x.doc_id != "wiki/runbooks/err-sys-402" for x in erased)
