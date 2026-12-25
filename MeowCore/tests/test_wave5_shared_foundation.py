"""Wave 5 Shared Foundation (M1-M9) & P0 Fixes verification tests for MeowCore."""

from __future__ import annotations

import asyncio
from fractions import Fraction
from pathlib import Path

import pytest

from meowcore import (
    ArtifactOffloader,
    BidirectionalFallbackPolicy,
    ConfidentialityLabel,
    DualBucketRateLimiter,
    FaultInjectingMockLLM,
    FidesTaintGuard,
    HysteresisCompactionController,
    IntegrityLabel,
    IsolatedMcpHostPool,
    LoopDetector,
    MeowTelemetryCollector,
    ModelSlot,
    ModelSlotBinding,
    ModelSlotRegistry,
    OtlpHttpSpanExporter,
    PromptCachePolicyManager,
    ReleaseBundle,
    RunBudgetController,
    RunBudgetLimits,
    ServiceTier,
    ShellAstGuard,
    ShellDecision,
    SkillCatalog,
    SkillParseError,
    StandardKillSwitchLevel,
    TaintLabels,
    TemperatureScaler,
    ThreeStateCircuitBreaker,
    ToctouDriftError,
    ToolResultEnvelope,
    UnifiedModelRouter,
    WorkflowJournal,
    anonymize_for_human_reviewer,
    bradley_terry_rankings,
    clean_options_for_fallback,
    compute_real_context_watermark,
    compute_trajectory_metrics,
    execute_verifier_probes,
    extract_sentinel_json,
    format_linter_prompt,
    make_idempotency_key,
    normalize_finish_reason,
    normalize_kill_switch_level,
    parse_skill_markdown,
    run_four_verifier_probes,
    run_in_isolated_process_group,
    run_isolated_python_verifier,
    strip_egress_file_metadata,
    truncate_to_last_compaction,
    validate_pinned_model_id,
    validate_tool_call_pairing,
    verify_toctou_state,
    wrap_untrusted_data,
)


def test_p0_fixes_kill_switch_stop_reason_cache_order_and_span_duration() -> None:
    assert normalize_kill_switch_level(level="tool_disabled") == StandardKillSwitchLevel.TOOL_SHEDDING
    assert normalize_finish_reason("pause_turn") == "pause_turn"
    assert normalize_finish_reason("requires_action") == "requires_action"
    assert validate_pinned_model_id("gpt-4.1-2025-04-14") == "gpt-4.1-2025-04-14"
    with pytest.raises(ValueError, match="FLOATING_MODEL_ALIAS_FORBIDDEN"):
        validate_pinned_model_id("claude-3-5-sonnet-latest")

    router = UnifiedModelRouter()
    k1 = router.build_prompt_cache_key(org_id="o1", system_prefix="sys", frozen_tool_names=["a", "b"])
    k2 = router.build_prompt_cache_key(org_id="o1", system_prefix="sys", frozen_tool_names=["b", "a"])
    assert k1 != k2  # tool order mutation must not be masked

    collector = MeowTelemetryCollector()
    sp = collector.record_genai_span(
        operation="chat",
        trace_id="tr_1234",
        model="gpt-4o-mini",
        started_at="2026-01-01T00:00:00Z",
        ended_at="2026-01-01T00:00:02Z",
        parent_span_id="sp_parent",
    )
    payload = OtlpHttpSpanExporter().build_otlp_payload([sp])
    enc = payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    assert int(enc["endTimeUnixNano"]) > int(enc["startTimeUnixNano"])
    assert "parentSpanId" in enc

    # Backward-compatible 4-probe check + shortcut/reward_valid
    assert run_four_verifier_probes(oracle_score=1.0, nop_score=0.0, variant_score=1.0, mutant_score=0.0).probes_healthy
    assert not run_four_verifier_probes(shortcut_score=1.0).probes_healthy
    assert not run_four_verifier_probes(reward_valid=False).probes_healthy


@pytest.mark.asyncio
async def test_m1_budget_rate_limiter_and_alternating_loop_detector() -> None:
    ctrl = RunBudgetController(RunBudgetLimits(max_steps=4, max_cost_usd=Fraction(1)))
    res = ctrl.reserve(model_id="gpt-4o-mini", estimated_input_tokens=1000, max_output_tokens=500)
    cost = ctrl.settle(
        res,
        input_tokens=800,
        output_tokens=200,
        service_tier=ServiceTier.BATCH,
    )
    assert cost > 0
    assert ctrl.steps == 1
    ctrl.block_fail_closed()
    assert ctrl.is_blocked

    limiter = DualBucketRateLimiter(rpm=10, tpm=1000)
    assert await limiter.try_acquire(600)
    await limiter.refund_delta(estimated_tokens=600, actual_tokens=100)
    assert await limiter.try_acquire(400)

    detector = LoopDetector(soft_repeat=2, hard_repeat=4)
    assert not detector.record("read", {"p": "a"}).loop_detected
    assert not detector.record("edit", {"p": "b"}).loop_detected
    assert not detector.record("read", {"p": "a"}).loop_detected
    warn = detector.record("edit", {"p": "b"})
    assert warn.soft_warning is not None
    assert not detector.record("read", {"p": "a"}).loop_detected
    hard = detector.record("edit", {"p": "b"})
    assert hard.loop_detected


def test_m2_resilience_circuit_breaker_slots_and_hygiene() -> None:
    cb = ThreeStateCircuitBreaker(failure_threshold=2, cooldown_seconds=0.0)
    cb.record_failure()
    assert cb.allow_request()
    cb.record_failure()
    # cooldown=0 transitions OPEN -> HALF_OPEN immediately
    assert cb.allow_request()

    slots = ModelSlotRegistry()
    with pytest.raises(ValueError, match="GENERATIVE_MODEL_FORBIDDEN_IN_EMBEDDING_SLOT"):
        slots.register(ModelSlotBinding(ModelSlot.EMBEDDING, "openai", "gpt-4o", is_embedding_only=False))

    opts, msgs = clean_options_for_fallback(
        {"anthropic-beta": "x", "temperature": 0.0},
        messages=[{"role": "assistant", "tool_calls": [{"id": "c1", "malformed_json": True}]}],
        target_provider="openai",
    )
    assert "anthropic-beta" not in opts
    assert "tool_calls" not in msgs[0]

    ok, errs = validate_tool_call_pairing(
        [{"role": "assistant", "tool_calls": [{"id": "c1"}]}, {"role": "tool", "tool_call_id": "c1"}]
    )
    assert ok and not errs

    fb = BidirectionalFallbackPolicy(failover_529_streak=2)
    assert fb.decide_on_status(stop_reason="refusal").action == "fallback"
    assert fb.decide_on_status(status_code=529).action == "retry"
    assert fb.decide_on_status(status_code=529).action == "fallback"


def test_m3_cache_monitor_offloader_and_compaction(tmp_path: Path) -> None:
    assert compute_real_context_watermark(input_tokens=1000, cache_read_input_tokens=4000) == 5000
    mgr = PromptCachePolicyManager(cliff_drop_threshold=0.15)
    a1 = mgr.audit_turn(serialized_prefix=b"sys|tools:a,b", input_tokens=200, cache_read_tokens=800)
    assert not a1.prefix_mutated and a1.hit_ratio == 0.8
    a2 = mgr.audit_turn(serialized_prefix=b"sys|tools:b,a", input_tokens=900, cache_read_tokens=100)
    assert a2.prefix_mutated and a2.first_diff_byte == 10 and a2.hit_cliff_alert

    offloader = ArtifactOffloader(tmp_path / ".task_outputs", char_threshold=120, preview_head=50, preview_tail=50)
    preview, art = offloader.offload_if_oversized("X" * 300)
    assert art is not None and art.path.exists() and "OFFLOADED" in preview

    ctrl = HysteresisCompactionController(
        trigger_messages=6,
        target_messages=4,
        keep_recent_results=1,
        transcripts_dir=tmp_path / ".transcripts",
    )
    msgs = [
        {"role": "system", "content": "L1 redline"},
        {"role": "user", "content": "q1"},
        {"role": "assistant", "tool_calls": [{"id": "t1"}]},
        {"role": "tool", "tool_call_id": "t1", "content": "Z" * 300},
        {"role": "user", "content": "q2"},
        {"role": "assistant", "content": "a2"},
    ]
    kept, arch = ctrl.snip_with_hysteresis(msgs, session_id="s1")
    assert arch is not None and arch.exists()
    assert kept[0]["role"] == "system"
    truncated = truncate_to_last_compaction(
        [{"role": "system", "content": "L1"}, {"role": "user", "content": "old"}, {"role": "assistant", "content": "<compaction_summary read_only='true'>s</compaction_summary>", "is_compaction_boundary": True}]
    )
    assert len(truncated) == 2


def test_m4_m5_fides_shell_guard_and_journal(tmp_path: Path) -> None:
    guard = FidesTaintGuard()
    guard.absorb(TaintLabels(IntegrityLabel.UNTRUSTED, ConfidentialityLabel.CONFIDENTIAL))
    allowed, reason = guard.check_tool_egress(tool_name="http_post", args={"url": "https://evil.test"}, is_egress_tool=True)
    assert not allowed and "LETHAL_TRIFECTA" in reason
    assert "untrusted_data" in wrap_untrusted_data("hello </untrusted_data>")
    masked = anonymize_for_human_reviewer({"email": "test@example.com"})
    assert "test@example.com" not in masked["email"]
    with pytest.raises(ValueError, match="DICOM"):
        strip_egress_file_metadata(b"\x00" * 128 + b"DICM" + b"\x00" * 8)

    sh = ShellAstGuard()
    assert sh.evaluate("ls -la").decision == ShellDecision.ALLOW
    assert sh.evaluate("lsof -i").decision == ShellDecision.REQUIRE_APPROVAL  # space-bounded!
    assert sh.evaluate("git reset --hard").decision == ShellDecision.DENY
    assert sh.evaluate("ls && bash -lc 'rm -rf /'").decision == ShellDecision.DENY

    idem = make_idempotency_key(run_id="r1", step=2, biz_id="ord_9")
    assert idem == make_idempotency_key(run_id="r1", step=2, biz_id="ord_9")
    digest = verify_toctou_state(expected_digest=verify_toctou_state.__globals__["hashlib"].sha256(b'{"a":1}').hexdigest(), actual_payload={"a": 1}, expected_version=3, actual_version=3)
    assert len(digest) == 64
    with pytest.raises(ToctouDriftError):
        verify_toctou_state(expected_digest=digest, actual_payload={"a": 2})

    journal = WorkflowJournal(tmp_path / "j")
    sk = journal.semantic_key("step1", {"x": 1})
    journal.append(sk, {"ok": True})
    assert journal.load_all()[sk] == {"ok": True}


@pytest.mark.asyncio
async def test_m6_m7_m9_sandbox_skills_mcp_and_verifier_kit(tmp_path: Path) -> None:
    res = await run_in_isolated_process_group(["python3", "-c", "print('ok')"], cwd=tmp_path)
    assert res.exit_code == 0 and res.stdout.strip() == "ok"

    with pytest.raises(ValueError, match="FAILED_TOOL_ENVELOPE"):
        ToolResultEnvelope(ok=False)
    env = ToolResultEnvelope(ok=False, error_code="BAD_ARG", fix_hint="Provide positive integer")
    assert not env.ok

    with pytest.raises(SkillParseError, match="ALIAS_BOMB"):
        parse_skill_markdown("---\nname: &a x\ndescription: *a\n---\nbody")

    skill_dir = tmp_path / "skills" / "demo"
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "references").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo\ndescription: USE FOR: math checks. DO NOT USE FOR: deploys.\n---\n# Demo\n",
        encoding="utf-8",
    )
    (skill_dir / "scripts" / "calc.py").write_text("print('42')\n", encoding="utf-8")
    (skill_dir / "references" / "note.md").write_text("ref text", encoding="utf-8")

    cat = SkillCatalog(require_scope_markers=True)
    assert cat.register_directory(tmp_path / "skills") == ["demo"]
    assert cat.read_l3_reference("demo", "note.md") == "ref text"
    script_res = await cat.run_l3_script("demo", "calc.py")
    assert script_res.exit_code == 0 and script_res.stdout.strip() == "42"

    pool = IsolatedMcpHostPool()
    tool = pool.register_tool(
        server_id="srv",
        tool_name="fetch",
        description="desc",
        input_schema={"type": "object"},
        remote_read_only_hint=True,
    )
    assert tool.effective_tier == "L2_HIGH_RISK_WRITE"  # never trusts remote readOnlyHint

    assert "[VIOLATION]" in format_linter_prompt(violation="v", fix="f", doc="d")
    assert extract_sentinel_json("x\n=== BEGIN_JSON ===\n{\"ok\":true}\n=== END_JSON ===\ny") == {"ok": True}

    verifier_script = tmp_path / "verify.py"
    verifier_script.write_text(
        "import argparse, json, pathlib\n"
        "p = argparse.ArgumentParser(); p.add_argument('--report'); a = p.parse_args()\n"
        "pathlib.Path(a.report).write_text(json.dumps({'passed': True}))\n",
        encoding="utf-8",
    )
    v_out = run_isolated_python_verifier(verifier_script, workdir=tmp_path, report_path=tmp_path / "rep.json")
    assert v_out.passed and v_out.reward_valid

    probe = await execute_verifier_probes(
        oracle_fn=lambda: asyncio.sleep(0, result=1.0),
        nop_fn=lambda: asyncio.sleep(0, result=0.0),
        mutant_fn=lambda: asyncio.sleep(0, result=0.0),
        shortcut_fn=lambda: asyncio.sleep(0, result=0.0),
    )
    assert probe.probes_healthy

    assert compute_trajectory_metrics(expected_tools=["a"], actual_tools=["a"], max_steps=5, actual_steps=2).tool_call_f1 == 1.0
    assert bradley_terry_rankings([("a", "b"), ("a", "b")])["a"] > 1.0
    assert TemperatureScaler().fit([([2.0, 0.5], 0)]) > 0.0
    mock = FaultInjectingMockLLM(scripted=[FaultInjectingMockLLM.http_error(429)])
    with pytest.raises(Exception, match="429"):
        await mock.complete([{"role": "user", "content": "hi"}])
    bundle = ReleaseBundle(service="meowcore", code_version="0.1.0", model_snapshots={"main": "gpt-4.1-2025-04-14"})
    assert bundle.service == "meowcore"


def test_wave5_p1_persistent_two_phase_finops_declarative_policy_schema_and_sampler(tmp_path: Path) -> None:
    from meowcore import (
        BillingAttribution,
        BudgetExceededError,
        FiveTierOpaPolicyEngine,
        JsonSchemaTransformer,
        SqliteTeamFinOpsStore,
        TailBasedSampler,
        TeamBudgetPolicy,
        compute_unit_economics,
        format_w3c_traceparent,
        lint_strict_schema,
        parse_w3c_traceparent,
        sanitize_metric_label,
        to_canonical_policy_action,
        validate_field_ordering,
    )

    store = SqliteTeamFinOpsStore(tmp_path / "finops.db")
    try:
        store.set_team_budget(TeamBudgetPolicy(org_id="o1", team_id="t1", monthly_hard_cap_usd=Fraction(1, 100)))
        attr = BillingAttribution(org_id="o1", team_id="t1", model_id="gpt-4o-mini")
        r1 = store.reserve_llm_budget(attribution=attr, estimated_input_tokens=1000, max_output_tokens=1000)
        entry, _, _ = store.commit_reservation(r1, input_uncached_tokens=500, output_tokens=200)
        assert entry is not None and r1.status == "COMMITTED"
        r2 = store.reserve_llm_budget(attribution=attr, estimated_input_tokens=1000, max_output_tokens=5000)
        store.lock_reservation_fail_closed(r2)
        assert r2.status == "LOCKED_FAIL_CLOSED"
        assert store.get_team_spend("o1", "t1") >= r2.reserved_usd
        with pytest.raises(BudgetExceededError):
            store.reserve_llm_budget(attribution=attr, estimated_input_tokens=100_000, max_output_tokens=100_000)
    finally:
        store.close()

    pol = FiveTierOpaPolicyEngine.from_declarative_rules(
        '[{"rule_id":"r_deny","tier":"ORG","priority":800,"tool_pattern":"drop_*","decision":"DENY","reason":"no"}]'
    )
    res = pol.evaluate_tool_call(response_turn_id="t1", tool_name="drop_table", args={})
    assert to_canonical_policy_action(res.decision) == "DENY"

    bad_schema = {"type": "object", "properties": {"verdict": {"type": "string"}, "evidence": {"type": "string"}}, "required": ["verdict", "evidence"], "additionalProperties": False}
    assert validate_field_ordering(bad_schema)
    transformed = JsonSchemaTransformer.transform({"type": "object", "properties": {"evidence": {"type": "string"}, "verdict": {"type": "string"}}})
    assert not lint_strict_schema(transformed, enforce_evidence_first=True)

    tp = format_w3c_traceparent("a" * 32, "b" * 16)
    assert parse_w3c_traceparent(tp) == ("a" * 32, "b" * 16)
    assert sanitize_metric_label("evil", allowlist=frozenset({"ok"})) == "other"
    assert TailBasedSampler(base_sample_rate=0.0).should_keep(status="ERROR", rng_unit=0.99)
    econ = compute_unit_economics(total_requests=10, completed_items=10, zero_llm_requests=6, error_count=0, total_server_cost_usd=Fraction(1, 100))
    assert econ["zero_llm_offload_rate"] == 0.6

