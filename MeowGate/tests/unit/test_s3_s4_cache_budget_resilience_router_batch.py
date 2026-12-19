"""Unit tests for S3/S4: 3-Tier Cache, Fraction Budget, Cross-Provider Gateway, 7-Stage Router & Batch Engine."""

from __future__ import annotations

import asyncio
from fractions import Fraction
from pathlib import Path

import pytest

from meowgate.domain import (
    BatchItemRequest,
    BudgetExceededError,
    ModelSlot,
    NormalizedUsage,
    PolicyDeniedError,
    Principal,
    ProviderName,
    RawModelResponse,
    RouteTarget,
    ServiceTier,
    StopReason,
    TerminalBusinessError,
    TransientInfraError,
    UnpricedModelError,
)
from meowgate.engines.batch import (
    BatchVsCachedCostAdvisor,
    DualTrackBatchEngine,
    IngestCommitCoordinator,
    ToonMicroBatchCodec,
    WorkflowJournal,
)
from meowgate.engines.gateway import (
    ExactContentHashCache,
    FallbackTarget,
    FiveWindowFractionBudget,
    ModelSlotRegistry,
    PromptCachePolicyManager,
    RequestCoalescer,
    ResilientSystem1Gateway,
    RestrictedSemanticCache,
)
from meowgate.engines.routing import (
    Fts5StrongSignalIndex,
    ParallelBranchSpec,
    RuleRouteSpec,
    SevenStagePreRouter,
    run_parallel_sectioning,
    run_self_consistency_vote,
    run_single_shot_rag_lookup,
    run_two_phase_skeptic,
    run_verifier_cascade,
)
from meowgate.testing import ScriptedGateway


@pytest.mark.unit
async def test_three_tier_cache_coalescing_budget_slots_and_cross_provider_fallback() -> None:
    # 1. L1 deep-copy isolation & L2 _cache_off + 15-RPM sharding + cliff alert
    l1 = ExactContentHashCache()
    k = l1.build_key(tenant_id="t1", model_id="m1", prompt_version="v1", schema_hash="s1", normalized_input="hi")
    l1.set(k, {"x": [1]})
    got = l1.get(k)
    got["x"].append(999)
    assert l1.get(k) == {"x": [1]}  # Deep-copy prevents global cache corruption!

    l2 = PromptCachePolicyManager()
    assert l2.should_enable_explicit_cache_write(expected_reuse_count=1, prefix_tokens=2048) is False  # One-shot _cache_off!
    assert l2.should_enable_explicit_cache_write(expected_reuse_count=5, prefix_tokens=2048) is True
    assert l2.should_inline_full_rubric(rule_count=30, estimated_rpm=20.0, total_rubric_tokens=5000) is True
    sharded = l2.compute_sharded_cache_key(base_key="tenant_default", estimated_rpm=45.0, routing_hint="item42")
    assert ":b" in sharded
    l2.audit_turn(system_prefix="static", usage=NormalizedUsage(input_uncached_tokens=100, cache_read_tokens=900))
    cliff = l2.audit_turn(system_prefix="static", usage=NormalizedUsage(input_uncached_tokens=900, cache_read_tokens=100))
    assert cliff is not None and cliff["kind"] == "cache_hit_cliff"

    # 2. L3 Restricted Semantic Cache: OFF by default; guards entity IDs, negation, volatile price, keyboard vs mouse & tenant!
    l3_off = RestrictedSemanticCache()
    assert l3_off.lookup(tenant_id="t1", acl_roles=("user",), data_version="v1", query="质保几年")[1] == "disabled"
    l3 = RestrictedSemanticCache(enabled=True, similarity_threshold=0.80)
    assert l3.put(tenant_id="t1", acl_roles=("user",), data_version="v1", query="节能硬件质保几年", response="5年") is True
    assert l3.put(tenant_id="t1", acl_roles=("user",), data_version="v1", query="键盘现在的价格是多少", response="99") is False
    assert l3.lookup(tenant_id="t1", acl_roles=("user",), data_version="v1", query="节能硬件质保几年")[0] == "5年"
    assert l3.lookup(tenant_id="t_other", acl_roles=("user",), data_version="v1", query="节能硬件质保几年")[0] is None
    assert l3.lookup(tenant_id="t1", acl_roles=("user",), data_version="v1", query="传感器质保几年")[0] is None  # Entity guard!
    assert l3.lookup(tenant_id="t1", acl_roles=("user",), data_version="v1", query="不能享受硬件模块质保吗")[1].startswith("bypassed:negation")

    # 3. Request coalescing deduplicates concurrent identical calls
    coal = RequestCoalescer()
    calls = {"n": 0}

    async def _slow() -> dict[str, int]:
        calls["n"] += 1
        await asyncio.sleep(0.02)
        return {"v": calls["n"]}

    r_a, r_b = await asyncio.gather(coal.run("k1", _slow), coal.run("k1", _slow))
    assert calls["n"] == 1 and r_a == r_b and coal.coalesced_count == 1

    # 4. 5-slot isolation + Fraction budget (Unpriced Fail-Closed, no reasoning double-count, Fail-Closed hold on timeout)
    slots = ModelSlotRegistry()
    with pytest.raises(PolicyDeniedError):
        slots.register(ModelSlot.EMBEDDING, ProviderName.LOCAL, "deepseek-r1-7b")
    slots.register(ModelSlot.EMBEDDING, ProviderName.LOCAL, "bge-m3")

    bud = FiveWindowFractionBudget(run_cap_usd=Fraction(1, 10))
    with pytest.raises(UnpricedModelError):
        bud.reserve(model_id="mystery-model", input_tokens=100, max_output_tokens=100)
    rid = bud.reserve(model_id="balanced-sonnet", input_tokens=2000, max_output_tokens=1000)
    u = NormalizedUsage.from_provider_usage(
        input_tokens=2000, output_tokens=500, cache_read_tokens=1000, reasoning_tokens=300, reasoning_included_in_output=True
    )
    actual = bud.settle(rid, usage=u, completed=True)
    # 1000*$3/M + 1000*$0.3/M + 500*$15/M = $0.0108 = Fraction(108, 10000) (reasoning NOT double-counted!)
    assert actual == Fraction(108, 10000) and bud.reserved_usd == 0
    rid2 = bud.reserve(model_id="balanced-sonnet", input_tokens=1000, max_output_tokens=1000)
    bud.settle(rid2, usage=NormalizedUsage(), completed=False)  # Timeout -> Fail-Closed permanently blocked!
    assert bud.blocked is True and bud.reserved_usd > 0
    with pytest.raises(BudgetExceededError):
        bud.reserve(model_id="fast-mini", input_tokens=10, max_output_tokens=10)

    # 5. Cross-provider 529 fallback strips private cache_control & Refusal fallback tracks iterations!
    scripted = ScriptedGateway(
        [
            TransientInfraError("overloaded", status_code=529),
            TransientInfraError("overloaded", status_code=529),
            RawModelResponse(
                response_id="fb_ok",
                provider=ProviderName.OPENAI,
                model="fast-mini",
                text='{"ok": true}',
                usage=NormalizedUsage(input_uncached_tokens=50, output_tokens=10),
            ),
        ]
    )
    gw = ResilientSystem1Gateway(
        transport=scripted,
        fallback_chain=(FallbackTarget(provider=ProviderName.OPENAI, model="fast-mini"),),
    )
    out = await gw.invoke(
        provider=ProviderName.ANTHROPIC,
        model="balanced-sonnet",
        system_prompt="sys",
        user_prompt="usr",
        provider_options={"cache_control": {"type": "ephemeral"}, "prompt_cache_key": "k1"},
    )
    assert out.provider == ProviderName.OPENAI
    assert "cache_control" not in scripted.recorded_calls[-1].provider_options
    assert scripted.recorded_calls[-1].provider_options["sdk_max_retries"] == 0

    # Bidirectional refusal fallback
    scripted_ref = ScriptedGateway(
        [
            RawModelResponse(response_id="rf1", provider=ProviderName.ANTHROPIC, model="balanced-sonnet", stop_reason=StopReason.REFUSAL),
            RawModelResponse(response_id="rf2", provider=ProviderName.OPENAI, model="fast-mini", text="safe answer"),
        ]
    )
    gw_ref = ResilientSystem1Gateway(
        transport=scripted_ref, refusal_fallback=FallbackTarget(provider=ProviderName.OPENAI, model="fast-mini")
    )
    out_rf = await gw_ref.invoke(provider=ProviderName.ANTHROPIC, model="balanced-sonnet", system_prompt="s", user_prompt="u")
    assert out_rf.text == "safe answer" and out_rf.iterations == 2


@pytest.mark.unit
async def test_seven_stage_router_micro_pipelines_and_dual_track_batch(tmp_path: Path) -> None:
    import re

    fts = Fts5StrongSignalIndex()
    fts.add_faq(doc_id="f1", tenant_id="t1", category="faq", question="PROTO-2 配额上限 100", answer="上限为100")
    router = SevenStagePreRouter(
        rules=(RuleRouteSpec("R_ERR", re.compile(r"ERR_504"), "debug", RouteTarget.MEOWHARNESS),),
        fts_index=fts,
    )
    p = Principal(tenant_id="t1", user_id="u1")
    d0 = await router.route(text="遇到 ERR_504", principal=p)
    assert d0.target == RouteTarget.MEOWHARNESS and d0.stage_resolved.startswith("L0_")
    d1 = await router.route(text="PROTO-2 配额上限 100", principal=p)
    assert d1.target == RouteTarget.DIRECT_ANSWER and d1.stage_resolved == "L1_fts5_strong_signal"
    fts.close()

    # Micro-pipelines: cascade, parallel sectioning, voting T>0 redline, skeptic, 0-LLM CRAG RAG refusal
    async def _fast() -> dict[str, int]:
        return {"val": 253}

    async def _strong() -> dict[str, int]:
        return {"val": 254}

    casc_res, tier, escalated = await run_verifier_cascade(
        fast_fn=_fast, strong_fn=_strong, deterministic_verifier=lambda d: (d["val"] == 254, "must be 254")
    )
    assert casc_res["val"] == 254 and tier == "strong_escalated" and escalated is True

    async def _ok_branch() -> str:
        return "yes"

    async def _fail_branch() -> str:
        raise RuntimeError("timeout")

    par = await run_parallel_sectioning(
        [ParallelBranchSpec("req_a", _ok_branch, required=True), ParallelBranchSpec("opt_b", _fail_branch, required=False)]
    )
    assert par["req_a"]["status"] == "OK" and par["opt_b"]["status"] == "DEGRADED"

    with pytest.raises(TerminalBusinessError):
        await run_self_consistency_vote(sample_fn=lambda _i, _t: _ok_branch(), n=3, temperature=0.0)
    vote = await run_self_consistency_vote(sample_fn=lambda _i, _t: _ok_branch(), n=3, temperature=0.7)
    assert vote["winner"] == "yes" and vote["unanimous"] is True

    async def _v(x: dict[str, str]) -> dict[str, str]:
        return x

    async def _sk(x: dict[str, str]) -> dict[str, str]:
        return {**x, "skeptic_checked": "true"}

    sk_out = await run_two_phase_skeptic(
        items=[{"id": "1", "risk": "LOW"}, {"id": "2", "risk": "HIGH"}],
        verify_fn=_v,
        skeptic_fn=_sk,
        suspicious_predicate=lambda d: d["risk"] == "HIGH",
    )
    assert "skeptic_checked" not in sk_out[0] and sk_out[1]["skeptic_checked"] == "true"

    async def _empty_ret(_q: str, _tid: str, _roles: tuple[str, ...]) -> list[dict[str, object]]:
        return [{"chunk_id": "c1", "score": 0.2, "text": "irrelevant"}]

    async def _never_gen(_q: str, _h: list[dict[str, object]]) -> dict[str, object]:
        raise AssertionError("Generator must NOT be called when CRAG preflight rejects!")

    rag_res = await run_single_shot_rag_lookup(query="test", principal=p, retriever_fn=_empty_ret, generator_fn=_never_gen)
    assert rag_res["answered"] is False and rag_res["llm_calls"] == 0

    # Batch engine: WorkflowJournal flock conflict, resume 0 LLM calls, TOON binary-split, IngestCommitCoordinator, Cost Advisor
    j = WorkflowJournal(tmp_path / "j", "lock_test")
    j.acquire_exclusive_lock()
    j2 = WorkflowJournal(tmp_path / "j", "lock_test")
    with pytest.raises(TerminalBusinessError):
        j2.acquire_exclusive_lock()
    j.release_exclusive_lock()

    eng = DualTrackBatchEngine(journal_root=tmp_path / "batches", max_concurrency=4)
    items = [
        BatchItemRequest(item_id="i1", payload={"v": "ok1"}, priority=2),
        BatchItemRequest(item_id="i2", payload={"v": "poison"}, priority=0),
        BatchItemRequest(item_id="i3", payload={"v": "ok3"}, priority=1),
    ]
    calls_made: list[str] = []

    async def _worker(it: BatchItemRequest) -> dict[str, str]:
        calls_made.append(it.item_id)
        if it.payload["v"] == "poison":
            raise TerminalBusinessError("bad row", error_code="BAD_ROW")
        return {"id": it.item_id}

    r1 = await eng.run_online_batch(run_id="r_batch", items=items, worker_fn=_worker)
    assert [r.item_id for r in r1.results] == ["i1", "i2", "i3"]  # Input order preserved!
    assert r1.succeeded == 2 and len(r1.dlq_items) == 1
    calls_made.clear()
    r2 = await eng.run_online_batch(run_id="r_batch", items=items, worker_fn=_worker)
    assert r2.resumed_from_journal == 2 and calls_made == ["i2"]  # Paid items NOT re-executed!

    # TOON micro-batch binary-split isolates poison item i2 while preserving i1 & i3!
    toon_txt = ToonMicroBatchCodec.encode(items, fields=("v",))
    assert toon_txt.startswith("items[3]{item_id,v}:")

    async def _batch_fn(_toon: str, sub: list[BatchItemRequest] | tuple[BatchItemRequest, ...]) -> list[dict[str, str]]:
        if any(x.item_id == "i2" for x in sub):
            raise RuntimeError("poison batch")
        return [{"item_id": x.item_id, "clean": "yes"} for x in sub]

    split_out = await eng.run_toon_micro_batch_with_binary_split(items=items, fields=("v",), batch_call_fn=_batch_fn)
    assert [x.ok for x in split_out] == [True, False, True]

    # Ordered commit coordinator
    coord = IngestCommitCoordinator()
    committed: list[str] = []

    async def _prep(it: BatchItemRequest) -> dict[str, str]:
        return {"id": it.item_id}

    async def _commit(iid: str, _art: dict[str, str]) -> None:
        committed.append(iid)

    await coord.run_ordered_commits(items=items, prepare_fn=_prep, commit_fn=_commit)
    assert committed == ["i1", "i2", "i3"]

    # Batch vs Cached Online cost advisor catches large-shared-prefix cache advantage!
    rec_cached = BatchVsCachedCostAdvisor.recommend(
        item_count=500,
        shared_prefix_tokens=10_000,
        per_item_dynamic_tokens=100,
        per_item_output_tokens=50,
        input_per_1m_usd=Fraction(3, 1),
        cache_read_per_1m_usd=Fraction(3, 10),
        output_per_1m_usd=Fraction(15, 1),
    )
    assert rec_cached.recommended_track == "online_cached_micro_batch"
    rec_batch = BatchVsCachedCostAdvisor.recommend(
        item_count=500,
        shared_prefix_tokens=200,
        per_item_dynamic_tokens=2000,
        per_item_output_tokens=500,
        input_per_1m_usd=Fraction(3, 1),
        cache_read_per_1m_usd=Fraction(3, 10),
        output_per_1m_usd=Fraction(15, 1),
    )
    assert rec_batch.recommended_track == "offline_batch_50pct"
    assert ServiceTier.BATCH.value == "batch"
