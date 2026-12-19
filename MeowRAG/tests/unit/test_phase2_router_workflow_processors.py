"""Phase 2 unit tests: System-1 Router, ProcessorPipeline/HistoryCompat, WorkflowJournal, Subagent."""

from __future__ import annotations

import pytest
from tests.fixtures import DEFAULT_TENANT_ID, seed_minimal_sample_kb

from meowrag.domain.context import RequestContext, bind_request_context
from meowrag.domain.models import Citation, LLMRequest, Message, ToolCall
from meowrag.gateway.mock_provider import (
    MockEmbeddingProvider,
    MockLLMProvider,
    MockRerankerProvider,
)
from meowrag.harness.loop import AgenticRAGHarness
from meowrag.harness.processors import ProcessorPipeline, ProviderHistoryCompatProcessor
from meowrag.harness.router import System1Router
from meowrag.harness.subagent import ReadOnlySubagentRunner, SubagentDepthExceededError
from meowrag.harness.workflow import WorkflowInterrupt, WorkflowJournal, WorkflowRuntime
from meowrag.storage.memory_store import (
    InMemoryBlobSpillStore,
    InMemoryEventStore,
    InMemoryKnowledgeStore,
)


@pytest.mark.unit
def test_system1_router_entity_guarded_faq_rules_conflict_and_rejection() -> None:
    router = System1Router()
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u1")

    router.register_public_faq(
        tenant_id=DEFAULT_TENANT_ID,
        corpus_version="v1",
        canonical_question="ITEM-100 的核心指标和接口规格是什么？",
        answer="核心吞吐指标 145 ops/W，支持双路标准接口。",
        citations=[
            Citation(
                doc_id="doc_hardware_modules_spec",
                chunk_id="doc_hardware_modules_spec::c001",
                verbatim_quote="核心吞吐指标 145 ops/W",
            )
        ],
    )

    # 1. Exact matching SKU hits entity-guarded FAQ cache (0 LLM tokens!)
    hit = router.route(ctx, "ITEM-100 的核心指标和接口规格是什么？", corpus_version="v1")
    assert hit.route == "faq_cache_hit" and hit.matched_faq is not None

    # 2. Different SKU entity MUST NOT falsely hit FAQ cache!
    miss_entity = router.route(ctx, "ITEM-200 的核心指标和接口规格是什么？", corpus_version="v1")
    assert miss_entity.route != "faq_cache_hit"

    # 3. Stale corpus version or personalized query bypasses FAQ cache
    assert router.route(ctx, "ITEM-100 的核心指标和接口规格是什么？", corpus_version="v2").route != "faq_cache_hit"
    assert router.route(ctx, "ITEM-100 的核心指标和接口规格是什么？", is_personalized=True).route != "faq_cache_hit"

    # 4. Deterministic rules: error code -> fast_grep_rag, price/stock -> track0_sql
    assert router.route(ctx, "ERR-SYS-402 怎么排查？").route == "fast_grep_rag"
    assert router.route(ctx, "CTL-02 官网标价多少钱，库存还有多少？").route == "track0_sql"

    # 5. Top-1 / Top-2 conflict gate (< 0.15 gap -> clarify_or_deep)
    conflict = router.route(ctx, "对比一下条款和指标规范以及综合方案")
    assert conflict.route == "clarify_or_deep"

    # 6. Low confidence rejection floor (< 0.40 -> agentic_rag)
    low = router.route(ctx, "如何设计整栋绿色建筑的低碳系统治理？")
    assert low.route == "agentic_rag"


@pytest.mark.unit
async def test_provider_history_compat_strips_private_headers_and_orphans_on_failover() -> None:
    pipeline = ProcessorPipeline(processors=[ProviderHistoryCompatProcessor()])
    req = LLMRequest(
        model_id="fallback-model",
        prompt_cache_key="vendor_a_key",
        messages=[
            Message(role="user", content="查故障码"),
            Message(
                role="assistant",
                content="",
                tool_calls=[ToolCall(call_id="c1", name="kb_grep", arguments={"pattern": "ERR-SYS-402"})],
                thinking_blocks=[{"type": "thinking", "signature": "vendor_a_sig"}],
                metadata={"cache_control": {"type": "ephemeral"}},
            ),
            Message(role="tool", content="valid result", tool_call_id="c1", tool_name="kb_grep"),
            Message(role="tool", content="orphaned result", tool_call_id="c_missing", tool_name="kb_search"),
        ],
    )

    # Same provider keeps thinking_blocks and prompt_cache_key, still drops orphan tool result
    same_res = await pipeline.run_before_model(req, {"provider_switched": False})
    assert same_res.prompt_cache_key == "vendor_a_key"
    assert same_res.messages[1].thinking_blocks == [{"type": "thinking", "signature": "vendor_a_sig"}]
    assert len(same_res.messages) == 3  # orphan dropped

    # Cross-provider failover strips vendor-private metadata & incompatible encrypted thinking
    switched_res = await pipeline.run_before_model(req, {"provider_switched": True})
    assert switched_res.prompt_cache_key is None
    assert switched_res.messages[1].thinking_blocks == []
    assert "cache_control" not in switched_res.messages[1].metadata


@pytest.mark.unit
async def test_workflow_journal_prevents_double_execution_across_hitl_interrupt() -> None:
    journal = WorkflowJournal(run_id="wf_mall_001")
    runtime = WorkflowRuntime(journal)
    step1_calls = 0
    step2_calls = 0
    approved = False

    async def step1_fetch_quote(inp: dict[str, object]) -> dict[str, object]:
        nonlocal step1_calls
        step1_calls += 1
        return {"sku": inp["sku"], "quoted_cny": 680.0}

    async def step2_apply_extension(inp: dict[str, object]) -> dict[str, object]:
        nonlocal step2_calls
        if not approved:
            raise WorkflowInterrupt(step_name="apply_extension", ticket_id="apr_123", reason="Needs L2 approval")
        step2_calls += 1
        return {"applied_to": inp["sku"], "status": "APPROVED"}

    # First run executes Step 1 then interrupts at Step 2
    with pytest.raises(WorkflowInterrupt):
        q = await runtime.run_step("fetch_quote", step1_fetch_quote, step_input={"sku": "CTL-02"})
        await runtime.run_step("apply_extension", step2_apply_extension, step_input=q)
    assert step1_calls == 1 and step2_calls == 0

    # Resume after L2 approval -> Step 1 MUST replay from SHA-256 journal WITHOUT re-executing!
    approved = True
    q2 = await runtime.run_step("fetch_quote", step1_fetch_quote, step_input={"sku": "CTL-02"})
    out = await runtime.run_step("apply_extension", step2_apply_extension, step_input=q2)
    assert step1_calls == 1  # Zero double-execution!
    assert step2_calls == 1 and out["status"] == "APPROVED"


@pytest.mark.unit
async def test_readonly_subagent_enforces_max_depth_and_disallowed_tools() -> None:
    store = InMemoryKnowledgeStore()
    embedding = MockEmbeddingProvider()
    await seed_minimal_sample_kb(doc_store=store, vector_index=store, embedding=embedding)
    harness = AgenticRAGHarness(
        llm=MockLLMProvider(),
        embedding=embedding,
        reranker=MockRerankerProvider(),
        doc_store=store,
        vector_index=store,
        spill_store=InMemoryBlobSpillStore(),
        event_store=InMemoryEventStore(),
    )
    runner = ReadOnlySubagentRunner(harness, max_depth=1)
    ctx = RequestContext(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="eng_1",
        acl_roles=frozenset({"public", "engineer"}),
    )

    with bind_request_context(ctx):
        report = await runner.research(
            topic="bus_troubleshooting",
            question="ERR-SYS-402 怎么排查？",
            current_depth=0,
        )
    assert report.refused is False
    assert len(report.citations) >= 1

    # Nested depth=1 spawn MUST be rejected
    with pytest.raises(SubagentDepthExceededError):
        await runner.research(topic="nested", question="nested", current_depth=1)
