"""Stage 8 (Phase 8A-8E) offline unit tests: Okapi BM25, GraphRAG Pruner, Text2SQL, Paradigms, RemoteOntology & RAFT/Search-R1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from tests.fixtures import DEFAULT_TENANT_ID, seed_minimal_sample_kb

from meowrag.domain.context import RequestContext, bind_request_context
from meowrag.domain.models import (
    Chunk,
    Citation,
    Document,
    LLMRequest,
    LLMResponse,
    Message,
    QueryRequest,
    RetrievedEvidence,
    TokenUsage,
    ToolCall,
)
from meowrag.evals.training_export import (
    RAFTInputItem,
    build_raft_dataset,
    build_search_r1_trajectories,
    export_jsonl_records,
)
from meowrag.gateway.mock_provider import (
    MockEmbeddingProvider,
    MockLLMProvider,
    MockRerankerProvider,
)
from meowrag.harness.agentic_paradigms import (
    ActiveFLARERetriever,
    CRAGController,
    SelfRAGReflector,
    TCRAGExecutionStack,
)
from meowrag.harness.loop import AgenticRAGHarness
from meowrag.integrations.ontology_client import RemoteOntologyClient
from meowrag.observability.flywheel import RunTraceRecord
from meowrag.plugins import OptionalPluginRegistry
from meowrag.retrieval.bm25 import OkapiBM25Index
from meowrag.retrieval.sql_track import SafeReadOnlySQLTrack
from meowrag.retrieval.text2sql_rag import (
    ChainOfTableExecutor,
    ERRelationSpec,
    FormulaSpec,
    SchemaFormulaRegistry,
    TableSchemaSpec,
    TableStep,
)
from meowrag.storage.adapters.graph_rag import LightweightGraphRAGRetriever
from meowrag.storage.memory_store import (
    InMemoryBlobSpillStore,
    InMemoryEventStore,
    InMemoryKnowledgeStore,
)


@pytest.mark.unit
async def test_phase8a_okapi_bm25_and_graph_rag_pruning_and_global_tool() -> None:
    # 1. Standalone Okapi BM25: IDF + length norm + exact code + tenant/ACL pre-filter
    bm25 = OkapiBM25Index()
    ch1 = Chunk(
        chunk_id="d1::c1",
        doc_id="d1",
        tenant_id="tenant_a",
        title="Fault Guide",
        content="ERR-SYS-402 总线电压异常请检查供电模块。",
        acl_roles=frozenset({"engineer"}),
        metadata={"category": "ops"},
    )
    ch2 = Chunk(
        chunk_id="d2::c1",
        doc_id="d2",
        tenant_id="tenant_a",
        title="General Notice",
        content="公司常规行政通知与考勤说明。" * 20,
        acl_roles=frozenset({"public"}),
        metadata={"category": "hr"},
    )
    ch_other = Chunk(
        chunk_id="d3::c1",
        doc_id="d3",
        tenant_id="tenant_b",
        content="ERR-SYS-402 另一租户绝密内容",
        acl_roles=frozenset({"public"}),
    )
    bm25.upsert_chunks([ch1, ch2, ch_other])

    eng_ctx = RequestContext(tenant_id="tenant_a", user_id="u1", acl_roles=frozenset({"engineer", "public"}))
    pub_ctx = RequestContext(tenant_id="tenant_a", user_id="u2", acl_roles=frozenset({"public"}))

    hits_eng = bm25.search(eng_ctx, "ERR-SYS-402 供电模块", top_k=5)
    assert len(hits_eng) >= 1 and hits_eng[0].chunk.chunk_id == "d1::c1"
    assert all(h.chunk.tenant_id == "tenant_a" for h in hits_eng)
    # Public user MUST NOT see engineer-only chunk
    hits_pub = bm25.search(pub_ctx, "ERR-SYS-402 供电模块", top_k=5)
    assert all(h.chunk.chunk_id != "d1::c1" for h in hits_pub)

    # Incremental removal cleans DF cleanly
    assert bm25.remove_document("tenant_a", "d1") == 1
    assert bm25.search(eng_ctx, "ERR-SYS-402", top_k=5) == []

    # 2. GraphRAG path pruner caps hub fan-out + kb_graph_global works in harness
    graph = LightweightGraphRAGRetriever(max_neighbors_per_hop=2)
    doc = Document(
        doc_id="doc_g1",
        tenant_id=DEFAULT_TENANT_ID,
        title="System Topology",
        content="核心控制器 CTL-02 通过 PROTO-CAN 连接传感器 ERR-SYS-402 与 MOD-A1、MOD-A2、MOD-A3、MOD-A4。",
        acl_roles=frozenset({"public"}),
    )
    ch_g = Chunk(
        chunk_id="doc_g1::c1",
        doc_id="doc_g1",
        tenant_id=DEFAULT_TENANT_ID,
        title=doc.title,
        content=doc.content,
        acl_roles=frozenset({"public"}),
    )
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u1", acl_roles=frozenset({"public"}))
    await graph.index_document(ctx, doc, [ch_g])
    local_hits = await graph.retrieve(ctx, "CTL-02", top_k=5)
    assert len(local_hits) == 1

    # Harness invokes kb_graph_global when GraphRAG plugin is mounted
    def _global_handler(req: LLMRequest, call_num: int) -> LLMResponse:
        if call_num == 1:
            assert "kb_graph_global" in (req.allowed_tools or [])
            return LLMResponse(
                tool_calls=[ToolCall(call_id="cg1", name="kb_graph_global", arguments={"query": "CTL-02 拓扑"})],
                stop_reason="tool_use",
                usage=TokenUsage(input_tokens=60, output_tokens=20),
                model_id="mock-v1",
            )
        tool_msg = next(m for m in reversed(req.messages) if m.role == "tool")
        comm = json.loads(tool_msg.content)["communities"][0]
        return LLMResponse(
            content=f"根据已授权知识库证据：{comm['summary']}",
            citations=[Citation(doc_id=comm["doc_id"], chunk_id=comm["chunk_id"], verbatim_quote=comm["summary"])],
            stop_reason="end_turn",
            usage=TokenUsage(input_tokens=80, output_tokens=30),
            model_id="mock-v1",
        )

    store = InMemoryKnowledgeStore()
    harness = AgenticRAGHarness(
        llm=MockLLMProvider(scripted_handler=_global_handler),
        embedding=MockEmbeddingProvider(),
        reranker=MockRerankerProvider(),
        doc_store=store,
        vector_index=store,
        spill_store=InMemoryBlobSpillStore(),
        event_store=InMemoryEventStore(),
        plugins=OptionalPluginRegistry(graph_or_tree_retriever=graph),
    )
    with bind_request_context(ctx):
        g_resp = await harness.run(QueryRequest(question="全局汇总 CTL-02 社区拓扑"))
    assert g_resp.refused is False and len(g_resp.citations) == 1


@pytest.mark.unit
async def test_phase8b_text2sql_er_formula_rag_chain_of_table_and_multi_table() -> None:
    # 1. Schema/ER/Formula RAG registry
    reg = SchemaFormulaRegistry()
    reg.register_table(
        TableSchemaSpec(
            table_name="sales_orders",
            description="企业销售订单收入与成本宽表",
            primary_key="order_id",
            columns={"order_id": "TEXT", "region": "TEXT", "revenue_cny": "REAL", "cost_cny": "REAL"},
        )
    )
    reg.register_relation(
        ERRelationSpec(
            source_table="sales_orders",
            source_column="sku",
            target_table="sku_catalog",
            target_column="sku",
            description="订单关联标准 SKU 目录",
        )
    )
    reg.register_formula(
        FormulaSpec(
            formula_id="gross_margin",
            metric_name="毛利率",
            expression="(revenue_cny - cost_cny) / revenue_cny",
            unit="%",
            description="企业财务权威毛利率口径",
            required_tables=["sales_orders"],
        )
    )
    bundle = reg.retrieve_context("华东大区销售订单毛利率怎么算？")
    rendered = bundle.render_prompt_context()
    assert "sales_orders" in rendered and "(revenue_cny - cost_cny) / revenue_cny" in rendered

    # 2. Multi-table SafeReadOnlySQLTrack + ChainOfTableExecutor
    sql_track = SafeReadOnlySQLTrack(seed_rows=[])
    sql_track.register_readonly_table(
        table_name="sales_orders",
        columns={"tenant_id": "TEXT", "region": "TEXT", "revenue_cny": "REAL", "cost_cny": "REAL"},
        rows=[
            {"tenant_id": "t1", "region": "east", "revenue_cny": 1000.0, "cost_cny": 600.0},
            {"tenant_id": "t1", "region": "east", "revenue_cny": 500.0, "cost_cny": 300.0},
            {"tenant_id": "t2", "region": "east", "revenue_cny": 9999.0, "cost_cny": 1.0},
        ],
    )
    ctx_t1 = RequestContext(tenant_id="t1", user_id="fin_1", acl_roles=frozenset({"finance"}))
    rows = await sql_track.execute_readonly(
        ctx_t1,
        "SELECT region, revenue_cny, cost_cny FROM sales_orders LIMIT 50",
    )
    assert len(rows) == 2  # Tenant t2 strictly isolated!

    cot = ChainOfTableExecutor()
    trace = cot.execute(
        rows,
        [
            TableStep(op="add_derived_column", params={"new_column": "profit", "lhs": "revenue_cny", "rhs": "cost_cny", "arith": "sub"}),
            TableStep(op="group_aggregate", params={"group_by": "region", "agg_column": "profit", "agg_fn": "sum", "output_column": "total_profit"}),
        ],
    )
    assert trace.final_rows == [{"region": "east", "total_profit": 600.0}]
    assert len(trace.step_history) == 2
    sql_track.close()


@pytest.mark.unit
async def test_phase8c_crag_self_rag_dual_flare_and_tc_rag_stack() -> None:
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u1", acl_roles=frozenset({"public"}))
    low_ev = RetrievedEvidence(
        chunk=Chunk(chunk_id="noise::c1", doc_id="noise", tenant_id=DEFAULT_TENANT_ID, content="无关天气预报。"),
        score=0.10,
    )
    fallback_ev = RetrievedEvidence(
        chunk=Chunk(chunk_id="ext::c1", doc_id="ext", tenant_id=DEFAULT_TENANT_ID, content="核心模块标准质保 5 年，支持双路接口。"),
        score=0.90,
    )

    async def _fallback(_ctx: RequestContext, _q: str, _k: int) -> list[RetrievedEvidence]:
        return [fallback_ev]

    # 1. CRAG: INCORRECT grade discards noise and uses fallback + strip refinement
    crag = CRAGController(fallback_retriever=_fallback)
    out = await crag.evaluate_and_correct(ctx, "核心模块质保几年？", [low_ev])
    assert out.grade == "INCORRECT" and out.used_fallback is True
    assert len(out.evidence) == 1 and out.evidence[0].chunk.chunk_id == "ext::c1"
    assert len(out.refined_strips) >= 1

    # 2. Self-RAG 4-axis reflection catches unsupported claim & passes faithful one
    reflector = SelfRAGReflector()
    assert reflector.should_retrieve("你好") is False
    assert reflector.should_retrieve("核心模块质保几年？") is True
    pool = {fallback_ev.chunk.chunk_id: fallback_ev}
    good_ref = await reflector.reflect(
        question="核心模块质保几年？",
        answer="核心模块标准质保 5 年。",
        citations=[Citation(doc_id="ext", chunk_id="ext::c1", verbatim_quote="核心模块标准质保 5 年")],
        evidence_pool=pool,
    )
    assert good_ref.is_supported is True and good_ref.is_useful is True
    bad_ref = await reflector.reflect(
        question="核心模块质保几年？",
        answer="核心模块标准质保 10 年。",
        citations=[Citation(doc_id="ext", chunk_id="ext::c1", verbatim_quote="核心模块标准质保 5 年")],
        evidence_pool=pool,
    )
    assert bad_ref.is_supported is False

    # 3. Dual-Trigger FLARE (works both with logprobs and without logprobs)
    flare = ActiveFLARERetriever(max_active_retrievals=2)
    flare_res = await flare.active_retrieve(
        ctx,
        draft_text="该设备可能涉及 ERR-NEW-999 未知故障码，具体参数不确定。",
        retriever_fn=_fallback,
        existing_evidence=[],
        token_logprobs=[("ERR-NEW-999", -1.8), ("故障", -0.1)],
    )
    assert flare_res.retrieval_calls >= 1
    assert any(t.trigger_type == "low_logprob" for t in flare_res.triggers)
    assert any(t.trigger_type in ("sentence_uncertainty", "ungrounded_entity") for t in flare_res.triggers)

    # 4. TC-RAG Execution Stack pops dirty error frame cleanly in harness loop
    stack = TCRAGExecutionStack()
    msgs = [Message(role="system", content="L1", pinned=True), Message(role="user", content="Q")]
    stack.push_frame(msgs, frame_id="f1", goal="bad_sql")
    msgs.append(Message(role="assistant", content="bad call"))
    msgs.append(Message(role="tool", content='{"error":"SQL_GUARD_VIOLATION"}'))
    cleaned, dropped = stack.pop_dirty_frame(msgs, reason="tool_error", frame_id="f1")
    assert dropped == 2
    assert len(cleaned) == 3 and cleaned[-1].metadata.get("tc_rag_popped") is True

    # Verify live TC-RAG pop inside AgenticRAGHarness when Turn 1 tool call errors
    store = InMemoryKnowledgeStore()
    emb = MockEmbeddingProvider()
    await seed_minimal_sample_kb(doc_store=store, vector_index=store, embedding=emb)

    def _tc_handler(req: LLMRequest, call_num: int) -> LLMResponse:
        if call_num == 1:
            return LLMResponse(
                tool_calls=[ToolCall(call_id="bad_1", name="kb_nonexistent_tool", arguments={})],
                stop_reason="tool_use",
                usage=TokenUsage(input_tokens=50, output_tokens=20),
                model_id="mock-v1",
            )
        if call_num == 2:
            # Dirty tool message was popped; only compact TC-RAG note remains!
            assert any(m.metadata.get("tc_rag_popped") for m in req.messages)
            assert not any(m.role == "tool" for m in req.messages)
            return LLMResponse(
                tool_calls=[ToolCall(call_id="ok_1", name="kb_grep", arguments={"pattern": "ERR-SYS-402"})],
                stop_reason="tool_use",
                usage=TokenUsage(input_tokens=60, output_tokens=20),
                model_id="mock-v1",
            )
        tool_msg = next(m for m in reversed(req.messages) if m.role == "tool")
        match = json.loads(tool_msg.content)["matches"][0]
        return LLMResponse(
            content=f"已定位：{match['line_text']}",
            citations=[Citation(doc_id=match["doc_id"], chunk_id=match["chunk_id"], verbatim_quote=match["line_text"][:40])],
            stop_reason="end_turn",
            usage=TokenUsage(input_tokens=80, output_tokens=30),
            model_id="mock-v1",
        )

    tc_harness = AgenticRAGHarness(
        llm=MockLLMProvider(scripted_handler=_tc_handler),
        embedding=emb,
        reranker=MockRerankerProvider(),
        doc_store=store,
        vector_index=store,
        spill_store=InMemoryBlobSpillStore(),
        event_store=InMemoryEventStore(),
        enable_tc_rag_stack=True,
    )
    eng_ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u1", acl_roles=frozenset({"public", "engineer"}))
    with bind_request_context(eng_ctx):
        tc_resp = await tc_harness.run(QueryRequest(question="ERR-SYS-402 排查"))
    assert tc_resp.refused is False and tc_resp.turns_used == 3


@pytest.mark.unit
async def test_phase8d_remote_ontology_client_and_phase8e_raft_search_r1_export(tmp_path: Path) -> None:
    # 1. RemoteOntologyClient communicating over HTTP MockTransport to standalone MeowOntology (:8050)
    def _mock_onto_transport(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/ontology/search":
            return httpx.Response(
                200,
                json={
                    "hits": [
                        {
                            "object_id": "dev_001",
                            "type_name": "Device",
                            "display_name": "核心控制器 CTL-02",
                            "score": 0.92,
                            "summary": "Device(dev_001): temp_c=88.5 | TriggeredRules: 高温停机保护规则",
                            "available_actions": ["dispatch_maintenance"],
                            "triggered_rules": [],
                        }
                    ]
                },
            )
        if request.url.path == "/v1/ontology/schema-hints":
            return httpx.Response(
                200,
                json={"tables": [{"table_name": "sku_catalog", "primary_key": "sku", "columns": {"sku": "TEXT"}}], "er_links": []},
            )
        if request.url.path == "/v1/ontology/actions/validate":
            return httpx.Response(200, json={"allowed": True, "requires_hitl_approval": True, "reason": "validated"})
        return httpx.Response(404)

    onto_client = RemoteOntologyClient(
        ontology_base_url="http://127.0.0.1:8050",
        ontology_jwt_secret="test_onto_jwt_secret_32_bytes_long!",
        transport=httpx.MockTransport(_mock_onto_transport),
    )
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="ops_1", acl_roles=frozenset({"ops", "public"}))
    onto_hits = await onto_client.retrieve(ctx, "CTL-02 温度")
    assert len(onto_hits) == 1 and onto_hits[0].chunk.metadata["ontology_object_id"] == "dev_001"
    hints = await onto_client.fetch_schema_hints(ctx)
    assert hints["tables"][0]["table_name"] == "sku_catalog"
    val: dict[str, Any] = await onto_client.validate_action(
        ctx, action_name="dispatch_maintenance", target_object_id="dev_001", params={"reason": "hot"}
    )
    assert val["allowed"] is True and val["requires_hitl_approval"] is True

    # 2. RAFT & Search-R1 offline training dataset builders
    corpus = [
        Chunk(chunk_id="c_oracle", doc_id="d1", tenant_id="t1", content="核心模块提供 5 年标准质保服务。"),
        Chunk(chunk_id="c_d1", doc_id="d2", tenant_id="t1", content="办公楼门禁卡补办需行政审批。"),
        Chunk(chunk_id="c_d2", doc_id="d3", tenant_id="t1", content="年度体检安排在每季度末。"),
    ]
    raft_samples = build_raft_dataset(
        [
            RAFTInputItem(
                question="核心模块质保几年？",
                oracle_chunk_id="c_oracle",
                answer="5 年",
                verbatim_quote="核心模块提供 5 年标准质保服务",
            )
        ],
        corpus,
        oracle_prob=1.0,
        num_distractors=2,
    )
    assert len(raft_samples) == 1 and raft_samples[0].has_oracle is True
    assert len(raft_samples[0].context_documents) == 3
    assert "##begin_quote##" in raft_samples[0].cot_response

    trajs = build_search_r1_trajectories(
        [
            RunTraceRecord(
                run_id="r_sr1",
                tenant_id="t1",
                user_id="u1",
                question="ERR-SYS-402 排查",
                refused=False,
                citation_count=1,
                citation_verified=True,
                retrieval_ledger={"reranked": [{"doc_id": "d1", "chunk_id": "c1", "score": 0.9}]},
            )
        ]
    )
    assert len(trajs) == 1 and trajs[0].total_reward == 1.0
    assert "<search>" in trajs[0].trajectory_text and "<answer>" in trajs[0].trajectory_text

    out_jsonl = tmp_path / "raft.jsonl"
    assert export_jsonl_records([s.to_jsonl_dict() for s in raft_samples], out_jsonl) == 1
