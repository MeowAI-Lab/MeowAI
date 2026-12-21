"""Wave C (C-02) Tests: 0-LLM QueryPlanner, Parameterized Filter AST, 3-Stage Retrieval Ledger & `chunk://N` Previews."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from meowrag.domain.context import RequestContext, bind_request_context
from meowrag.domain.models import Chunk, Document, QueryRequest, RetrievedEvidence, ToolCall
from meowrag.retrieval.query_intelligence import (
    ChunkHandleRegistry,
    FilterGroup,
    FilterPredicate,
    QueryPlanner,
    compile_filter_ast_sql,
    evaluate_filter_ast,
)
from meowrag.transports.container import ServiceContainer


@pytest.mark.unit
@pytest.mark.asyncio
async def test_c02_zero_llm_query_planner_and_deep_expander() -> None:
    """C-02 (R-01): 0-LLM QueryPlanner splits multi-hop queries and detects exact codes without LLM cost."""
    planner = QueryPlanner()
    code_plan = planner.plan_zero_llm("如何排查错误码 ERR-NET-504？")
    assert code_plan.intent == "exact_code"
    assert "ERR-NET-504" in code_plan.exact_codes
    assert code_plan.llm_rewritten is False

    multi_plan = planner.plan_zero_llm("服务超时重试策略是什么 以及 熔断恢复时间是多少？")
    assert multi_plan.intent == "multi_hop"
    assert len(multi_plan.sub_queries) == 2

    cmp_plan = planner.plan_zero_llm("对比 OAuth2 与 HMAC 签名鉴权差异")
    assert cmp_plan.intent == "comparison"


@pytest.mark.unit
def test_c02_parameterized_filter_ast_sql_and_memory_eval() -> None:
    """C-02 (R-02): Metadata Filter AST compiles to parameterized SQL (0 injection) and evaluates in memory."""
    ast = FilterGroup(
        logic="AND",
        predicates=[
            FilterPredicate(field="doc_id", op="in", value=["doc_a", "doc_b"]),
            FilterPredicate(field="title", op="contains", value="Policy'; DROP TABLE chunks;--"),
        ],
        groups=[
            FilterGroup(
                logic="OR",
                predicates=[
                    FilterPredicate(field="taint_level", op="eq", value="TRUSTED"),
                    FilterPredicate(field="section_path", op="eq", value="Appendix"),
                ],
            )
        ],
    )
    pg_sql, pg_params = compile_filter_ast_sql(ast, dialect="postgres")
    assert "DROP TABLE" not in pg_sql
    assert "%s" in pg_sql
    assert pg_params[0] == ["doc_a", "doc_b"]
    assert "DROP TABLE" in str(pg_params[1])

    sq_sql, sq_params = compile_filter_ast_sql(ast, dialect="sqlite")
    assert "DROP TABLE" not in sq_sql
    assert "?" in sq_sql
    assert sq_params[:2] == ["doc_a", "doc_b"]

    ev_match = RetrievedEvidence(
        chunk=Chunk(
            chunk_id="c1",
            doc_id="doc_a",
            tenant_id="t1",
            title="Policy'; DROP TABLE chunks;-- Guide",
            section_path="Intro",
            content="content",
            updated_at=datetime.now(UTC),
        ),
        score=0.9,
        source_engine="hybrid",
    )
    ev_miss = ev_match.model_copy(update={"chunk": ev_match.chunk.model_copy(update={"doc_id": "doc_z"})})
    assert evaluate_filter_ast(ev_match, ast) is True
    assert evaluate_filter_ast(ev_miss, ast) is False


@pytest.mark.unit
@pytest.mark.asyncio
async def test_c02_retrieval_ledger_and_chunk_handle_preview_fetch() -> None:
    """C-02 (R-08 & R-09): kb_search emits `chunk://N` preview handles, kb_fetch resolves them, and QueryResponse exposes 3-stage ledger."""
    long_body = (
        "# Architecture Standards\n\n"
        "## Retry Budget\n"
        "All internal RPC calls enforce exponential backoff with jitter and a hard 3-attempt ceiling. "
        + ("Detailed operational checklist paragraph for audit traceability. " * 25)
    )
    docs = [
        Document(
            doc_id="doc_std_1",
            tenant_id="tenant_c02",
            title="Architecture Standards",
            category="engineering",
            content=long_body,
            acl_roles=frozenset({"public"}),
        )
    ]
    container = await ServiceContainer.create_local_offline(initial_documents=docs)
    try:
        ctx = RequestContext(
            tenant_id="tenant_c02",
            user_id="eng_1",
            acl_roles=frozenset({"public"}),
        )
        # 1. End-to-end query populates 3-stage retrieval_ledger (candidates -> reranked -> cited)
        resp = await container.execute_query(
            ctx,
            QueryRequest(
                question="What is the RPC retry ceiling?",
                metadata_filter={
                    "logic": "AND",
                    "predicates": [{"field": "doc_id", "op": "eq", "value": "doc_std_1"}],
                },
            ),
        )
        assert not resp.refused
        ledger = resp.retrieval_ledger
        assert ledger["plan"]["metadata_filter_applied"] is True
        assert len(ledger["candidates"]) >= 1
        assert len(ledger["reranked"]) >= 1
        assert ledger["reranked"][0]["handle"].startswith("chunk://")
        assert len(ledger["cited_chunk_ids"]) >= 1

        # 2. Direct kb_search preview truncation + kb_fetch(doc_id="chunk://1") full expansion
        handles = ChunkHandleRegistry(preview_chars=120)
        with bind_request_context(ctx):
            search_res = await container.harness._execute_single_tool(
                call=ToolCall(call_id="c_s1", name="kb_search", arguments={"query": "exponential backoff", "top_k": 3}),
                seen_calls=set(),
                tool_strikes={},
                chunk_handles=handles,
            )
            payload = json.loads(search_res.content)
            first = payload["items"][0]
            assert first["handle"] == "chunk://1"
            assert first["truncated_preview"] is True
            assert len(first["content"]) == 120
            assert first["full_chars"] > 120

            fetch_res = await container.harness._execute_single_tool(
                call=ToolCall(call_id="c_f1", name="kb_fetch", arguments={"doc_id": "chunk://1"}),
                seen_calls=set(),
                tool_strikes={},
                chunk_handles=handles,
            )
            fetched = json.loads(fetch_res.content)
            assert fetched["handle"] == "chunk://1"
            assert len(fetched["content"]) == first["full_chars"]
    finally:
        await container.shutdown()
