"""Phase C unit & integration tests: FAQ/Catalog row ingestor, scalar Filter AST, Track 0 SQL tool, External KB federation."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from tests.fixtures import DEFAULT_TENANT_ID, SAMPLE_SKU_CATALOG

from meowrag.domain.context import RequestContext, bind_request_context
from meowrag.domain.models import (
    Citation,
    LLMRequest,
    LLMResponse,
    QueryRequest,
    TokenUsage,
    ToolCall,
)
from meowrag.domain.protocols import GraphOrTreeRetrieverProtocol
from meowrag.gateway.mock_provider import MockEmbeddingProvider
from meowrag.harness.router import System1Router
from meowrag.ingestion.tabular_ingestor import (
    ingest_catalog_rows,
    ingest_faq_rows,
    parse_csv_rows,
)
from meowrag.integrations.external_kb import ExternalKnowledgeAPIClient
from meowrag.retrieval.query_intelligence import (
    FilterGroup,
    FilterPredicate,
    compile_filter_ast_sql,
    evaluate_filter_ast,
)
from meowrag.storage.memory_store import InMemoryKnowledgeStore
from meowrag.transports.container import ServiceContainer


@pytest.mark.unit
async def test_phase_c1_faq_question_only_embedding_and_catalog_scalar_attrs() -> None:
    """C1: FAQ embeds ONLY the question column (never diluted by long answers) and warms System1Router."""
    embedded_batches: list[list[str]] = []

    class _RecordingEmbedding(MockEmbeddingProvider):
        async def embed(self, texts: list[str], *, role: str) -> list[list[float]]:  # type: ignore[override]
            embedded_batches.append(list(texts))
            return await super().embed(texts, role=role)  # type: ignore[arg-type]

    store = InMemoryKnowledgeStore()
    emb = _RecordingEmbedding()
    router = System1Router()
    ctx = RequestContext(tenant_id="tenant_c1", user_id="u1", acl_roles=frozenset({"public"}))

    long_answer = "详细排查步骤：" + ("检查电源与网络链路状态并核对固件版本。" * 25)
    faq_rows = [
        {"question": "设备离线如何重置", "answer": long_answer, "product_line": "gateway", "priority": "1"},
        {"question": "质保期限多久", "answer": "整机提供 3 年标准质保。", "product_line": "gateway", "priority": "2"},
    ]
    res = await ingest_faq_rows(
        ctx=ctx,
        doc_id="faq_kb",
        title="产品常见FAQ",
        rows=faq_rows,
        doc_store=store,
        vector_index=store,
        embedding=emb,
        router=router,
    )
    assert res.row_count == 2
    assert res.chunk_count == 2
    assert res.faq_cached_count == 2
    # ONLY question column was sent to embedding model!
    assert embedded_batches == [["设备离线如何重置", "质保期限多久"]]

    saved_chunks = await store.get_document_chunks(ctx, "faq_kb")
    assert saved_chunks[0].index_text == "设备离线如何重置"
    assert long_answer in saved_chunks[0].content
    assert saved_chunks[0].metadata["attrs"] == {"product_line": "gateway", "priority": 1}

    # Public FAQ cache short-circuit works at 0 tokens
    decision = router.route(ctx, "设备离线如何重置")
    assert decision.route == "faq_cache_hit" and decision.matched_faq is not None
    assert decision.matched_faq.answer == long_answer

    # Catalog CSV row ingestor parses numeric scalars cleanly
    csv_text = "sku,name,price,region\nSKU-1,工业网关,320.5,华东\nSKU-2,边缘盒子,1200,华南\n"
    cat_res = await ingest_catalog_rows(
        ctx=ctx,
        doc_id="sku_cat",
        title="商品目录",
        rows=parse_csv_rows(csv_text),
        doc_store=store,
        vector_index=store,
        embedding=emb,
        index_cols=("sku", "name"),
    )
    assert cat_res.chunk_count == 2
    cat_chunks = await store.get_document_chunks(ctx, "sku_cat")
    assert cat_chunks[0].metadata["attrs"]["price"] == 320.5
    assert cat_chunks[1].metadata["attrs"]["price"] == 1200


@pytest.mark.unit
async def test_phase_c2_scalar_filter_ast_and_track0_sql_tool_in_harness() -> None:
    """C2: Scalar `attr.<key>` numeric filtering (no string-order bug), SQL compilation, and `kb_sql_query` in Harness."""
    store = InMemoryKnowledgeStore()
    emb = MockEmbeddingProvider()
    ctx = RequestContext(tenant_id="tenant_c2", user_id="u1", acl_roles=frozenset({"public"}))
    await ingest_catalog_rows(
        ctx=ctx,
        doc_id="cat_1",
        title="商品表",
        rows=[
            {"sku": "A-10", "name": "经济版网关", "price": 320, "region": "华东"},
            {"sku": "B-20", "name": "旗舰版网关", "price": 1200, "region": "华东"},
            {"sku": "C-30", "name": "标准版网关", "price": 480, "region": "华南"},
        ],
        doc_store=store,
        vector_index=store,
        embedding=emb,
    )

    q_vec = (await emb.embed(["网关"], role="query"))[0]
    candidates = await store.search_hybrid(ctx, "网关", q_vec, top_k=10)
    assert len(candidates) == 3

    # Numeric comparison: price <= 500 AND region == "华东" MUST keep 320 and reject 1200 (would fail under lexicographical str compare!)
    ast = FilterGroup(
        logic="AND",
        predicates=[
            FilterPredicate(field="attr.price", op="lte", value=500),
            FilterPredicate(field="attr.region", op="eq", value="华东"),
        ],
    )
    filtered = [ev for ev in candidates if evaluate_filter_ast(ev, ast)]
    assert len(filtered) == 1
    assert filtered[0].chunk.metadata["attrs"]["sku"] == "A-10"

    # Parameterized SQL compilation for both Postgres and SQLite
    pg_sql, pg_params = compile_filter_ast_sql(ast, dialect="postgres")
    assert "(c.metadata->'attrs'->>'price')::double precision <= %s" in pg_sql
    assert pg_params == [500.0, "华东"]

    sq_sql, sq_params = compile_filter_ast_sql(ast, dialect="sqlite")
    assert "CAST(json_extract(c.metadata, '$.attrs.price') AS REAL) <= ?" in sq_sql
    assert sq_params == [500.0, "华东"]

    # Unsafe field name rejected Fail-Closed
    with pytest.raises(ValidationError, match="FILTER_FIELD_FORBIDDEN"):
        FilterPredicate(field="attr.price; DROP TABLE chunks", op="eq", value=1)

    # Track 0 `kb_sql_query` tool wired end-to-end inside AgenticRAGHarness with VerbatimCitationGate
    class _SQLCallingLLM:
        model_id = "mock-sql-caller"

        def __init__(self) -> None:
            self.turn = 0

        async def generate(self, request: LLMRequest) -> LLMResponse:
            self.turn += 1
            if self.turn == 1:
                assert "kb_sql_query" in (request.allowed_tools or [])
                return LLMResponse(
                    content="",
                    tool_calls=[
                        ToolCall(
                            call_id="sql_1",
                            name="kb_sql_query",
                            arguments={
                                "sql": "SELECT sku, list_price_cny FROM sku_catalog ORDER BY list_price_cny DESC LIMIT 1"
                            },
                        )
                    ],
                    usage=TokenUsage(input_tokens=50, output_tokens=20),
                    model_id=self.model_id,
                )
            # Extract verbatim JSON row returned by kb_sql_query
            tool_msg = next(m for m in reversed(request.messages) if m.role == "tool")
            parsed = json.loads(tool_msg.content)
            first_row = parsed["rows"][0]
            quote = json.dumps(first_row["row"], ensure_ascii=False, sort_keys=True)
            return LLMResponse(
                content=f"最高标价型号为 {first_row['row']['sku']}，标价 {first_row['row']['list_price_cny']} 元。",
                citations=[
                    Citation(
                        doc_id=first_row["doc_id"],
                        chunk_id=first_row["chunk_id"],
                        verbatim_quote=quote,
                    )
                ],
                usage=TokenUsage(input_tokens=80, output_tokens=30),
                model_id=self.model_id,
            )

    container = await ServiceContainer.create_local_offline(
        initial_documents=[],
        initial_sku_rows=SAMPLE_SKU_CATALOG,
        llm=_SQLCallingLLM(),  # type: ignore[arg-type]
    )
    sql_ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="sales_1", acl_roles=frozenset({"public"}))
    with bind_request_context(sql_ctx):
        resp = await container.harness.run(QueryRequest(question="标价最高的型号是什么？"))
    assert resp.refused is False
    assert "GW-03" in resp.answer and "1280.0" in resp.answer
    assert len(resp.citations) == 1
    assert resp.citations[0].doc_id == "track0_sql_catalog"


@pytest.mark.unit
async def test_phase_c3_external_knowledge_api_and_multi_source_parallel_federation() -> None:
    """C3: Standard `POST /retrieval` External Knowledge API client + parallel multi-source federation with fault isolation."""
    seen_requests: list[dict[str, Any]] = []

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/retrieval"
        assert request.headers.get("Authorization") == "Bearer ext-secret-key"
        body = json.loads(request.content.decode("utf-8"))
        seen_requests.append(body)
        return httpx.Response(
            200,
            json={
                "records": [
                    {
                        "content": "外部 ES 知识库记录：核心网关固件 V4.2 支持零停机热升级。",
                        "score": 0.91,
                        "title": "ES 固件发布说明",
                        "metadata": {"doc_id": "es_fw_42", "page_no": 3},
                    }
                ]
            },
        )

    def _failing_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "milvus unavailable"})

    es_client = ExternalKnowledgeAPIClient(
        base_url="https://es-kb.example.com",
        knowledge_id="kb_es_prod",
        api_key="ext-secret-key",
        score_threshold=0.2,
        transport=httpx.MockTransport(_ok_handler),
    )
    milvus_down_client = ExternalKnowledgeAPIClient(
        base_url="https://milvus-kb.example.com",
        knowledge_id="kb_milvus_prod",
        api_key="milvus-key",
        transport=httpx.MockTransport(_failing_handler),
    )
    assert isinstance(es_client, GraphOrTreeRetrieverProtocol)

    container = await ServiceContainer.create_local_offline(initial_documents=[])
    container.plugins.federated_retrievers = [es_client, milvus_down_client]

    ctx = RequestContext(tenant_id="tenant_fed", user_id="u1", acl_roles=frozenset({"public"}))
    with bind_request_context(ctx):
        res = await container.harness.run(QueryRequest(question="核心网关固件 V4.2 支持热升级吗？"))

    assert res.refused is False
    assert "零停机热升级" in res.answer
    assert any(c.doc_id == "es_fw_42" for c in res.citations)
    assert len(seen_requests) >= 1
    assert seen_requests[0]["knowledge_id"] == "kb_es_prod"
    assert seen_requests[0]["retrieval_setting"]["score_threshold"] == 0.2
    # Failing federated source degraded cleanly without breaking core RAG
    assert milvus_down_client.degraded_calls >= 1
