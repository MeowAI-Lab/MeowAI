
"""Phase 5 + D3 tests: Optional RAG plugins & decoupled RemoteWikiHotBrainClient contract."""

from __future__ import annotations

from typing import Any

import pytest
from tests.fixtures import DEFAULT_TENANT_ID, SAMPLE_SKU_CATALOG, build_minimal_sample_documents

from meowrag.domain.context import RequestContext
from meowrag.domain.models import QueryRequest
from meowrag.domain.protocols import (
    DocumentParserProtocol,
    GraphOrTreeRetrieverProtocol,
    StructuredSQLTrackProtocol,
)
from meowrag.ingestion.chunking import chunk_markdown_document
from meowrag.integrations.wiki_client import RemoteWikiHotBrainClient
from meowrag.storage.adapters.graph_rag import LightweightGraphRAGRetriever
from meowrag.storage.adapters.page_index import PageIndexTreeRetriever
from meowrag.transports.container import ServiceContainer


@pytest.mark.unit
async def test_decoupled_remote_wiki_hot_brain_pre_boost_refusal_and_graceful_degradation() -> None:
    """D3 contract: RemoteWikiHotBrainClient preserves pre_boost_score refusal invariant & degrades safely."""
    ctx = RequestContext(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="eng_1",
        acl_roles=frozenset({"public", "engineer", "support"}),
    )

    # 1. Mock remote MeowWiki returning one high-relevance hit and one sub-threshold hit
    promoted_payloads: list[dict[str, Any]] = []

    async def fake_wiki_search(_ctx: RequestContext, _query: str, _top_k: int) -> list[dict[str, Any]]:
        return [
            {
                "slug": "entities/err-sys-402",
                "version": 3,
                "title": "ERR-SYS-402 排查卡片",
                "type": "entity",
                "score": 0.80,
                "snippet": "ERR-SYS-402 表示 PROTO-2 总线终端电阻未启用或电源过载，请测量总线电压 16V±2V。",
                "line_count": 24,
            },
            {
                "slug": "concepts/weak-match",
                "version": 1,
                "title": "低相关候选",
                "type": "concept",
                "score": 0.40,  # 0.40 * 1.15 = 0.46, MUST still fail floor=0.45 via pre_boost_score!
                "snippet": "边缘弱相关页面",
                "line_count": 10,
            },
        ]

    async def fake_propose(_ctx: RequestContext, payload: dict[str, Any]) -> dict[str, Any]:
        promoted_payloads.append(payload)
        return {"promoted": True, "proposal_id": "prop_remote_1"}

    client = RemoteWikiHotBrainClient(
        search_fn=fake_wiki_search,
        propose_fn=fake_propose,
        boost_multiplier=1.15,
    )
    assert isinstance(client, GraphOrTreeRetrieverProtocol)

    hits = await client.retrieve(ctx, "ERR-SYS-402", top_k=4)
    assert len(hits) == 2

    # High hit passes both boosted score & pre_boost_score
    assert hits[0].score == pytest.approx(0.92, abs=1e-4)
    assert hits[0].chunk.metadata["pre_boost_score"] == pytest.approx(0.80, abs=1e-4)
    assert RemoteWikiHotBrainClient.passes_refusal_floor(hits[0], min_threshold=0.45) is True

    # CRITICAL WeKnora Invariant: boosted score (0.46) >= 0.45, yet pre_boost_score (0.40) < 0.45 -> MUST FAIL!
    assert hits[1].score == pytest.approx(0.46, abs=1e-4)
    assert hits[1].chunk.metadata["pre_boost_score"] == pytest.approx(0.40, abs=1e-4)
    assert RemoteWikiHotBrainClient.passes_refusal_floor(hits[1], min_threshold=0.45) is False

    # Synthesis file-back goes to draft proposal channel, never overwriting Wiki directly
    promo = await client.promote_rag_evidence_to_wiki(
        ctx,
        title="ERR-SYS-402 综合排查纪要",
        body_markdown="综合来自工单与手册的排查步骤",
        source_refs=[{"doc_id": "doc_troubleshooting_codes"}],
    )
    assert promo["promoted"] is True
    assert len(promoted_payloads) == 1
    assert promoted_payloads[0]["taint_level"] == "rag_verified"

    # 2. Graceful degradation when external MeowWiki is down -> returns [] and increments degraded_calls
    async def failing_wiki_search(_ctx: RequestContext, _query: str, _top_k: int) -> list[dict[str, Any]]:
        raise ConnectionError("MeowWiki :8020 unreachable")

    degraded_client = RemoteWikiHotBrainClient(search_fn=failing_wiki_search)
    empty_hits = await degraded_client.retrieve(ctx, "ERR-SYS-402", top_k=4)
    assert empty_hits == []
    assert degraded_client.degraded_calls == 1


@pytest.mark.unit
async def test_optional_module2_graph_rag_and_page_index_tree_with_acl_isolation() -> None:
    graph = LightweightGraphRAGRetriever()
    tree = PageIndexTreeRetriever()
    assert isinstance(graph, GraphOrTreeRetrieverProtocol)
    assert isinstance(tree, GraphOrTreeRetrieverProtocol)

    for doc in build_minimal_sample_documents():
        seeder_ctx = RequestContext(
            tenant_id=doc.tenant_id,
            user_id="seeder",
            acl_roles=doc.acl_roles | {"public"},
        )
        chunks = chunk_markdown_document(doc)
        await graph.index_document(seeder_ctx, doc, chunks)
        await tree.index_document(seeder_ctx, doc, chunks)

    pub_ctx = RequestContext(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="pub_user",
        acl_roles=frozenset({"public", "support"}),
    )

    # 1. GraphRAG 2-hop traversal connects ERR-SYS-402 / PROTO-2 across troubleshooting + hardware + warranty!
    graph_hits = await graph.retrieve(pub_ctx, "ERR-SYS-402 PROTO-2 质保与排查", top_k=6)
    hit_docs = {e.chunk.doc_id for e in graph_hits}
    assert "doc_troubleshooting_codes" in hit_docs
    assert "doc_sensors_control_spec" in hit_docs or "doc_warranty_aftersales" in hit_docs
    # Zero cross-tenant or confidential ACL leakage!
    assert "doc_internal_pricing_confidential" not in hit_docs
    assert "doc_tenant_b_secret" not in hit_docs

    # 2. Vectorless PageIndex Tree navigates directly to lighting sections with zero embeddings
    tree_hits = await tree.retrieve(pub_ctx, "地下车库自动休眠节点 ITEM-300 IP65", top_k=4)
    assert len(tree_hits) >= 1
    assert tree_hits[0].chunk.doc_id == "doc_hardware_modules_spec"
    assert all(
        e.chunk.doc_id not in {"doc_internal_pricing_confidential", "doc_tenant_b_secret"}
        for e in tree_hits
    )


@pytest.mark.regression
async def test_decoupled_rag_with_remote_wiki_hot_brain_and_graceful_fallback() -> None:
    """Verify slimmed MeowRAG works end-to-end with external RemoteWikiHotBrainClient plugged in."""
    async def failing_remote(_ctx: RequestContext, _q: str, _k: int) -> list[dict[str, Any]]:
        raise TimeoutError("External MeowWiki timed out")

    remote_client = RemoteWikiHotBrainClient(search_fn=failing_remote)
    container = await ServiceContainer.create_local_offline(initial_documents=build_minimal_sample_documents(), initial_sku_rows=SAMPLE_SKU_CATALOG, 
        storage_mode="memory",
        aux_retriever="wiki_hot_brain",
        remote_wiki_client=remote_client,
    )
    assert container.plugins.wiki_compiler is None
    assert isinstance(container.plugins.graph_or_tree_retriever, GraphOrTreeRetrieverProtocol)
    assert isinstance(container.plugins.heavy_document_parser, DocumentParserProtocol)
    assert isinstance(container.plugins.sql_track, StructuredSQLTrackProtocol)

    ctx = RequestContext(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="eng_all",
        acl_roles=frozenset({"public", "engineer", "support"}),
    )

    # Even when external MeowWiki times out, pure RAG core answers accurately with citations!
    resp = await container.execute_query(
        ctx,
        QueryRequest(question="商场和地下车库节能改造建议选用哪些硬件模块和雷达感应方案？"),
    )
    assert resp.refused is False
    assert len(resp.citations) >= 1
    assert remote_client.degraded_calls >= 1

    await container.shutdown()
