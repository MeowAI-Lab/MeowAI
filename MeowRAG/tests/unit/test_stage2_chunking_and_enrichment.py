"""Offline unit & integration tests for Stage 2 (Phase 2A-2D): chunking & index enrichment."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Literal

import httpx
import pytest

from meowrag.data.seeding import DEFAULT_TENANT_ID, seed_documents
from meowrag.domain.context import RequestContext, bind_request_context
from meowrag.domain.errors import VectorSpaceProvenanceError
from meowrag.domain.models import (
    Chunk,
    Citation,
    Document,
    LLMRequest,
    LLMResponse,
    QueryRequest,
    RetrievedEvidence,
    ToolCall,
)
from meowrag.gateway.mock_provider import MockEmbeddingProvider, MockRerankerProvider
from meowrag.gateway.openai_compat import OpenAICompatibleConfig, OpenAICompatibleRAGEmbedding
from meowrag.harness.loop import AgenticRAGHarness
from meowrag.ingestion.chunking import chunk_markdown_document
from meowrag.ingestion.embedding_guard import VectorSpaceProvenanceGate
from meowrag.ingestion.enricher import (
    CompositeChunkEnricher,
    ContextualRetrievalEnricher,
    Q2PMultiVectorEnricher,
    SummaryIndexingEnricher,
)
from meowrag.ingestion.hierarchical_chunker import (
    chunk_parent_child,
    chunk_sentence_window,
    expand_retrieved_context,
)
from meowrag.ingestion.parsers.hybrid_parser import HybridDocumentParser
from meowrag.ingestion.semantic_chunker import (
    CoherenceSegmentMerger,
    SemanticChunker,
)
from meowrag.ingestion.tabular_ingestor import ingest_catalog_rows
from meowrag.ingestion.worker import IngestionJob, IngestionWorker, TenantIsolatedTaskQueue
from meowrag.retrieval.citation_gate import VerbatimCitationGate
from meowrag.retrieval.query_intelligence import FilterGroup, FilterPredicate
from meowrag.storage.adapters.graph_rag import LightweightGraphRAGRetriever
from meowrag.storage.adapters.page_index import PageIndexTreeRetriever
from meowrag.storage.memory_store import (
    InMemoryBlobSpillStore,
    InMemoryEventStore,
    InMemoryKnowledgeStore,
)
from meowrag.storage.postgres.store import build_pg_or_tsquery
from meowrag.storage.sqlite_store import SQLiteKnowledgeStore

# ---------------------------------------------------------------------------
# Phase 2A Tests: index_text consistency, PG OR tsquery, filter pushdown,
# asymmetric embedding, bilingual provenance, AST/LaTeX/overlap/cross-page
# ---------------------------------------------------------------------------


@pytest.mark.unit
async def test_phase2a_seeding_and_memory_lexical_use_index_text_and_filter_pushdown() -> None:
    store = InMemoryKnowledgeStore()
    seen_embed_inputs: list[str] = []
    base = MockEmbeddingProvider(dimension=32)

    class SpyEmbedder:
        model_id = base.model_id
        dimension = base.dimension

        async def embed(self, texts: list[str], *, role: Literal["document", "query"]) -> list[list[float]]:
            if role == "document":
                seen_embed_inputs.extend(texts)
            return await base.embed(texts, role=role)

    doc = Document(
        doc_id="doc_seed_idx",
        tenant_id=DEFAULT_TENANT_ID,
        title="售后退换货总则",
        content="## 运费承担\n质量问题由卖方全额承担往返运费。",
    )
    await seed_documents(doc_store=store, vector_index=store, embedding=SpyEmbedder(), documents=[doc])
    assert seen_embed_inputs and "[上下文路径:" in seen_embed_inputs[0]

    # Memory store lexical search should match tokens placed ONLY in index_text
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u1", acl_roles=frozenset({"public"}))
    await ingest_catalog_rows(
        ctx=ctx,
        doc_id="doc_cat_push",
        title="价格目录",
        rows=[
            {"sku": "SKU-A", "name": "网关A", "price": "199", "region": "cn"},
            {"sku": "SKU-B", "name": "网关B", "price": "999", "region": "us"},
        ],
        doc_store=store,
        vector_index=store,
        embedding=base,
        scalar_cols=("price", "region"),
    )
    flt = FilterGroup(
        logic="AND",
        predicates=[FilterPredicate(field="attr.price", op="lte", value=300)],
    )
    hits = await store.search_hybrid(ctx, "网关", None, top_k=5, metadata_filter=flt)
    assert len(hits) == 1
    assert "SKU-A" in hits[0].chunk.content


@pytest.mark.unit
async def test_phase2a_sqlite_filter_pushdown_and_full_authorized_dense_scan() -> None:
    store = SQLiteKnowledgeStore(":memory:", max_dense_scan=50, dense_scan_mode="full_authorized")
    embedder = MockEmbeddingProvider(dimension=32)
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u1", acl_roles=frozenset({"public"}))

    try:
        # Insert 60 docs (> max_dense_scan=50) where the OLDEST doc matches a pure semantic query
        now = datetime.now(UTC)
        old_doc = Document(
            doc_id="doc_oldest",
            tenant_id=DEFAULT_TENANT_ID,
            title="历史架构",
            content="超低功耗休眠协议核心指标",
            updated_at=now - timedelta(days=300),
            metadata={"attrs": {"tier": "gold", "price": 120}},
        )
        old_vec = (await embedder.embed(["超低功耗休眠协议核心指标"], role="document"))[0]
        old_chunk = Chunk(
            chunk_id="doc_oldest::c1",
            doc_id="doc_oldest",
            tenant_id=DEFAULT_TENANT_ID,
            title=old_doc.title,
            content=old_doc.content,
            index_text=old_doc.content,
            updated_at=old_doc.updated_at,
            embedding=old_vec,
            metadata={"attrs": {"tier": "gold", "price": 120}},
        )
        await store.upsert_document(old_doc, [old_chunk])

        for i in range(55):
            d = Document(
                doc_id=f"doc_recent_{i:02d}",
                tenant_id=DEFAULT_TENANT_ID,
                title=f"日常公告 {i}",
                content=f"普通办公通知编号 {i}",
                updated_at=now - timedelta(minutes=i),
            )
            v = (await embedder.embed([d.content], role="document"))[0]
            ch = Chunk(
                chunk_id=f"doc_recent_{i:02d}::c1",
                doc_id=d.doc_id,
                tenant_id=DEFAULT_TENANT_ID,
                title=d.title,
                content=d.content,
                index_text=d.content,
                updated_at=d.updated_at,
                embedding=v,
                metadata={"attrs": {"tier": "silver", "price": 800}},
            )
            await store.upsert_document(d, [ch])

        # Pure dense query (zero lexical overlap) + SQLite pushed-down attr filter
        flt = FilterGroup(
            logic="AND",
            predicates=[FilterPredicate(field="attr.price", op="lte", value=200)],
        )
        hits = await store.search_hybrid(ctx, "zzz_no_lexical_hit", old_vec, top_k=3, metadata_filter=flt)
        assert len(hits) == 1
        assert hits[0].chunk.doc_id == "doc_oldest"
    finally:
        store.close()


@pytest.mark.unit
def test_phase2a_pg_or_tsquery_avoids_and_starvation_and_injection() -> None:
    expr = build_pg_or_tsquery("请问一下 ERR-SYS-402 怎么排查？'; DROP TABLE chunks;--")
    assert " | " in expr
    assert "err_sys_402" in expr
    assert "'" not in expr
    assert ";" not in expr


@pytest.mark.unit
async def test_phase2a_asymmetric_embedding_prefixes_batching_and_bilingual_provenance() -> None:
    captured_batches: list[list[str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        inputs: list[str] = list(body["input"])
        captured_batches.append(inputs)
        data = [{"index": i, "embedding": [0.25, 0.25, 0.25, 0.25]} for i in range(len(inputs))]
        return httpx.Response(200, json={"data": data})

    cfg = OpenAICompatibleConfig(
        api_key="test-key",
        base_url="https://api.example.test/v1",
        embedding_model="bge-m3-test",
    )
    emb = OpenAICompatibleRAGEmbedding(
        cfg,
        dimension=4,
        query_instruction="Query: ",
        document_instruction="Doc: ",
        batch_size=2,
        max_input_chars=64,
        transport=httpx.MockTransport(_handler),
    )
    try:
        long_q = "third query " + ("x" * 100)
        vecs_q = await emb.embed(["hello world", "second query", long_q], role="query")
        vecs_d = await emb.embed(["doc body"], role="document")
        assert len(vecs_q) == 3
        assert len(vecs_d) == 1
        # Batching: 3 items with batch_size=2 -> 2 requests of sizes 2 and 1, then 1 doc request
        assert [len(b) for b in captured_batches] == [2, 1, 1]
        assert captured_batches[0][0].startswith("Query: ")
        assert len(captured_batches[1][0]) == 64  # truncated to max_input_chars
        assert captured_batches[2][0] == "Doc: doc body"
    finally:
        await emb.aclose()

    # Bilingual provenance gate catches query-role drift even when document-role vectors match
    base = MockEmbeddingProvider(dimension=32)
    gate = VectorSpaceProvenanceGate()
    baseline = await gate.capture_fingerprint(base)
    assert len(baseline.query_probe_vectors) == len(baseline.probe_vectors) == 8

    class DriftedQueryRoleEmbedder:
        model_id = base.model_id
        dimension = base.dimension

        async def embed(self, texts: list[str], *, role: Literal["document", "query"]) -> list[list[float]]:
            vecs = await base.embed(texts, role=role)
            if role == "query":
                return [[-x for x in v] for v in vecs]
            return vecs

    with pytest.raises(VectorSpaceProvenanceError):
        await gate.verify_compatible(DriftedQueryRoleEmbedder(), baseline)


@pytest.mark.unit
def test_phase2a_chunking_ast_python_latex_overlap_comma_and_cross_page() -> None:
    py_doc = Document(
        doc_id="doc_ast_latex",
        tenant_id=DEFAULT_TENANT_ID,
        title="算法与公式说明",
        content=(
            "## 1. Python 代码\n"
            "```python\n"
            "def alpha(first_value: int, second_value: int) -> int:\n"
            "    intermediate_sum = first_value + second_value + 100\n"
            "    normalized_result = intermediate_sum * 2\n"
            "    return normalized_result\n"
            "\n"
            "def beta(input_metric: int, scale_factor: int) -> int:\n"
            "    scaled_output = input_metric * scale_factor + 42\n"
            "    adjusted_value = scaled_output - 1\n"
            "    return adjusted_value\n"
            "```\n\n"
            "## 2. 数学公式\n"
            "$$\n"
            "\\mathcal{L}(\\theta) = \\sum_{i=1}^{N} (y_i - f_\\theta(x_i))^2\n"
            "$$\n\n"
            "## 3. 中文长段落\n"
            "<!-- page:1 -->\n"
            "第一段说明企业多租户架构的核心设计原则，包含严格的租户隔离机制，以及完整的审计追踪能力。\n\n"
            "<!-- page:2 -->\n"
            "第二段继续阐述在跨页文档场景下如何避免自然段被硬性截断，从而保持语义完整性。\n"
        ),
    )

    chunks = chunk_markdown_document(
        py_doc,
        max_tokens=65,
        overlap_tokens=12,
        split_on_page_boundary=False,
    )
    py_chunks = [c for c in chunks if "```python" in c.content]
    assert len(py_chunks) == 2
    assert "def alpha" in py_chunks[0].content and "def beta" not in py_chunks[0].content
    assert "def beta" in py_chunks[1].content and "def alpha" not in py_chunks[1].content

    latex_chunks = [c for c in chunks if "\\mathcal{L}" in c.content]
    assert len(latex_chunks) == 1
    assert latex_chunks[0].content.count("$$") == 2

    prose_chunks = [c for c in chunks if "第一段说明" in c.content or "第二段继续" in c.content]
    assert len(prose_chunks) >= 1
    # Either merged across page boundary with page_end=2 or overlapped cleanly
    if len(prose_chunks) == 1:
        assert prose_chunks[0].page_no == 1
        assert prose_chunks[0].metadata.get("page_end") == 2
    else:
        # Inter-chunk prose overlap applied
        assert any("审计追踪能力" in c.content for c in prose_chunks[1:])


# ---------------------------------------------------------------------------
# Phase 2B Tests: Parent-Child, Sentence-Window & Harness Auto-Expansion
# ---------------------------------------------------------------------------


@pytest.mark.unit
async def test_phase2b_parent_child_sentence_window_and_harness_expansion() -> None:
    long_contract = Document(
        doc_id="doc_contract",
        tenant_id=DEFAULT_TENANT_ID,
        title="服务合同条款",
        content=(
            "# 服务合同条款\n\n"
            "## 1. 违约赔偿与免责\n"
            "甲方须在收到正式书面验收单后三十个工作日内支付全部合同款项。"
            "若甲方逾期付款超过十五日，每日需按应付未付金额的万分之五支付违约金。"
            "因不可抗力（如地震、台风、政府管制）导致履约延迟的，双方均不承担违约责任。"
            "任何一方主张不可抗力免责，必须在事件发生后七十二小时内书面通知对方并提供官方证明文件。"
        ),
    )

    pc_chunks = chunk_parent_child(long_contract, parent_max_tokens=300, child_max_tokens=50, child_overlap_tokens=8)
    # Pick two child chunks belonging to the body parent (section "## 1. 违约赔偿与免责")
    body_children = [c for c in pc_chunks if c.parent_chunk_id == "doc_contract::p002"]
    assert len(body_children) >= 2
    assert all("parent_content" in c.metadata for c in body_children)

    # Folding two child hits of the same parent yields 1 deduplicated parent with highest score
    folded = expand_retrieved_context(
        [
            RetrievedEvidence(chunk=body_children[0], score=0.72, source_engine="hybrid"),
            RetrievedEvidence(chunk=body_children[1], score=0.91, source_engine="hybrid"),
        ]
    )
    assert len(folded) == 1
    assert folded[0].score == 0.91
    assert folded[0].chunk.chunk_id == "doc_contract::p002"
    assert "七十二小时内书面通知对方" in folded[0].chunk.content
    assert "万分之五支付违约金" in folded[0].chunk.content

    # Sentence-Window expands a single matched sentence to +-N contiguous verbatim sentences
    sw_chunks = chunk_sentence_window(long_contract, window_sentences=1)
    assert len(sw_chunks) >= 3
    expanded_sw = expand_retrieved_context([RetrievedEvidence(chunk=sw_chunks[1], score=0.88)])
    assert len(expanded_sw[0].chunk.content) > len(sw_chunks[1].content)
    assert sw_chunks[1].content in expanded_sw[0].chunk.content

    # End-to-end inside AgenticRAGHarness + VerbatimCitationGate
    store = InMemoryKnowledgeStore()
    queue = TenantIsolatedTaskQueue()
    embedder = MockEmbeddingProvider(dimension=32)
    worker = IngestionWorker(
        queue=queue,
        parser=HybridDocumentParser(),
        embedding=embedder,
        doc_store=store,
        vector_index=store,
        chunk_strategy="parent_child",
        chunk_max_tokens=300,
    )
    job = IngestionJob(
        tenant_id=DEFAULT_TENANT_ID,
        doc_id=long_contract.doc_id,
        title=long_contract.title,
        filename="contract.md",
        raw_bytes=long_contract.content.encode("utf-8"),
    )
    queue.enqueue(job)
    res = await worker.process_job(job.job_id)
    assert res is not None and res["action"] == "indexed"

    class MockParentCitationModel:
        model_id = "mock-pc"

        def __init__(self) -> None:
            self.turns = 0

        async def generate(self, request: LLMRequest) -> LLMResponse:
            self.turns += 1
            if self.turns == 1:
                return LLMResponse(
                    tool_calls=[ToolCall(call_id="tc1", name="kb_search", arguments={"query": "逾期付款违约金"})],
                    model_id=self.model_id,
                )
            tool_msg = next(m for m in reversed(request.messages) if m.role == "tool")
            items = json.loads(tool_msg.content)["items"]
            parent_item = items[0]
            return LLMResponse(
                content="逾期付款每日按万分之五支付违约金，不可抗力需在七十二小时内书面通知。",
                citations=[
                    Citation(
                        doc_id=parent_item["doc_id"],
                        chunk_id=parent_item["chunk_id"],
                        verbatim_quote="必须在事件发生后七十二小时内书面通知对方",
                    )
                ],
                model_id=self.model_id,
            )

    harness = AgenticRAGHarness(
        llm=MockParentCitationModel(),
        embedding=embedder,
        reranker=MockRerankerProvider(),
        doc_store=store,
        vector_index=store,
        spill_store=InMemoryBlobSpillStore(),
        event_store=InMemoryEventStore(),
    )
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u_pc", acl_roles=frozenset({"public"}))
    with bind_request_context(ctx):
        resp = await harness.run(QueryRequest(question="逾期付款怎么算违约金？", mode="deep"))
        assert resp.refused is False
        assert resp.citations and "::p" in resp.citations[0].chunk_id


# ---------------------------------------------------------------------------
# Phase 2C Tests: Contextual Retrieval (Prompt Cache), Summary Indexing,
# Q2P 1:N Multi-Vector, Worker Aux Sync & Graph/Tree Rebuild
# ---------------------------------------------------------------------------


@pytest.mark.unit
async def test_phase2c_enrichers_multivector_and_aux_index_sync() -> None:
    captured_cache_keys: list[str | None] = []

    class MockEnrichModel:
        model_id = "mock-cheap-enricher"

        async def generate(self, request: LLMRequest) -> LLMResponse:
            captured_cache_keys.append(request.prompt_cache_key)
            assert request.messages[0].pinned is True
            return LLMResponse(
                content="该切片出自《边缘网关手册》，描述 GW-03 网关的供电与节点上限规范。",
                model_id=self.model_id,
            )

    async def _fake_summary(_doc: Document, ch: Chunk) -> str:
        return f"摘要：GW-03 规范（{len(ch.content)}字）"

    async def _fake_q2p(_doc: Document, _ch: Chunk) -> list[str]:
        return ["GW-03 最多能挂载多少个节点？", "GW-03 支持哪些供电方式？"]

    enricher = CompositeChunkEnricher(
        [
            ContextualRetrievalEnricher(MockEnrichModel()),
            SummaryIndexingEnricher(summarizer=_fake_summary),
            Q2PMultiVectorEnricher(question_generator=_fake_q2p, max_questions=2),
        ]
    )

    store = InMemoryKnowledgeStore()
    queue = TenantIsolatedTaskQueue()
    embedder = MockEmbeddingProvider(dimension=32)
    tree = PageIndexTreeRetriever()
    graph = LightweightGraphRAGRetriever()

    worker = IngestionWorker(
        queue=queue,
        parser=HybridDocumentParser(),
        embedding=embedder,
        doc_store=store,
        vector_index=store,
        enricher=enricher,
        aux_indexers=[tree, graph],
    )

    doc_text = "## 1. GW-03 规格\n单台 GW-03 支持 PoE 或 DC 24V 供电，兼容 PROTO-2 总线，最多挂载 200 个节点。"
    job = IngestionJob(
        tenant_id=DEFAULT_TENANT_ID,
        doc_id="doc_gw03",
        title="边缘网关手册",
        filename="gw03.md",
        raw_bytes=doc_text.encode("utf-8"),
    )
    queue.enqueue(job)
    res = await worker.process_job(job.job_id)
    assert res is not None and res["action"] == "indexed"
    # 1 parent chunk + 2 Q2P multi-vector child chunks = 3 chunks
    assert res["chunks"] == 3
    assert captured_cache_keys and all(k and k.startswith("ctx_ret:doc_gw03:") for k in captured_cache_keys)

    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u_c", acl_roles=frozenset({"public"}))
    stored = await store.get_document_chunks(ctx, "doc_gw03")
    parent_ch = next(c for c in stored if c.parent_chunk_id is None)
    q2p_children = [c for c in stored if c.parent_chunk_id == parent_ch.chunk_id]
    assert len(q2p_children) == 2
    assert "[摘要:" in parent_ch.index_text
    assert "[文档语境:" not in parent_ch.content  # Verbatim content stays untouched!
    assert q2p_children[0].index_text == "GW-03 最多能挂载多少个节点？"

    # Multi-vector hit folds back to parent_ch and passes VerbatimCitationGate
    folded = expand_retrieved_context([RetrievedEvidence(chunk=q2p_children[0], score=0.95)])
    assert folded[0].chunk.chunk_id == parent_ch.chunk_id
    gate = VerbatimCitationGate()
    verified = gate.verify(
        answer="GW-03 最多挂载 200 个节点。",
        citations=[
            Citation(doc_id="doc_gw03", chunk_id=parent_ch.chunk_id, verbatim_quote="最多挂载 200 个节点")
        ],
        evidence_pool={folded[0].chunk.chunk_id: folded[0]},
    )
    assert len(verified) == 1

    # Aux indexers were auto-synced by worker AND can rebuild cleanly from store after restart
    assert len(await tree.retrieve(ctx, "GW-03 供电")) >= 1
    assert len(await graph.retrieve(ctx, "GW-03")) >= 1

    fresh_tree = PageIndexTreeRetriever()
    fresh_graph = LightweightGraphRAGRetriever()
    assert await fresh_tree.rebuild_from_store(store, ctx) == 1
    assert await fresh_graph.rebuild_from_store(store, ctx) == 1
    assert len(await fresh_tree.retrieve(ctx, "GW-03 供电")) >= 1


@pytest.mark.unit
async def test_phase2c_graph_rag_cross_role_community_buckets_preserve_acl() -> None:
    graph = LightweightGraphRAGRetriever()
    ctx_admin = RequestContext(
        tenant_id=DEFAULT_TENANT_ID, user_id="admin", acl_roles=frozenset({"public", "finance", "hr"})
    )
    d1 = Document(
        doc_id="doc_fin",
        tenant_id=DEFAULT_TENANT_ID,
        title="财务规范",
        content="ITEM-100 财务底价与毛利审批规范。",
        acl_roles=frozenset({"finance"}),
    )
    d2 = Document(
        doc_id="doc_hr",
        tenant_id=DEFAULT_TENANT_ID,
        title="人事规范",
        content="ITEM-100 研发团队绩效考核规范。",
        acl_roles=frozenset({"hr"}),
    )
    await graph.index_document(ctx_admin, d1, chunk_markdown_document(d1))
    await graph.index_document(ctx_admin, d2, chunk_markdown_document(d2))

    ctx_fin = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u_fin", acl_roles=frozenset({"finance"}))
    fin_comms = await graph.global_search(ctx_fin, "ITEM-100 规范")
    assert len(fin_comms) >= 1
    assert all("财务底价" in c.summary and "绩效考核" not in c.summary for c in fin_comms)


# ---------------------------------------------------------------------------
# Phase 2D Tests: Semantic Chunker (Valley Split) & Coherence/NSP Merger
# ---------------------------------------------------------------------------


@pytest.mark.unit
async def test_phase2d_semantic_chunker_splits_at_topic_valley_and_coherence_merger_merges() -> None:
    class TopicClusterEmbedder:
        model_id = "mock-topic-embed"
        dimension = 3

        async def embed(self, texts: list[str], *, role: Literal["document", "query"]) -> list[list[float]]:
            del role
            vecs: list[list[float]] = []
            for t in texts:
                if "咖啡" in t or "烘焙" in t:
                    vecs.append([1.0, 0.0, 0.0])
                elif "数据库" in t or "索引" in t:
                    vecs.append([0.0, 1.0, 0.0])
                else:
                    vecs.append([0.0, 0.0, 1.0])
            return vecs

    transcript = Document(
        doc_id="doc_interview",
        tenant_id=DEFAULT_TENANT_ID,
        title="访谈逐字稿",
        content=(
            "我们今天先聊精品咖啡豆的产地与风味差异。"
            "浅度烘焙的咖啡通常带有明亮的柑橘与花香调性。"
            "接下来切换到后端数据库架构话题。"
            "在高并发场景下合理的数据库索引能显著降低查询延迟。"
        ),
    )
    sem = SemanticChunker(TopicClusterEmbedder(), min_tokens=16, max_tokens=200, breakpoint_percentile=35.0)
    sem_chunks = await sem.chunk_document(transcript)
    assert len(sem_chunks) == 2
    assert "咖啡" in sem_chunks[0].content and "数据库" not in sem_chunks[0].content
    assert "数据库" in sem_chunks[1].content and "咖啡" not in sem_chunks[1].content
    # Every semantic chunk must remain a verbatim substring of the original transcript
    assert all(c.content in transcript.content for c in sem_chunks)

    # CoherenceSegmentMerger merges short high-coherence fragments, skips low-coherence or code blocks
    class FixedScorer:
        async def score_coherence(self, seg_a: str, seg_b: str) -> float:
            return 0.9 if ("咖啡" in seg_a and "烘焙" in seg_b) else 0.1

    merger = CoherenceSegmentMerger(FixedScorer(), min_tokens=40, max_tokens=200, coherence_threshold=0.65)
    frags = [
        Chunk(chunk_id="d::1", doc_id="d", tenant_id=DEFAULT_TENANT_ID, section_path="S", content="精品咖啡产地介绍。"),
        Chunk(chunk_id="d::2", doc_id="d", tenant_id=DEFAULT_TENANT_ID, section_path="S", content="浅度烘焙凸显花香。"),
        Chunk(chunk_id="d::3", doc_id="d", tenant_id=DEFAULT_TENANT_ID, section_path="S", content="完全无关的数据库段落。"),
    ]
    merged = await merger.merge_chunks(frags)
    assert len(merged) == 2
    assert "精品咖啡" in merged[0].content and "浅度烘焙" in merged[0].content
    assert merged[0].metadata.get("nsp_merged") is True
    assert "数据库段落" in merged[1].content
