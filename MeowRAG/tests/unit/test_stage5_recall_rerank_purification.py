"""Stage 5 (Phase 5A–5D) Offline Unit Tests: Hybrid Recall, Reranking & Post-Retrieval Purification."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Literal

import httpx
import pytest
from meowcore.adapters import OpenAICompatibleConfig

from meowrag.config import RAGSettings
from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Citation, Document, RetrievedEvidence
from meowrag.gateway.mock_provider import MockRerankerProvider
from meowrag.gateway.openai_compat import HttpRAGReranker
from meowrag.ingestion.chunking import chunk_markdown_document
from meowrag.retrieval.advanced_scoring import (
    ColBERTLateInteractionReranker,
    LearnedSparseRetriever,
    colbert_maxsim_score,
    sparse_dot_product,
)
from meowrag.retrieval.citation_gate import VerbatimCitationGate
from meowrag.retrieval.post_retrieval import (
    compress_evidence_context,
    deduplicate_candidates,
    extract_relevant_segments,
    mmr_select_hybrid,
)
from meowrag.retrieval.query_intelligence import (
    ChunkHandleRegistry,
    FilterGroup,
    FilterPredicate,
)
from meowrag.retrieval.rerank import (
    SixStepRerankPipeline,
    apply_recency_decay,
    long_context_reorder,
)


def _ev(
    cid: str,
    content: str,
    *,
    doc_id: str = "doc_1",
    score: float = 0.85,
    start_line: int = 1,
    end_line: int = 5,
    updated_at: datetime | None = None,
    embedding: list[float] | None = None,
    index_text: str = "",
    metadata: dict[str, object] | None = None,
) -> RetrievedEvidence:
    return RetrievedEvidence(
        chunk=Chunk(
            chunk_id=cid,
            doc_id=doc_id,
            tenant_id="t1",
            title=f"Title {doc_id}",
            section_path="Sec 1",
            content=content,
            index_text=index_text,
            start_line=start_line,
            end_line=end_line,
            updated_at=updated_at or datetime.now(UTC),
            embedding=embedding,
            metadata=dict(metadata or {}),
        ),
        score=score,
        source_engine="hybrid",
    )


@pytest.mark.unit
@pytest.mark.asyncio
async def test_phase5a_degraded_floor_http_reranker_sigmoid_recency_and_negation() -> None:
    """Phase 5A: Degraded raw-signal floor, HttpRAGReranker full-body + sigmoid, UTC-safe recency & Mock negation."""
    # 1. Degraded reranker fallback MUST check raw_dense_cosine / raw_lexical_score against score_floor
    class _BrokenReranker:
        model_id = "broken"

        async def rerank(
            self, query: str, items: list[RetrievedEvidence], *, top_k: int
        ) -> list[RetrievedEvidence]:
            del query, items, top_k
            raise RuntimeError("503 down")

    pipe = SixStepRerankPipeline(_BrokenReranker(), score_floor=0.30, enable_long_context_reorder=False)
    ev_noise = _ev(
        "c_noise",
        "completely irrelevant text",
        score=0.95,
        metadata={"raw_dense_cosine": 0.08, "raw_lexical_score": 0.05},
    )
    ev_good = _ev(
        "c_good",
        "relevant SLA documentation",
        score=0.80,
        metadata={"raw_dense_cosine": 0.72, "raw_lexical_score": 0.40},
    )
    res, degraded, _reason = await pipe.execute_with_status("SLA", [(1.0, [ev_noise, ev_good])], top_k=5)
    assert degraded is True
    assert [e.chunk.chunk_id for e in res] == ["c_good"]

    # 2. HttpRAGReranker sends full content (NOT just short index_text) & applies Sigmoid to raw logits!
    captured_docs: list[str] = []

    def _rerank_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_docs.extend(body.get("documents", []))
        # Unbounded BGE-style logits (negative and > 1)
        return httpx.Response(
            200,
            json={
                "results": [
                    {"index": 0, "relevance_score": 4.2},
                    {"index": 1, "relevance_score": -3.5},
                ]
            },
        )

    cfg = OpenAICompatibleConfig(
        api_key="test",
        base_url="https://api.example.test/v1",
        rerank_base_url="https://rerank.example.test/v1",
        rerank_model="BAAI/bge-reranker-v2-m3",
    )
    http_reranker = HttpRAGReranker(cfg, transport=httpx.MockTransport(_rerank_handler))
    faq_ev = _ev(
        "faq_1",
        "Q: 质保多久？\nA: 企业版硬件提供 5 年免费上门质保服务。",
        index_text="质保多久？",
    )
    other_ev = _ev("faq_2", "完全无关的办公地址说明。", index_text="地址")
    ranked = await http_reranker.rerank("企业版硬件质保几年？", [faq_ev, other_ev], top_k=2)
    await http_reranker.aclose()
    assert "5 年免费上门质保服务" in captured_docs[0]
    assert 0.9 < ranked[0].score < 1.0
    assert 0.0 < ranked[1].score < 0.05

    # 3. apply_recency_decay handles naive datetimes safely & respects `recency_exempt`
    now = datetime(2026, 6, 1, tzinfo=UTC)
    old_naive = datetime(2020, 1, 1)  # naive datetime!
    ev_exempt = _ev("c_law", "民法典核心条款", score=0.90, updated_at=old_naive, metadata={"recency_exempt": True})
    ev_stale = _ev("c_old", "旧版临时通知", score=0.90, updated_at=old_naive)
    decayed = apply_recency_decay([ev_exempt, ev_stale], half_life_days=365.0, now=now)
    assert decayed[0].chunk.chunk_id == "c_law" and decayed[0].score == 0.90
    assert decayed[1].score < 0.75

    # 4. MockRerankerProvider polarity awareness on negation queries ("为什么不能晚上喝咖啡")
    mock_rr = MockRerankerProvider()
    ev_pro = _ev("c_pro", "晚上喝咖啡的好处和优点：可以提神醒脑，非常推荐。", score=0.85)
    ev_warn = _ev("c_warn", "为什么晚上不能喝咖啡：咖啡因会抑制褪黑素分泌导致失眠风险。", score=0.80)
    neg_ranked = await mock_rr.rerank("为什么不能晚上喝咖啡？", [ev_pro, ev_warn], top_k=2)
    assert neg_ranked[0].chunk.chunk_id == "c_warn"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_phase5b_pre_dedup_vector_mmr_rse_stitching_and_citation_safe_compression() -> None:
    """Phase 5B: Full 6-step post-retrieval order — pre-dedup, vector MMR+per-doc cap, RSE & verbatim compression."""
    # 1. Step ① Pre-Rerank Deduplication trims duplicate chunks BEFORE Cross-Encoder
    c_a1 = _ev("c1", "Enterprise SLA guarantees 99.95% uptime across regions.", doc_id="d1", score=0.95)
    c_a2 = _ev("c2", "Enterprise SLA guarantees 99.95% uptime across regions.", doc_id="d2", score=0.90)
    c_a_diff_num = _ev("c_num", "Enterprise SLA guarantees 99.99% uptime across regions.", doc_id="d4", score=0.88)
    c_b = _ev("c3", "Disaster recovery RPO is strictly under 5 minutes.", doc_id="d3", score=0.85)
    deduped = deduplicate_candidates([c_a1, c_a2, c_a_diff_num, c_b], similarity_threshold=0.92)
    # Exact duplicate c2 is collapsed, while c_num (99.99% vs 99.95%) is PROTECTED by numeric-fact guard!
    assert [e.chunk.chunk_id for e in deduped] == ["c1", "c_num", "c3"]

    # 2. Step ④A Hybrid Semantic/Lexical MMR uses embedding cosine + enforces max_chunks_per_doc
    v_same = [1.0, 0.0, 0.0, 0.0]
    v_diff = [0.0, 1.0, 0.0, 0.0]
    m1 = _ev("m1", "alpha beta gamma", doc_id="d_same", score=0.95, embedding=v_same)
    m2 = _ev("m2", "paraphrased totally different words", doc_id="d_same", score=0.93, embedding=v_same)
    m3 = _ev("m3", "distinct orthogonal topic", doc_id="d_other", score=0.88, embedding=v_diff)
    mmr_out = mmr_select_hybrid([m1, m2, m3], top_k=2, lambda_mult=0.6, max_chunks_per_doc=1)
    assert [e.chunk.chunk_id for e in mmr_out] == ["m1", "m3"]

    # 3. Step ④B RSE (Relevant Segment Extraction) stitches contiguous high-density chunks from long doc
    s1 = _ev("d1::c1", "第1条 合同标的与交付周期为 30 个工作日。", doc_id="contract_1", score=0.88, start_line=1, end_line=4)
    s2 = _ev("d1::c2", "第2条 逾期交付违约金按每日万分之五计算。", doc_id="contract_1", score=0.91, start_line=5, end_line=9)
    s3 = _ev("d1::c3", "第3条 不可抗力情形需在 48 小时内书面通知。", doc_id="contract_1", score=0.78, start_line=10, end_line=14)
    s_far = _ev("d1::c9", "附录：联系地址与邮编。", doc_id="contract_1", score=0.45, start_line=80, end_line=85)
    rse_out = extract_relevant_segments([s1, s2, s3, s_far], top_k=2, max_gap_lines=4)
    assert rse_out[0].chunk.metadata.get("rse_stitched") is True
    assert rse_out[0].chunk.start_line == 1 and rse_out[0].chunk.end_line == 14
    assert "30 个工作日" in rse_out[0].chunk.content
    assert "每日万分之五" in rse_out[0].chunk.content
    assert "48 小时内书面通知" in rse_out[0].chunk.content

    # 4. Step ⑤ Citation-Safe Extractive Contextual Compression preserves VerbatimCitationGate 100%!
    long_chunk = _ev(
        "long_1",
        (
            "背景介绍：本公司成立于 2010 年，总部位于上海。\n"
            "园区共有三栋办公楼及员工餐厅。\n"
            "核心规则：SKU-KB-003 故障码 ERR-NET-504 需在 15 分钟内切换至备用网关节点。\n"
            "企业年度团建通常安排在秋季举行。\n"
            "补充说明：切换后必须核对 BGP 路由收敛日志并回报值班群。\n"
            "访客停车需提前在前台登记车牌号码。"
        ),
        doc_id="ops_manual",
        score=0.92,
    )
    comp_out = compress_evidence_context(
        "SKU-KB-003 ERR-NET-504 怎么处理？",
        [long_chunk],
        trigger_tokens=10,
        target_ratio=0.4,
        min_sentences_per_chunk=2,
    )
    compressed_text = str(comp_out[0].chunk.metadata["compressed_content"])
    assert "ERR-NET-504" in compressed_text
    assert len(compressed_text) < len(long_chunk.chunk.content)

    # ChunkHandleRegistry renders compressed view while full chunk stays intact in evidence_pool
    reg = ChunkHandleRegistry(preview_chars=2000)
    rendered = reg.format_search_item(comp_out[0])
    assert rendered["context_compressed"] is True
    assert rendered["content"] == compressed_text
    assert rendered["full_chars"] == len(long_chunk.chunk.content)

    # VerbatimCitationGate verifies a quote copied from compressed_content against original chunk.content!
    gate = VerbatimCitationGate()
    verified = gate.verify(
        answer="请尽快切换备用网关。",
        citations=[
            Citation(
                doc_id="ops_manual",
                chunk_id="long_1",
                verbatim_quote="SKU-KB-003 故障码 ERR-NET-504 需在 15 分钟内切换至备用网关节点。",
            )
        ],
        evidence_pool={"long_1": comp_out[0]},
    )
    assert len(verified) == 1

    # End-to-end SixStepRerankPipeline with RSE + Compression + LongContextReorder
    seen_by_reranker: list[int] = []

    class _CountingReranker(MockRerankerProvider):
        async def rerank(
            self, query: str, items: list[RetrievedEvidence], *, top_k: int
        ) -> list[RetrievedEvidence]:
            seen_by_reranker.append(len(items))
            return await super().rerank(query, items, top_k=top_k)

    full_pipe = SixStepRerankPipeline(
        _CountingReranker(),
        rerank_candidate_pool=15,
        enable_pre_rerank_dedup=True,
        refinement_mode="rse",
        enable_contextual_compression=True,
        compression_trigger_tokens=10,
        score_floor=0.05,
        enable_long_context_reorder=True,
    )
    dup_s1 = s1.model_copy(update={"chunk": s1.chunk.model_copy(update={"chunk_id": "d1::c1_dup"})})
    final_items = await full_pipe.execute(
        "合同交付周期与违约金",
        [(1.0, [s1, dup_s1, s2, s3, long_chunk])],
        top_k=3,
    )
    # Pre-rerank dedup collapsed `dup_s1` before hitting Cross-Encoder (4 instead of 5)!
    assert seen_by_reranker == [4]
    assert len(final_items) >= 1
    # Verify LongContextReorder helper invariant
    assert [e.chunk.chunk_id for e in long_context_reorder([s1, s2, s3, s_far])] == [
        "d1::c1",
        "d1::c3",
        "d1::c9",
        "d1::c2",
    ]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_phase5c_splade_learned_sparse_and_colbert_maxsim_reranker() -> None:
    """Phase 5C: SPLADE LearnedSparseRetriever (with Pre-Filtering) & ColBERT MaxSim late-interaction reranker."""
    # 1. SPLADE / BGE-M3 learned sparse channel with tenant/ACL/category/metadata Pre-Filtering
    class _MockSparseEncoder:
        model_id = "mock-splade-bge-m3"

        async def encode_sparse(
            self, texts: list[str], *, role: Literal["document", "query"]
        ) -> list[dict[str, float]]:
            del role
            out: list[dict[str, float]] = []
            for txt in texts:
                weights: dict[str, float] = {}
                low = txt.lower()
                if "sku-kb-003" in low:
                    weights["sku-kb-003"] = 3.2
                if "退货" in low or "refund" in low:
                    weights["refund"] = 2.0
                    weights["policy"] = 1.1
                if "机密" in low:
                    weights["sku-kb-003"] = 5.0
                out.append(weights)
            return out

    assert sparse_dot_product({"a": 2.0, "b": 1.0}, {"a": 3.0, "c": 4.0}) == pytest.approx(6.0)

    sparse_ret = LearnedSparseRetriever(_MockSparseEncoder())
    ctx_admin = RequestContext(tenant_id="t1", user_id="adm", acl_roles=frozenset({"admin"}))
    ctx_pub = RequestContext(tenant_id="t1", user_id="u1", acl_roles=frozenset({"public"}))

    doc_pub = Document(
        doc_id="doc_pub",
        tenant_id="t1",
        title="SKU-KB-003 退货政策",
        category="support",
        content="# 政策\nSKU-KB-003 支持 7 天退货。",
        acl_roles=frozenset({"public"}),
    )
    doc_sec = Document(
        doc_id="doc_sec",
        tenant_id="t1",
        title="SKU-KB-003 机密成本",
        category="finance",
        content="# 机密\nSKU-KB-003 机密采购成本价。",
        acl_roles=frozenset({"finance"}),
    )
    await sparse_ret.index_document(ctx_admin, doc_pub, chunk_markdown_document(doc_pub))
    await sparse_ret.index_document(ctx_admin, doc_sec, chunk_markdown_document(doc_sec))

    pub_hits = await sparse_ret.retrieve(
        ctx_pub,
        "SKU-KB-003 退货",
        top_k=5,
        category="support",
        metadata_filter=FilterGroup(predicates=[FilterPredicate(field="doc_id", op="eq", value="doc_pub")]),
    )
    assert [h.chunk.doc_id for h in pub_hits] == ["doc_pub"]
    assert pub_hits[0].chunk.metadata["raw_sparse_score"] > 0

    # 2. ColBERT Token-Level MaxSim Late-Interaction Reranker
    assert colbert_maxsim_score([[1.0, 0.0], [0.0, 1.0]], [[1.0, 0.0], [0.0, 1.0]]) == 1.0
    assert colbert_maxsim_score([[1.0, 0.0], [0.0, 1.0]], [[1.0, 0.0], [1.0, 0.0]]) == pytest.approx(0.5)

    class _MockTokenEncoder:
        model_id = "mock-colbert-v2"

        async def encode_tokens(
            self, texts: list[str], *, role: Literal["document", "query"]
        ) -> list[list[list[float]]]:
            del role
            batches: list[list[list[float]]] = []
            for txt in texts:
                toks: list[list[float]] = []
                if "hnsw" in txt.lower():
                    toks.append([1.0, 0.0, 0.0])
                if "pgvector" in txt.lower():
                    toks.append([0.0, 1.0, 0.0])
                if not toks:
                    toks.append([0.0, 0.0, 1.0])
                batches.append(toks)
            return batches

    colbert_rr = ColBERTLateInteractionReranker(_MockTokenEncoder())
    ev_partial = _ev("c_part", "HNSW index basics", score=0.90)
    ev_both = _ev("c_both", "HNSW tuning for pgvector 16", score=0.60)
    ev_miss = _ev("c_miss", "unrelated HR guidelines", score=0.95)
    cb_out = await colbert_rr.rerank("HNSW pgvector", [ev_partial, ev_both, ev_miss], top_k=3)
    assert [e.chunk.chunk_id for e in cb_out] == ["c_both", "c_part", "c_miss"]
    assert cb_out[0].score == 1.0
    assert cb_out[1].score == pytest.approx(0.5)

    # 3. Stage 5 RAGSettings load cleanly
    settings = RAGSettings(
        rerank_candidate_pool=20,
        post_retrieval_refinement="rse",
        enable_pre_rerank_dedup=True,
        enable_contextual_compression=True,
        compression_trigger_tokens=8000,
        max_chunks_per_doc=2,
    )
    assert settings.rerank_candidate_pool == 20
    assert settings.post_retrieval_refinement == "rse"
    assert settings.max_chunks_per_doc == 2
