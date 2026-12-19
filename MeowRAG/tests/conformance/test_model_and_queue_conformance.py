"""Conformance Suites 3 & 4: Model/Embedding/Reranker & Fair Ingestion Queue/Worker Contracts."""

from __future__ import annotations

import pytest

from meowrag.domain.context import RequestContext
from meowrag.domain.protocols import (
    DocumentParserProtocol,
    EmbeddingProvider,
    ModelProvider,
    RerankerProvider,
)
from meowrag.gateway.mock_provider import (
    MockEmbeddingProvider,
    MockLLMProvider,
    MockRerankerProvider,
)
from meowrag.ingestion.parsers.hybrid_parser import HybridDocumentParser
from meowrag.ingestion.worker import IngestionJob, IngestionWorker, TenantIsolatedTaskQueue
from meowrag.storage.memory_store import InMemoryKnowledgeStore


@pytest.mark.conformance
async def test_model_embedding_reranker_and_parser_protocols() -> None:
    llm = MockLLMProvider()
    emb = MockEmbeddingProvider()
    rerank = MockRerankerProvider()
    parser = HybridDocumentParser()

    assert isinstance(llm, ModelProvider)
    assert isinstance(emb, EmbeddingProvider)
    assert isinstance(rerank, RerankerProvider)
    assert isinstance(parser, DocumentParserProtocol)

    doc_vecs = await emb.embed(["LED 核心计算模块 36W"], role="document")
    qry_vecs = await emb.embed(["LED 核心计算模块 36W"], role="query")
    assert len(doc_vecs[0]) == emb.dimension == len(qry_vecs[0])
    assert emb.role_history == ["document", "query"]


@pytest.mark.conformance
async def test_tenant_fair_queue_fencing_incremental_skip_and_dlq() -> None:
    queue = TenantIsolatedTaskQueue()

    # Tenant A floods 3 jobs, Tenant B submits 1 job -> WFQ round-robin MUST NOT starve Tenant B!
    for i in range(3):
        queue.enqueue(
            IngestionJob(
                tenant_id="tenant_a",
                doc_id=f"doc_a_{i}",
                title=f"A-{i}",
                filename=f"a_{i}.md",
                raw_bytes=f"# A-{i}\n内容 {i}".encode(),
            )
        )
    queue.enqueue(
        IngestionJob(
            tenant_id="tenant_b",
            doc_id="doc_b_0",
            title="B-0",
            filename="b_0.md",
            raw_bytes="# B-0\n独立租户内容".encode(),
        )
    )

    first = queue.lease_next()
    second = queue.lease_next()
    assert first is not None and second is not None
    assert first.tenant_id == "tenant_a"
    assert second.tenant_id == "tenant_b"  # Fairly interleaved on 2nd dequeue!
    assert second.fencing_token > first.fencing_token
    queue.ack(first.job_id)
    queue.ack(second.job_id)

    # Incremental SHA-256 skip + DLQ test via IngestionWorker
    fresh_q = TenantIsolatedTaskQueue()
    store = InMemoryKnowledgeStore()
    worker = IngestionWorker(
        queue=fresh_q,
        parser=HybridDocumentParser(),
        embedding=MockEmbeddingProvider(),
        doc_store=store,
        vector_index=store,
    )

    payload = "# 租户服务更新\n支持标准协议与异步回调。".encode()
    fresh_q.enqueue(
        IngestionJob(
            tenant_id="tenant_default",
            doc_id="doc_gw_new",
            title="租户服务更新",
            filename="gw.md",
            raw_bytes=payload,
        )
    )
    res1 = await worker.process_one()
    assert res1 is not None and res1["action"] == "indexed" and res1["version"] == 1

    # Re-enqueue identical bytes -> MUST skip without incrementing version
    fresh_q.enqueue(
        IngestionJob(
            tenant_id="tenant_default",
            doc_id="doc_gw_new",
            title="租户服务更新",
            filename="gw.md",
            raw_bytes=payload,
        )
    )
    res2 = await worker.process_one()
    assert res2 is not None and res2["action"] == "skipped_unchanged"
    ctx = RequestContext(tenant_id="tenant_default", user_id="u1")
    stored = await store.get_document(ctx, "doc_gw_new")
    assert stored is not None and stored.version == 1

    # Empty corrupted document fails 2 retries and lands cleanly in DLQ
    fresh_q.enqueue(
        IngestionJob(
            tenant_id="tenant_default",
            doc_id="doc_empty_bad",
            title="Empty",
            filename="empty.txt",
            raw_bytes=b"   ",
            max_attempts=2,
        )
    )
    r_fail1 = await worker.process_one()
    r_fail2 = await worker.process_one()
    assert r_fail1 is not None and r_fail1["action"] == "requeued"
    assert r_fail2 is not None and r_fail2["action"] == "dlq"
    assert len(fresh_q.dlq) == 1 and fresh_q.dlq[0].doc_id == "doc_empty_bad"
