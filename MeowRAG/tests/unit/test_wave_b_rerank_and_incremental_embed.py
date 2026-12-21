"""Wave B (B-03) Tests: Rerank Timeout/Circuit-Breaker RRF Fallback & Chunk-Level Incremental Embedding."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Literal

import pytest

from meowrag.domain.models import Chunk, RetrievedEvidence
from meowrag.gateway.mock_provider import MockEmbeddingProvider
from meowrag.ingestion.parsers import build_document_parser_from_env
from meowrag.ingestion.worker import IngestionJob, IngestionWorker, TenantIsolatedTaskQueue
from meowrag.retrieval.rerank import SixStepRerankPipeline
from meowrag.storage.memory_store import InMemoryKnowledgeStore


class _FailingReranker:
    model_id = "failing-reranker"

    def __init__(self, *, mode: Literal["error", "timeout"] = "error") -> None:
        self.mode = mode
        self.calls = 0

    async def rerank(
        self,
        query: str,
        items: list[RetrievedEvidence],
        *,
        top_k: int,
    ) -> list[RetrievedEvidence]:
        del query, items, top_k
        self.calls += 1
        if self.mode == "timeout":
            await asyncio.sleep(0.5)
            return []
        raise RuntimeError("Upstream reranker 503 unavailable")


def _make_evidence(cid: str, content: str, score: float, pre_boost: float | None = None) -> RetrievedEvidence:
    meta: dict[str, object] = {}
    if pre_boost is not None:
        meta["pre_boost_score"] = pre_boost
    return RetrievedEvidence(
        chunk=Chunk(
            chunk_id=cid,
            doc_id="doc_1",
            tenant_id="tenant_a",
            section_path="Section 1",
            content=content,
            index_text=content,
            updated_at=datetime.now(UTC),
            metadata=meta,
        ),
        score=score,
        source_engine="hybrid",
    )


@pytest.mark.unit
@pytest.mark.asyncio
async def test_b03_rerank_timeout_and_circuit_breaker_fall_back_to_rrf_with_score_floor() -> None:
    """B-03: Reranker timeout/error degrades cleanly to RRF scores, trips circuit breaker, and keeps pre_boost_score floor."""
    slow = _FailingReranker(mode="timeout")
    pipe = SixStepRerankPipeline(
        slow,
        score_floor=0.25,
        rerank_timeout_seconds=0.05,
        circuit_failure_threshold=2,
        circuit_recovery_seconds=30.0,
    )
    ev_good = _make_evidence("c1", "Enterprise API timeout retry policy details.", 0.9, pre_boost=0.8)
    ev_low_preboost = _make_evidence("c2", "Unrelated noisy footer text.", 0.85, pre_boost=0.05)

    # Call 1: timeout triggers fallback -> ev_good survives tagged degraded, ev_low_preboost dropped by pre_boost_score floor!
    out1 = await pipe.execute("API timeout policy", [(1.0, [ev_good, ev_low_preboost])], top_k=4)
    assert pipe.last_degraded is True
    assert pipe.last_degraded_reason == "rerank_fallback:TimeoutError"
    assert [e.chunk.chunk_id for e in out1] == ["c1"]
    assert out1[0].chunk.metadata["rerank_degraded"] is True
    assert slow.calls == 1
    assert pipe.circuit_open is False

    # Call 2: second failure trips circuit breaker
    out2 = await pipe.execute("API timeout policy", [(1.0, [ev_good])], top_k=4)
    assert len(out2) == 1
    assert slow.calls == 2
    assert pipe.circuit_open is True

    # Call 3: circuit open skips upstream reranker completely!
    out3 = await pipe.execute("API timeout policy", [(1.0, [ev_good])], top_k=4)
    assert len(out3) == 1
    assert slow.calls == 2  # NOT called while circuit open
    assert pipe.last_degraded_reason == "rerank_circuit_open"


class _CountingEmbeddingProvider(MockEmbeddingProvider):
    def __init__(self) -> None:
        super().__init__()
        self.embedded_batches: list[list[str]] = []

    async def embed(
        self,
        texts: list[str],
        *,
        role: Literal["document", "query"],
    ) -> list[list[float]]:
        self.embedded_batches.append(list(texts))
        return await super().embed(texts, role=role)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_b03_chunk_level_incremental_embedding_reuses_unchanged_chunks() -> None:
    """B-03: Updating 1 section of a multi-section doc re-embeds ONLY the modified chunk and reuses cached vectors."""
    store = InMemoryKnowledgeStore()
    queue = TenantIsolatedTaskQueue()
    emb = _CountingEmbeddingProvider()
    worker = IngestionWorker(
        queue=queue,
        parser=build_document_parser_from_env(),
        embedding=emb,
        doc_store=store,
        vector_index=store,
    )

    v1_md = (
        b"# Service Runbook\n\n"
        b"## Section Alpha\n"
        b"Alpha section explains immutable architecture invariants and authentication boundaries.\n\n"
        b"## Section Beta\n"
        b"Beta section explains deployment rolling update windows and readiness probes.\n\n"
        b"## Section Gamma\n"
        b"Gamma section explains backup verification schedule version one.\n"
    )

    job1 = IngestionJob(
        tenant_id="tenant_a",
        doc_id="doc_runbook",
        title="Service Runbook",
        filename="runbook.md",
        raw_bytes=v1_md,
    )
    queue.enqueue(job1)
    r1 = await worker.process_one()
    assert r1 is not None and r1["action"] == "indexed"
    assert r1["chunks"] >= 3
    assert r1["reused_chunk_embeddings"] == 0
    assert r1["embedded_chunks"] == r1["chunks"]
    total_v1_chunks = r1["chunks"]

    # Edit ONLY Section Gamma; Alpha & Beta remain byte-identical
    v2_md = v1_md.replace(b"version one.", b"version two with automated checksum validation.")
    job2 = IngestionJob(
        tenant_id="tenant_a",
        doc_id="doc_runbook",
        title="Service Runbook",
        filename="runbook.md",
        raw_bytes=v2_md,
    )
    queue.enqueue(job2)
    r2 = await worker.process_one()
    assert r2 is not None and r2["action"] == "indexed"
    assert r2["chunks"] == total_v1_chunks
    assert r2["reused_chunk_embeddings"] == total_v1_chunks - 1
    assert r2["embedded_chunks"] == 1
    assert len(emb.embedded_batches[-1]) == 1
    assert "checksum validation" in emb.embedded_batches[-1][0]
