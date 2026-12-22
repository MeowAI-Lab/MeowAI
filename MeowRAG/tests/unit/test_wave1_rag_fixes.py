"""Wave 1 Tests for MeowRAG: category_filter, SSE single completed + session persist, PDF fail-closed, ACL re-index."""

from __future__ import annotations

import json
import sys
from unittest.mock import patch

import httpx
import pytest

from meowrag.domain.context import RequestContext, bind_request_context
from meowrag.domain.models import Document, QueryRequest
from meowrag.ingestion.parsers.hybrid_parser import HybridDocumentParser
from meowrag.ingestion.worker import IngestionJob
from meowrag.transports.app import create_app
from meowrag.transports.auth import issue_dev_jwt
from meowrag.transports.container import ServiceContainer


@pytest.mark.regression
async def test_w1_07_category_filter_enforced_and_sse_single_completed_and_session_saved() -> None:
    docs = [
        Document(
            doc_id="doc_ops",
            tenant_id="tenant_w1",
            title="Ops Manual",
            category="ops",
            content="# Ops\nThe ops timeout parameter is 45 seconds.",
            acl_roles=frozenset({"public", "engineer"}),
        ),
        Document(
            doc_id="doc_hr",
            tenant_id="tenant_w1",
            title="HR Policy",
            category="hr",
            content="# HR\nThe hr timeout parameter is 99 seconds.",
            acl_roles=frozenset({"public", "engineer"}),
        ),
    ]
    container = await ServiceContainer.create_local_offline(initial_documents=docs)
    ctx = RequestContext(tenant_id="tenant_w1", user_id="eng_1", acl_roles=frozenset({"public", "engineer"}))

    # A-06: category_filter="ops" MUST prevent HR docs from entering retrieval even if LLM omits category!
    with bind_request_context(ctx):
        res = await container.harness.run(QueryRequest(question="timeout parameter", category_filter="ops"))
    assert all(c.doc_id == "doc_ops" for c in res.citations)

    # A-07: /v1/query/stream records EXACTLY 1 completed event in EventStore AND saves session history!
    app = create_app(container)
    token = issue_dev_jwt(tenant_id="tenant_w1", user_id="eng_1", acl_roles=["public", "engineer"])
    hdrs = {"Authorization": f"Bearer {token}"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
        sse = await client.post(
            "/v1/query/stream",
            json={"question": "ops timeout parameter", "session_id": "sess_stream_1"},
            headers=hdrs,
        )
        assert sse.status_code == 200
        completed_lines = [ln for ln in sse.text.splitlines() if ln.startswith("data: ") and '"run_id"' in ln]
        run_id = json.loads(completed_lines[-1].removeprefix("data: "))["run_id"]

        replay = await client.get(f"/v1/runs/{run_id}/events", headers=hdrs)
        assert replay.status_code == 200
        assert replay.text.count("event: completed") == 1

        sessions_resp = await client.get("/v1/sessions", headers=hdrs)
        assert sessions_resp.status_code == 200
        assert any(s["session_id"] == "sess_stream_1" for s in sessions_resp.json()["sessions"])


@pytest.mark.regression
async def test_w1_07_binary_pdf_fails_closed_without_fitz_and_acl_update_not_skipped() -> None:
    # RAG-02: Binary %PDF fails closed when fitz is unavailable instead of decoding raw bytes
    parser = HybridDocumentParser()
    with patch.dict(sys.modules, {"fitz": None}), pytest.raises(ValueError, match="PDF_PARSER_UNAVAILABLE"):
        await parser.parse_bytes(b"%PDF-1.7\n\x00\xffbinarystream", filename="manual.pdf")

    # A-15 & RAG-04: Metadata/ACL-only update MUST re-index AND upload processes only caller's job!
    container = await ServiceContainer.create_local_offline(initial_documents=[])
    # Pre-enqueue another tenant's job at the head of queue
    other_job = IngestionJob(
        tenant_id="tenant_other",
        doc_id="other_doc",
        title="Other",
        filename="other.md",
        raw_bytes=b"# Other\nother tenant data",
        category="general",
        acl_roles=frozenset({"public"}),
    )
    container.ingestion_queue.enqueue(other_job)

    app = create_app(container)
    tok = issue_dev_jwt(tenant_id="tenant_a", user_id="u_a", acl_roles=["public", "engineer", "finance"])
    hdrs = {"Authorization": f"Bearer {tok}"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
        up1 = await client.post(
            "/v1/documents",
            json={
                "doc_id": "policy_1",
                "title": "Policy v1",
                "filename": "policy.txt",
                "content": "# Policy\nSame body content.",
                "category": "ops",
                "acl_roles": ["public"],
            },
            headers=hdrs,
        )
        assert up1.status_code == 202
        # Must return tenant_a's job, NOT tenant_other's queued head job!
        assert up1.json()["result"]["doc_id"] == "policy_1"
        assert up1.json()["result"]["action"] == "indexed"

        # Same content + same metadata -> skipped_unchanged
        up2 = await client.post(
            "/v1/documents",
            json={
                "doc_id": "policy_1",
                "title": "Policy v1",
                "filename": "policy.txt",
                "content": "# Policy\nSame body content.",
                "category": "ops",
                "acl_roles": ["public"],
            },
            headers=hdrs,
        )
        assert up2.json()["result"]["action"] == "skipped_unchanged"

        # Same content + tightened ACL -> MUST re-index (never skipped!)
        up3 = await client.post(
            "/v1/documents",
            json={
                "doc_id": "policy_1",
                "title": "Policy v1",
                "filename": "policy.txt",
                "content": "# Policy\nSame body content.",
                "category": "ops",
                "acl_roles": ["finance"],
            },
            headers=hdrs,
        )
        assert up3.json()["result"]["action"] == "indexed"
        assert up3.json()["result"]["version"] == 2


@pytest.mark.unit
@pytest.mark.asyncio
async def test_w1_01_openai_compatible_rag_providers() -> None:
    """W1-01: OpenAICompatibleRAGModel, Embedding & HttpRAGReranker work end-to-end over httpx."""
    import json

    import httpx
    from meowcore.adapters import OpenAICompatibleConfig

    from meowrag.domain.models import Chunk, LLMRequest, Message, RetrievedEvidence
    from meowrag.gateway.openai_compat import (
        HttpRAGReranker,
        OpenAICompatibleRAGEmbedding,
        OpenAICompatibleRAGModel,
    )

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/chat/completions"):
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {"role": "assistant", "content": "Grounded answer."},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 100,
                        "completion_tokens": 20,
                        "prompt_tokens_details": {"cached_tokens": 40},
                    },
                },
            )
        if request.url.path.endswith("/embeddings"):
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"index": i, "embedding": [0.1, 0.2, 0.3, 0.4]}
                        for i, _ in enumerate(payload["input"])
                    ]
                },
            )
        if request.url.path.endswith("/rerank"):
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"index": 1, "relevance_score": 0.95},
                        {"index": 0, "relevance_score": 0.25},
                    ]
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(_handler)
    cfg = OpenAICompatibleConfig(
        base_url="https://llm.local/v1",
        api_key="test-key",
        model="gpt-4o-mini",
        embedding_model="text-embedding-3-small",
        rerank_base_url="https://rerank.local/v1",
        rerank_model="bge-reranker-v2-m3",
    )

    model = OpenAICompatibleRAGModel(cfg, transport=transport)
    resp = await model.generate(
        LLMRequest(model_id="gpt-4o-mini", messages=[Message(role="user", content="hi")])
    )
    assert resp.content == "Grounded answer."
    assert resp.usage.input_tokens == 60
    assert resp.usage.cache_read_input_tokens == 40
    assert resp.usage.output_tokens == 20

    emb = OpenAICompatibleRAGEmbedding(cfg, dimension=4, transport=transport)
    vecs = await emb.embed(["hello", "world"], role="document")
    assert len(vecs) == 2
    assert emb.dimension == 4

    reranker = HttpRAGReranker(cfg, transport=transport)
    c0 = Chunk(
        chunk_id="c0",
        doc_id="d0",
        tenant_id="t1",
        title="D0",
        content="first",
        section_path="S0",
    )
    c1 = Chunk(
        chunk_id="c1",
        doc_id="d1",
        tenant_id="t1",
        title="D1",
        content="second",
        section_path="S1",
    )
    ranked = await reranker.rerank(
        "query",
        [
            RetrievedEvidence(chunk=c0, score=0.5, source_engine="dense"),
            RetrievedEvidence(chunk=c1, score=0.4, source_engine="dense"),
        ],
        top_k=2,
    )
    assert [ev.chunk.chunk_id for ev in ranked] == ["c1", "c0"]
    assert ranked[0].score == pytest.approx(0.95)
