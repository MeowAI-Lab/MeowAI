"""Conformance Suites 1 & 2: Storage & VectorIndex Anti-Lock-in Contracts.

Runs the exact same tenant/ACL Pre-Filtering, hybrid search, outline, UTF-8 cursor,
event replay, and spill-store assertions against BOTH InMemoryKnowledgeStore AND
SQLiteKnowledgeStore (and LocalFileBlobSpillStore).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from tests.fixtures import DEFAULT_TENANT_ID, seed_minimal_sample_kb

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document
from meowrag.domain.protocols import BlobSpillStore, DocumentStore, EventStore, VectorIndex
from meowrag.gateway.mock_provider import MockEmbeddingProvider
from meowrag.storage.blob.local_blob import LocalFileBlobSpillStore
from meowrag.storage.memory_store import (
    InMemoryBlobSpillStore,
    InMemoryEventStore,
    InMemoryKnowledgeStore,
)
from meowrag.storage.sqlite_store import SQLiteKnowledgeStore


@pytest.fixture(params=["memory", "sqlite"])
def knowledge_store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[InMemoryKnowledgeStore | SQLiteKnowledgeStore]:
    if request.param == "memory":
        yield InMemoryKnowledgeStore()
    else:
        store = SQLiteKnowledgeStore(tmp_path / "meowrag_conformance.db")
        try:
            yield store
        finally:
            store.close()


@pytest.mark.conformance
async def test_storage_and_vector_protocol_conformance(
    knowledge_store: InMemoryKnowledgeStore | SQLiteKnowledgeStore,
) -> None:
    assert isinstance(knowledge_store, DocumentStore)
    assert isinstance(knowledge_store, VectorIndex)

    embedding = MockEmbeddingProvider()
    count = await seed_minimal_sample_kb(
        doc_store=knowledge_store,
        vector_index=knowledge_store,
        embedding=embedding,
    )
    assert count >= 15

    # 1. Tenant & ACL Pre-Filtering
    pub_ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u_pub", acl_roles=frozenset({"public"}))
    fin_ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u_fin", acl_roles=frozenset({"finance"}))
    other_ctx = RequestContext(tenant_id="tenant_partner_b", user_id="u_b", acl_roles=frozenset({"public"}))

    assert await knowledge_store.get_document(pub_ctx, "doc_internal_pricing_confidential") is None
    assert await knowledge_store.get_document(pub_ctx, "doc_tenant_b_secret") is None
    assert await knowledge_store.get_document(fin_ctx, "doc_internal_pricing_confidential") is not None
    assert [d.doc_id for d in await knowledge_store.list_documents(other_ctx)] == ["doc_tenant_b_secret"]

    # 2. Hybrid search + category pre-filter
    q_vec = (await embedding.embed(["ITEM-100 PROTO-2 调节"], role="query"))[0]
    hits = await knowledge_store.search_hybrid(
        pub_ctx, "ITEM-100 PROTO-2", q_vec, top_k=5, category="product_spec"
    )
    assert len(hits) >= 1
    assert all(h.chunk.doc_id == "doc_hardware_modules_spec" for h in hits)

    # 3. Outline & UTF-8 bounded read_section cursor
    outline = await knowledge_store.get_outline(pub_ctx, "doc_hardware_modules_spec")
    assert len(outline) >= 3
    page1, cursor = await knowledge_store.read_section(
        pub_ctx, "doc_hardware_modules_spec", start_line=1, max_bytes=180
    )
    assert page1.startswith("1: # ")
    assert cursor is not None
    assert len(page1.encode("utf-8")) <= 180

    # 4. Reject NaN embeddings before mutating store (embed_before_replace safety)
    bad_doc = Document(doc_id="doc_nan", tenant_id=DEFAULT_TENANT_ID, title="Bad", content="test")
    bad_chunk = Chunk(
        chunk_id="doc_nan::c001",
        doc_id="doc_nan",
        tenant_id=DEFAULT_TENANT_ID,
        content="test",
        embedding=[float("nan")] * 64,
    )
    with pytest.raises(ValueError, match="Non-finite"):
        await knowledge_store.upsert_document(bad_doc, [bad_chunk])
    assert await knowledge_store.get_document(pub_ctx, "doc_nan") is None

    # 5. Delete document removes doc & chunks atomically
    assert await knowledge_store.delete_document(pub_ctx, "doc_hardware_modules_spec") is True
    assert await knowledge_store.get_document(pub_ctx, "doc_hardware_modules_spec") is None


@pytest.mark.conformance
async def test_spill_and_event_store_conformance(tmp_path: Path) -> None:
    spill_stores: list[BlobSpillStore] = [
        InMemoryBlobSpillStore(),
        LocalFileBlobSpillStore(tmp_path / "spills"),
    ]
    for store in spill_stores:
        uri = await store.put_spill("sample_01.txt", "租户测试落盘内容", ttl_seconds=60)
        assert await store.get_spill(uri) == "租户测试落盘内容"

    # Path traversal blocked on LocalFileBlobSpillStore
    local_spill = LocalFileBlobSpillStore(tmp_path / "spills_sec")
    with pytest.raises(ValueError, match="Unsafe"):
        await local_spill.put_spill("../escape.txt", "boom")

    event_stores: list[EventStore] = [
        InMemoryEventStore(),
        SQLiteKnowledgeStore(tmp_path / "events.db"),
    ]
    for es in event_stores:
        e1 = await es.append("run_1", "started", {"k": 1})
        e2 = await es.append("run_1", "tool_call", {"tool": "kb_search"})
        e3 = await es.append("run_1", "completed", {"ok": True})
        assert (e1.seq, e2.seq, e3.seq) == (1, 2, 3)
        replayed = await es.replay_since("run_1", last_seq=1)
        assert [e.seq for e in replayed] == [2, 3]
