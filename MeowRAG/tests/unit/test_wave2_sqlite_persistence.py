"""Wave 2 (W2-02): Disk SQLite WAL restart-survival tests for MeowRAG."""

from __future__ import annotations

from pathlib import Path

import pytest

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Document, QueryRequest
from meowrag.transports.container import ServiceContainer, SessionTurn


@pytest.mark.unit
@pytest.mark.asyncio
async def test_w2_02_meowrag_sqlite_wal_survives_restart(tmp_path: Path) -> None:
    """Documents, index_text chunks, run events, and sessions survive full container restart."""
    db_file = tmp_path / "rag_state" / "meowrag.db"
    ctx = RequestContext(
        tenant_id="tenant_persist",
        user_id="user_a",
        acl_roles=frozenset({"public", "ops"}),
    )

    c1 = await ServiceContainer.create_local_offline(
        storage_mode="sqlite",
        sqlite_path=db_file,
        initial_documents=[
            Document(
                doc_id="doc_persist_1",
                tenant_id="tenant_persist",
                title="Backup Policy",
                category="ops",
                content="# Backup Policy\nRPO is 15 minutes and RTO is 60 minutes.",
                acl_roles=frozenset({"ops"}),
            )
        ],
    )
    resp1 = await c1.execute_query(ctx, QueryRequest(question="What is the RPO?", top_k=3))
    c1.sessions.append_turn(
        ctx,
        "sess_persist_1",
        SessionTurn(question="What is the RPO?", answer=resp1.answer, run_id=resp1.run_id),
    )
    await c1.shutdown()

    # Reopen from disk in a brand-new ServiceContainer (simulating process restart)
    c2 = await ServiceContainer.create_local_offline(
        storage_mode="sqlite",
        sqlite_path=db_file,
    )
    try:
        doc = await c2.doc_store.get_document(ctx, "doc_persist_1")
        assert doc is not None
        assert doc.title == "Backup Policy"

        replayed = await c2.event_store.replay_since(resp1.run_id, 0)
        assert len(replayed) >= 1

        sess = c2.sessions.get_session(ctx, "sess_persist_1")
        assert sess is not None
        assert len(sess.turns) == 1
        assert sess.turns[0].run_id == resp1.run_id

        # Verify pure chunk.content vs enriched index_text survived SQLite round-trip
        qvec = (await c2.embedding.embed(["RPO"], role="query"))[0]
        hits = await c2.vector_index.search_hybrid(ctx, "RPO", qvec, top_k=3)
        assert hits
        assert not hits[0].chunk.content.startswith("[上下文路径:")
        assert hits[0].chunk.index_text.startswith("[上下文路径:")
    finally:
        await c2.shutdown()
