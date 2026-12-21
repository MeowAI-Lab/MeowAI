"""Wave A unit tests for MeowRAG: A-02 recursive CJK chunker + A-03 CJK FTS5 & PG search_tokens."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

import pytest

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Document
from meowrag.ingestion.chunking import chunk_markdown_document
from meowrag.storage.sqlite_store import SQLiteKnowledgeStore


def _make_doc(content: str, *, doc_id: str = "doc_1", title: str = "测试手册") -> Document:
    return Document(
        tenant_id="tenant_a",
        doc_id=doc_id,
        title=title,
        category="policy",
        content=content,
        acl_roles=frozenset({"public"}),
        updated_at=datetime.now(UTC),
        content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
    )


@pytest.mark.unit
def test_a02_chunker_recursively_splits_long_cjk_code_and_tables() -> None:
    # 1. 2000-char unpunctuated CJK block MUST split into bounded chunks (fixing real bug!)
    cjk_doc = _make_doc("测" * 2000, doc_id="cjk_long")
    cjk_chunks = chunk_markdown_document(cjk_doc, max_chars=420, overlap_tokens=20)
    assert len(cjk_chunks) >= 5
    assert all(len(c.content) <= 420 for c in cjk_chunks)
    assert all(c.content in cjk_doc.content for c in cjk_chunks)

    # 2. Token-budget mode splits CJK accurately
    tok_chunks = chunk_markdown_document(cjk_doc, max_tokens=200)
    assert len(tok_chunks) >= 10
    assert all(len(c.content) <= 200 for c in tok_chunks)

    # 3. Oversized fenced code block preserves language fences in every split chunk
    code_lines = ["```python"] + [f"x_{i} = {i} * 42  # compute item value" for i in range(40)] + ["```"]
    code_doc = _make_doc("\n".join(code_lines), doc_id="code_long")
    code_chunks = chunk_markdown_document(code_doc, max_chars=260)
    assert len(code_chunks) > 2
    for ch in code_chunks:
        assert ch.content.startswith("```python")
        assert ch.content.endswith("```")

    # 4. Oversized Markdown table repeats header + separator row in every chunk
    table_lines = [
        "| 编码 | 科目名称 | 说明 |",
        "| --- | --- | --- |",
        *[f"| ITEM-{i:03d} | 差旅费用标准第{i}项 | 需提供电子发票原件 |" for i in range(25)],
    ]
    tbl_doc = _make_doc("\n".join(table_lines), doc_id="table_long")
    tbl_chunks = chunk_markdown_document(tbl_doc, max_chars=260)
    assert len(tbl_chunks) > 2
    for ch in tbl_chunks:
        assert "| 编码 | 科目名称 | 说明 |" in ch.content
        assert "| --- | --- | --- |" in ch.content


@pytest.mark.unit
@pytest.mark.asyncio
async def test_a03_sqlite_fts5_cjk_lexical_recall_without_embeddings() -> None:
    store = SQLiteKnowledgeStore(":memory:")
    try:
        doc1 = _make_doc(
            "# 财务制度\n\n差旅报销须在十五个工作日内提交电子发票与行程单，错误码 ERR-FIN-108 代表超时。",
            doc_id="fin_01",
            title="差旅报销标准",
        )
        doc2 = _make_doc(
            "# 办公指南\n\n会议室预约需提前两小时在内部系统登记。",
            doc_id="ops_01",
            title="会议室指南",
        )
        for d in (doc1, doc2):
            await store.upsert_document(d, chunk_markdown_document(d, max_chars=420))

        ctx = RequestContext(tenant_id="tenant_a", user_id="u1", acl_roles=frozenset({"public"}))
        # Pure lexical search (query_embedding=None) MUST hit Chinese document via FTS5!
        hits = await store.search_hybrid(ctx, "差旅报销电子发票", query_embedding=None, top_k=5)
        assert len(hits) >= 1
        assert hits[0].chunk.doc_id == "fin_01"
        assert hits[0].source_engine == "sqlite_fts5_hybrid_rrf"

        # Exact hyphenated code recall
        code_hits = await store.search_hybrid(ctx, "ERR-FIN-108", query_embedding=None, top_k=5)
        assert len(code_hits) >= 1 and code_hits[0].chunk.doc_id == "fin_01"
    finally:
        store.close()
