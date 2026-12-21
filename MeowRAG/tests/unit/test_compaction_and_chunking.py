"""Unit tests for fence-aware chunking, embedding fail-fast probe, and 4-step compaction."""

from __future__ import annotations

import pytest

from meowrag.domain.errors import EmbeddingDimensionMismatchError
from meowrag.domain.models import Document, Message, ToolCall
from meowrag.gateway.mock_provider import MockEmbeddingProvider
from meowrag.harness.compaction import sawtooth_snip_compact, spill_large_tool_output
from meowrag.ingestion.chunking import chunk_markdown_document, validate_embedding_provider
from meowrag.storage.memory_store import InMemoryBlobSpillStore, utf8_truncate_lines


@pytest.mark.unit
def test_fence_aware_chunking_preserves_code_blocks_and_breadcrumbs() -> None:
    doc = Document(
        doc_id="doc_bus_cfg",
        tenant_id="tenant_default",
        title="PROTO-2 配置指南",
        content=(
            "# PROTO-2 配置指南\n\n"
            "## 1. JSON 场景报文\n"
            "```json\n"
            '{"bus": 1, "group": "mall_atrium", "dim_level": 85}\n'
            "```\n\n"
            "## 2. 接线说明\n"
            "单条 BUS 总线最长 300 米，禁止接强电。\n"
        ),
    )
    chunks = chunk_markdown_document(doc, max_chars=120)
    assert len(chunks) >= 2
    code_chunks = [c for c in chunks if "```json" in c.content]
    assert len(code_chunks) == 1
    assert '"dim_level": 85' in code_chunks[0].content
    assert code_chunks[0].content.count("```") == 2  # Never split inside code fence
    # RAG-03: Contextual path lives in index_text, NEVER polluting verbatim chunk.content!
    assert "[上下文路径:" not in code_chunks[0].content
    assert "[上下文路径: PROTO-2 配置指南 › PROTO-2 配置指南 › 1. JSON 场景报文]" in code_chunks[0].index_text


@pytest.mark.unit
async def test_embedding_dimension_fail_fast_probe() -> None:
    good = MockEmbeddingProvider(dimension=64)
    await validate_embedding_provider(good)
    assert good.role_history == ["query"]

    class BrokenEmbedding:
        model_id = "broken-embed"
        dimension = 64

        async def embed(self, texts: list[str], *, role: str) -> list[list[float]]:
            return [[0.1] * 32 for _ in texts]  # Wrong dimension!

    with pytest.raises(EmbeddingDimensionMismatchError):
        await validate_embedding_provider(BrokenEmbedding())  # type: ignore[arg-type]


@pytest.mark.unit
async def test_spill_large_tool_output_over_30kb() -> None:
    spill = InMemoryBlobSpillStore()
    large = "系统设备日志行 " * 5000  # > 30KB UTF-8
    stub, truncated, uri = await spill_large_tool_output(
        tool_name="kb_fetch",
        content=large,
        spill_store=spill,
        threshold_bytes=30720,
    )
    assert truncated is True
    assert uri is not None
    assert len(stub.encode("utf-8")) < 5000
    assert await spill.get_spill(uri) == large


@pytest.mark.unit
def test_sawtooth_snip_compact_never_splits_tool_pairs_or_drops_pinned_system() -> None:
    msgs = [
        Message(role="system", content="L1 不可变安全规则", pinned=True),
        Message(role="user", content="第一轮旧问题 " + "A" * 200),
        Message(
            role="assistant",
            content="",
            tool_calls=[ToolCall(call_id="c1", name="kb_search", arguments={"query": "old"})],
        ),
        Message(role="tool", content="旧工具结果 " + "B" * 300, tool_call_id="c1", tool_name="kb_search"),
        Message(role="assistant", content="第一轮回答 " + "C" * 200),
        Message(role="user", content="最新问题：ERR-SYS-402 怎么排查？"),
        Message(
            role="assistant",
            content="",
            tool_calls=[ToolCall(call_id="c2", name="kb_grep", arguments={"pattern": "ERR-SYS-402"})],
        ),
        Message(role="tool", content="最新工具结果", tool_call_id="c2", tool_name="kb_grep"),
    ]
    compacted = sawtooth_snip_compact(
        msgs,
        context_limit_tokens=1000,
        observed_context_tokens=900,  # >= 80% high watermark
        high_watermark=0.80,
        low_watermark=0.50,
    )
    # Pinned L1 system prompt must survive
    assert compacted[0].role == "system" and compacted[0].pinned is True
    # Every remaining tool message MUST have its matching assistant tool_call present (never orphaned!)
    declared_call_ids = {tc.call_id for m in compacted if m.role == "assistant" for tc in m.tool_calls}
    for m in compacted:
        if m.role == "tool":
            assert m.tool_call_id in declared_call_ids


@pytest.mark.unit
def test_utf8_truncate_lines_never_corrupts_chinese_bytes() -> None:
    text, next_line = utf8_truncate_lines(["企业级系统测试行" * 5, "第二行"], start_line_no=1, max_bytes=30)
    assert len(text.encode("utf-8")) <= 30
    assert text.encode("utf-8").decode("utf-8") == text
    assert next_line == 2
