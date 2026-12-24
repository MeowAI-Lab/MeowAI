"""Stage 2C: Pluggable Ingestion-Time Index Enrichers (Contextual Retrieval, Summary Indexing, Q2P Multi-Vector).

All enrichers strictly preserve `Chunk.content` verbatim (anti-hallucination citation invariant)
and only enhance `Chunk.index_text` or emit linked 1:N Multi-Vector child index chunks carrying
`parent_chunk_id` + `metadata["parent_content"]`.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable, Sequence
from typing import Protocol, runtime_checkable

from meowrag.domain.models import Chunk, Document, LLMRequest, Message
from meowrag.domain.protocols import ModelProvider

ChunkSummaryFn = Callable[[Document, Chunk], Awaitable[str]]
ChunkQuestionGenFn = Callable[[Document, Chunk], Awaitable[list[str]]]


@runtime_checkable
class ChunkEnricherProtocol(Protocol):
    """Async ingestion-time chunk enricher contract."""

    async def enrich(self, doc: Document, chunks: list[Chunk]) -> list[Chunk]: ...


class CompositeChunkEnricher:
    """Runs multiple `ChunkEnricherProtocol` stages sequentially."""

    def __init__(self, enrichers: Sequence[ChunkEnricherProtocol]) -> None:
        self._enrichers = list(enrichers)

    async def enrich(self, doc: Document, chunks: list[Chunk]) -> list[Chunk]:
        current = list(chunks)
        for enricher in self._enrichers:
            current = await enricher.enrich(doc, current)
        return current


class ContextualRetrievalEnricher:
    """Anthropic-style Contextual Retrieval with stable `prompt_cache_key` document prefix reuse.

    Prepends a concise 50-100 char situational context to `Chunk.index_text` (enhancing BOTH
    dense vectors and BM25/FTS5 lexical indexes) while leaving `Chunk.content` 100% untouched.
    """

    def __init__(
        self,
        model: ModelProvider,
        *,
        max_concurrency: int = 4,
        max_doc_chars: int = 32_000,
        max_context_chars: int = 180,
    ) -> None:
        self._model = model
        self._sem = asyncio.Semaphore(max(1, int(max_concurrency)))
        self._max_doc_chars = max(512, int(max_doc_chars))
        self._max_context_chars = max(40, int(max_context_chars))

    async def enrich(self, doc: Document, chunks: list[Chunk]) -> list[Chunk]:
        if not chunks:
            return []
        doc_prefix = doc.content[: self._max_doc_chars]
        cache_key = f"ctx_ret:{doc.doc_id}:{doc.content_hash[:16]}"
        system_msg = Message(
            role="system",
            pinned=True,
            content=(
                "你是企业知识库索引增强助手。请根据完整文档，用 1-2 句简洁中文（50-100 字）"
                "说明给定切片所属文档主题、主语对象与业务背景，只输出背景说明本身，不要复述原文。\n\n"
                f"<document title={doc.title!r}>\n{doc_prefix}\n</document>"
            ),
        )

        async def _enrich_one(ch: Chunk) -> Chunk:
            async with self._sem:
                try:
                    req = LLMRequest(
                        model_id=self._model.model_id,
                        messages=[
                            system_msg,
                            Message(
                                role="user",
                                content=f"<chunk section={ch.section_path!r}>\n{ch.content}\n</chunk>",
                            ),
                        ],
                        tool_choice="none",
                        max_output_tokens=160,
                        temperature=0.0,
                        prompt_cache_key=cache_key,
                    )
                    resp = await self._model.generate(req)
                    ctx_note = " ".join(resp.content.strip().split())[: self._max_context_chars]
                    if not ctx_note:
                        return ch
                    base_index = ch.index_text or f"[上下文路径: {ch.section_path}]\n{ch.content}"
                    meta = dict(ch.metadata)
                    meta["contextual_prefix"] = ctx_note
                    return ch.model_copy(
                        update={
                            "index_text": f"[文档语境: {ctx_note}]\n{base_index}",
                            "metadata": meta,
                        }
                    )
                except Exception:
                    # Graceful degradation: keep static breadcrumb index_text
                    return ch

        return list(await asyncio.gather(*(_enrich_one(ch) for ch in chunks)))


class SummaryIndexingEnricher:
    """Summary Indexing: embeds `heading + summary + original text` into `Chunk.index_text`."""

    def __init__(
        self,
        *,
        model: ModelProvider | None = None,
        summarizer: ChunkSummaryFn | None = None,
        max_concurrency: int = 4,
        max_summary_chars: int = 200,
    ) -> None:
        if model is None and summarizer is None:
            raise ValueError("SummaryIndexingEnricher requires either `model` or `summarizer`.")
        self._model = model
        self._summarizer = summarizer
        self._sem = asyncio.Semaphore(max(1, int(max_concurrency)))
        self._max_summary_chars = max(40, int(max_summary_chars))

    async def _summarize(self, doc: Document, ch: Chunk) -> str:
        if self._summarizer is not None:
            return await self._summarizer(doc, ch)
        assert self._model is not None
        req = LLMRequest(
            model_id=self._model.model_id,
            messages=[
                Message(
                    role="system",
                    pinned=True,
                    content="请用 1 句精炼中文总结以下文档切片的核心事实与关键实体（不超过 80 字）。",
                ),
                Message(role="user", content=f"[{ch.section_path}]\n{ch.content}"),
            ],
            tool_choice="none",
            max_output_tokens=140,
            temperature=0.0,
        )
        resp = await self._model.generate(req)
        return resp.content

    async def enrich(self, doc: Document, chunks: list[Chunk]) -> list[Chunk]:
        if not chunks:
            return []

        async def _one(ch: Chunk) -> Chunk:
            async with self._sem:
                try:
                    raw = await self._summarize(doc, ch)
                    summary = " ".join(raw.strip().split())[: self._max_summary_chars]
                    if not summary:
                        return ch
                    meta = dict(ch.metadata)
                    meta["chunk_summary"] = summary
                    idx_text = f"[上下文路径: {ch.section_path}]\n[摘要: {summary}]\n{ch.content}"
                    return ch.model_copy(update={"index_text": idx_text, "metadata": meta})
                except Exception:
                    return ch

        return list(await asyncio.gather(*(_one(ch) for ch in chunks)))


def _parse_question_lines(raw_text: str, *, max_questions: int) -> list[str]:
    out: list[str] = []
    for line in raw_text.splitlines():
        cleaned = re.sub(r"^\s*(?:[-*•]|\d+[.)、])\s*", "", line).strip()
        if len(cleaned) >= 4 and cleaned not in out:
            out.append(cleaned)
        if len(out) >= max_questions:
            break
    return out


class Q2PMultiVectorEnricher:
    """Q2P (Query-to-Passage) + 1:N Multi-Vector Retriever Enricher.

    Generates hypothetical user questions per chunk and emits linked multi-vector index chunks
    (`parent_chunk_id` -> original chunk). When any question vector hits at query time,
    `expand_retrieved_context()` folds it back to the complete verbatim parent chunk.
    """

    def __init__(
        self,
        *,
        model: ModelProvider | None = None,
        question_generator: ChunkQuestionGenFn | None = None,
        max_questions: int = 3,
        include_parent_chunks: bool = True,
        max_concurrency: int = 4,
    ) -> None:
        if model is None and question_generator is None:
            raise ValueError("Q2PMultiVectorEnricher requires either `model` or `question_generator`.")
        self._model = model
        self._question_generator = question_generator
        self._max_questions = max(1, int(max_questions))
        self._include_parent_chunks = include_parent_chunks
        self._sem = asyncio.Semaphore(max(1, int(max_concurrency)))

    async def _generate_questions(self, doc: Document, ch: Chunk) -> list[str]:
        if self._question_generator is not None:
            qs = await self._question_generator(doc, ch)
            return [q.strip() for q in qs if q.strip()][: self._max_questions]
        assert self._model is not None
        req = LLMRequest(
            model_id=self._model.model_id,
            messages=[
                Message(
                    role="system",
                    pinned=True,
                    content=(
                        f"请为以下知识片段生成 {self._max_questions} 个用户最可能提问的短问句，"
                        "每行一个问题，不要输出答案或多余解释。"
                    ),
                ),
                Message(role="user", content=f"[{ch.section_path}]\n{ch.content}"),
            ],
            tool_choice="none",
            max_output_tokens=200,
            temperature=0.0,
        )
        resp = await self._model.generate(req)
        return _parse_question_lines(resp.content, max_questions=self._max_questions)

    async def enrich(self, doc: Document, chunks: list[Chunk]) -> list[Chunk]:
        if not chunks:
            return []

        async def _expand_one(ch: Chunk) -> list[Chunk]:
            async with self._sem:
                try:
                    questions = await self._generate_questions(doc, ch)
                except Exception:
                    questions = []

                parent_meta = dict(ch.metadata)
                if questions:
                    parent_meta["hypothetical_questions"] = questions
                updated_parent = ch.model_copy(update={"metadata": parent_meta})

                emitted: list[Chunk] = [updated_parent] if self._include_parent_chunks else []
                for idx, q in enumerate(questions, start=1):
                    q_meta = dict(parent_meta)
                    q_meta.update(
                        {
                            "parent_chunk_id": ch.chunk_id,
                            "parent_content": ch.content,
                            "parent_start_line": ch.start_line,
                            "parent_end_line": ch.end_line,
                            "multi_vector_kind": "q2p",
                            "hypothetical_question": q,
                        }
                    )
                    emitted.append(
                        Chunk(
                            chunk_id=f"{ch.chunk_id}::q{idx}",
                            doc_id=ch.doc_id,
                            tenant_id=ch.tenant_id,
                            parent_chunk_id=ch.chunk_id,
                            title=ch.title,
                            section_path=ch.section_path,
                            content=ch.content,
                            index_text=q,
                            start_line=ch.start_line,
                            end_line=ch.end_line,
                            page_no=ch.page_no,
                            acl_roles=ch.acl_roles,
                            updated_at=ch.updated_at,
                            taint_level=ch.taint_level,
                            metadata=q_meta,
                        )
                    )
                return emitted

        nested = await asyncio.gather(*(_expand_one(ch) for ch in chunks))
        return [item for group in nested for item in group]
