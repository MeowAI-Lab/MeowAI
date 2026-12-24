"""Stage 2D: Semantic Chunker (Adjacent-Sentence Similarity Valley) & Coherence/NSP Segment Merger.

Designed for headingless transcripts, interviews, and fragmented short paragraphs:
- `SemanticChunker`: Computes sliding-window sentence embeddings and splits at semantic
  similarity valleys (percentile / z-score drop) bounded by `[min_tokens, max_tokens]`.
- `CoherenceSegmentMerger`: Pluggable `NextSentenceScorerProtocol` (defaults to zero-dependency
  `EmbeddingCoherenceScorer`, or drop-in BERT NSP model) that merges fragmented short chunks
  within the same section when inter-segment coherence exceeds threshold.
"""

from __future__ import annotations

import re
from typing import Protocol, runtime_checkable

from meowcore.text_search import estimate_cjk_aware_tokens

from meowrag.domain.models import Chunk, Document
from meowrag.domain.protocols import EmbeddingProvider
from meowrag.storage.memory_store import _cosine_similarity

_SEMANTIC_SENT_RE = re.compile(r"(?<=[。！？!?；;])|(?<=[.!?])\s+|\n+")


@runtime_checkable
class NextSentenceScorerProtocol(Protocol):
    """Scores semantic continuity in [0, 1] between two adjacent text segments (e.g. BERT NSP)."""

    async def score_coherence(self, seg_a: str, seg_b: str) -> float: ...


class EmbeddingCoherenceScorer:
    """Zero-extra-dependency coherence scorer using cosine similarity over `EmbeddingProvider`."""

    def __init__(self, embedding: EmbeddingProvider) -> None:
        self._embedding = embedding

    async def score_coherence(self, seg_a: str, seg_b: str) -> float:
        vecs = await self._embedding.embed([seg_a, seg_b], role="document")
        if len(vecs) != 2:
            return 0.0
        sim = _cosine_similarity(vecs[0], vecs[1])
        return max(0.0, min(1.0, (sim + 1.0) / 2.0 if sim < 0 else sim))


def _is_protected_block(text: str) -> bool:
    stripped = text.lstrip()
    return (
        stripped.startswith("```")
        or stripped.startswith("$$")
        or stripped.startswith("\\begin{")
        or "<table" in stripped.lower()
        or (len(stripped.splitlines()) >= 2 and "|" in stripped.splitlines()[0])
    )


class CoherenceSegmentMerger:
    """Merges fragmented short paragraphs within the same section when NSP/coherence score is high."""

    def __init__(
        self,
        scorer: NextSentenceScorerProtocol,
        *,
        min_tokens: int = 80,
        max_tokens: int = 512,
        coherence_threshold: float = 0.65,
    ) -> None:
        self._scorer = scorer
        self._min_tokens = max(16, int(min_tokens))
        self._max_tokens = max(self._min_tokens * 2, int(max_tokens))
        self._threshold = float(coherence_threshold)

    async def merge_chunks(self, chunks: list[Chunk]) -> list[Chunk]:
        if len(chunks) <= 1:
            return list(chunks)

        merged: list[Chunk] = [chunks[0]]
        for nxt in chunks[1:]:
            prev = merged[-1]
            same_scope = (
                prev.doc_id == nxt.doc_id
                and prev.section_path == nxt.section_path
                and prev.page_no == nxt.page_no
                and prev.taint_level == nxt.taint_level
            )
            if not same_scope or _is_protected_block(prev.content) or _is_protected_block(nxt.content):
                merged.append(nxt)
                continue

            prev_toks = estimate_cjk_aware_tokens(prev.content)
            nxt_toks = estimate_cjk_aware_tokens(nxt.content)
            combined_content = f"{prev.content}\n\n{nxt.content}"
            combined_toks = estimate_cjk_aware_tokens(combined_content)

            if (prev_toks < self._min_tokens or nxt_toks < self._min_tokens) and combined_toks <= self._max_tokens:
                score = await self._scorer.score_coherence(prev.content, nxt.content)
                if score >= self._threshold:
                    meta = dict(prev.metadata)
                    meta["nsp_merged"] = True
                    merged[-1] = prev.model_copy(
                        update={
                            "content": combined_content,
                            "index_text": f"[上下文路径: {prev.section_path}]\n{combined_content}",
                            "end_line": max(prev.end_line, nxt.end_line),
                            "metadata": meta,
                        }
                    )
                    continue
            merged.append(nxt)
        return merged


class SemanticChunker:
    """Adjacent-sentence embedding similarity valley chunker for headingless transcripts/interviews."""

    def __init__(
        self,
        embedding: EmbeddingProvider,
        *,
        min_tokens: int = 64,
        max_tokens: int = 512,
        breakpoint_percentile: float = 20.0,
        min_similarity_drop: float = 0.08,
    ) -> None:
        self._embedding = embedding
        self._min_tokens = max(16, int(min_tokens))
        self._max_tokens = max(self._min_tokens * 2, int(max_tokens))
        self._percentile = max(1.0, min(90.0, float(breakpoint_percentile)))
        self._min_drop = max(0.0, float(min_similarity_drop))

    async def chunk_document(self, doc: Document) -> list[Chunk]:
        sentences = [s.strip() for s in _SEMANTIC_SENT_RE.split(doc.content) if s.strip()]
        if not sentences:
            return []
        if len(sentences) == 1:
            body = sentences[0]
            return [
                Chunk(
                    chunk_id=f"{doc.doc_id}::sem001",
                    doc_id=doc.doc_id,
                    tenant_id=doc.tenant_id,
                    title=doc.title,
                    section_path=doc.title,
                    content=body,
                    index_text=f"[上下文路径: {doc.title}]\n{body}",
                    start_line=1,
                    end_line=max(1, len(doc.content.splitlines())),
                    acl_roles=doc.acl_roles,
                    updated_at=doc.updated_at,
                    taint_level=doc.taint_level,
                    metadata={**doc.metadata, "chunk_strategy": "semantic"},
                )
            ]

        vecs = await self._embedding.embed(sentences, role="document")
        sims = [_cosine_similarity(vecs[i], vecs[i + 1]) for i in range(len(sentences) - 1)]

        sorted_sims = sorted(sims)
        p_idx = min(len(sorted_sims) - 1, max(0, int(len(sorted_sims) * (self._percentile / 100.0))))
        valley_threshold = sorted_sims[p_idx]
        mean_sim = sum(sims) / len(sims)

        groups: list[list[str]] = [[sentences[0]]]
        for i, sim in enumerate(sims):
            nxt_sent = sentences[i + 1]
            cur_text = " ".join(groups[-1])
            cur_toks = estimate_cjk_aware_tokens(cur_text)
            cand_toks = estimate_cjk_aware_tokens(f"{cur_text} {nxt_sent}")

            is_valley = sim <= valley_threshold and (mean_sim - sim) >= self._min_drop
            should_split = cand_toks > self._max_tokens or (is_valley and cur_toks >= self._min_tokens)
            if should_split:
                groups.append([nxt_sent])
            else:
                groups[-1].append(nxt_sent)

        chunks: list[Chunk] = []
        search_cursor = 0
        for idx, grp in enumerate(groups, start=1):
            # Extract verbatim contiguous slice from doc.content whenever possible
            first_pos = doc.content.find(grp[0], search_cursor)
            last_pos = doc.content.find(grp[-1], max(search_cursor, first_pos))
            if first_pos >= 0 and last_pos >= first_pos:
                body = doc.content[first_pos : last_pos + len(grp[-1])]
                start_line = doc.content[:first_pos].count("\n") + 1
                end_line = doc.content[: last_pos + len(grp[-1])].count("\n") + 1
                search_cursor = last_pos + len(grp[-1])
            else:
                body = " ".join(grp)
                start_line = 1
                end_line = max(1, len(doc.content.splitlines()))

            chunks.append(
                Chunk(
                    chunk_id=f"{doc.doc_id}::sem{idx:03d}",
                    doc_id=doc.doc_id,
                    tenant_id=doc.tenant_id,
                    title=doc.title,
                    section_path=doc.title,
                    content=body,
                    index_text=f"[上下文路径: {doc.title}]\n{body}",
                    start_line=start_line,
                    end_line=end_line,
                    acl_roles=doc.acl_roles,
                    updated_at=doc.updated_at,
                    taint_level=doc.taint_level,
                    metadata={**doc.metadata, "chunk_strategy": "semantic"},
                )
            )
        return chunks
