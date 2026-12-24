"""Stage 5 (Phase 5B): Post-Retrieval Purification Primitives.

Implements the strict, opt-in post-retrieval purification toolkit:
1. `deduplicate_candidates` (Step ① Pre-Rerank Dedup / Coarse MMR): collapses exact and
   near-duplicate chunks across documents BEFORE sending to Cross-Encoder to save latency/cost.
2. `mmr_select_hybrid` (Step ④A): Maximal Marginal Relevance combining embedding cosine similarity
   (when available) with lexical Jaccard plus optional `max_chunks_per_doc` anti-flooding cap.
3. `extract_relevant_segments` (Step ④B — RSE / Relevant Segment Extraction): dynamically stitches
   contiguous high-density chunk clusters from the same document for long contracts & reports
   without mutating verbatim source text.
4. `compress_evidence_context` (Step ⑤ — Citation-Safe Extractive Contextual Compression):
   triggered only when total evidence tokens exceed `trigger_tokens`; selects verbatim query-relevant
   sentences into `chunk.metadata["compressed_content"]` while keeping full `chunk.content` intact
   so `VerbatimCitationGate` passes 100% and `kb_fetch("chunk://N")` can still inspect full text.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import defaultdict
from collections.abc import Callable
from typing import Any

from meowrag.domain.models import RetrievedEvidence
from meowrag.gateway.mock_provider import _tokenize_cjk_and_words

SentenceScorer = Callable[[str, str], float]

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[。！？!?\n])\s+|(?<=\.)\s+(?=[A-Z0-9\u4e00-\u9fff])")
_EXACT_SYMBOL_RE = re.compile(
    r"(?:\b[A-Z]{2,}(?:-[A-Z0-9]+)+\b|\b(?:ORD|ERR|SKU|ITEM|TK)[-_]?[A-Z0-9]{2,}\b|\bv\d+(?:\.\d+){1,2}\b)",
    re.IGNORECASE,
)
_NUMERIC_TOKEN_RE = re.compile(r"\d+(?:\.\d+)?")


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return max(0.0, min(1.0, dot / (na * nb)))


def _jaccard_similarity(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def _chunk_pair_similarity(
    ev_a: RetrievedEvidence,
    tok_a: set[str],
    ev_b: RetrievedEvidence,
    tok_b: set[str],
) -> float:
    """Compute hybrid similarity: 0.70*cosine + 0.30*jaccard when embeddings match, else jaccard."""
    lex = _jaccard_similarity(tok_a, tok_b)
    emb_a = ev_a.chunk.embedding
    emb_b = ev_b.chunk.embedding
    if emb_a is not None and emb_b is not None and len(emb_a) == len(emb_b) and emb_a:
        cos = _cosine_similarity(emb_a, emb_b)
        return 0.70 * cos + 0.30 * lex
    return lex


def _canonical_content_hash(text: str) -> str:
    compact = re.sub(r"\s+", " ", text).strip().lower()
    return hashlib.sha256(compact.encode("utf-8")).hexdigest()


def estimate_evidence_tokens(items: list[RetrievedEvidence]) -> int:
    """Fast conservative token estimate for triggering Step ⑤ Contextual Compression."""
    total = 0
    for ev in items:
        text = ev.chunk.content
        cjk_chars = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
        ascii_chars = max(0, len(text) - cjk_chars)
        total += max(1, int(cjk_chars * 1.3 + ascii_chars / 3.5))
    return total


# ---------------------------------------------------------------------------
# Step ①: Pre-Rerank Content Deduplication / Coarse Pool Compression
# ---------------------------------------------------------------------------


def deduplicate_candidates(
    items: list[RetrievedEvidence],
    *,
    similarity_threshold: float = 0.92,
    max_candidates: int | None = None,
) -> list[RetrievedEvidence]:
    """Drop exact & near-duplicate chunks BEFORE Cross-Encoder reranking to save compute.

    Safety invariants:
    - Numeric-fact guard: two chunks containing different numbers (e.g., '3 年质保' vs '5 年质保')
      are NEVER collapsed as near-duplicates so version updates / conflicting clauses reach
      Rerank & Recency Decay intact!
    - Freshness preference: on exact content-hash match, preserves the higher score while
      adopting the fresher `updated_at` copy.
    """
    if len(items) <= 1:
        return list(items)

    safe_threshold = max(0.5, min(1.0, float(similarity_threshold)))
    kept: list[RetrievedEvidence] = []
    kept_tokens: list[set[str]] = []
    kept_numbers: list[tuple[str, ...]] = []
    seen_hashes: dict[str, int] = {}

    for ev in items:
        h = _canonical_content_hash(ev.chunk.content)
        if h in seen_hashes:
            pos = seen_hashes[h]
            prev = kept[pos]
            merged_eng = "+".join(sorted({*prev.source_engine.split("+"), ev.source_engine}))
            # Prefer meaningfully fresher chunk metadata (>= 60s newer) on exact content duplicate
            prev_ts = prev.chunk.updated_at.timestamp()
            ev_ts = ev.chunk.updated_at.timestamp()
            chosen_chunk = ev.chunk if (ev_ts - prev_ts) >= 60.0 else prev.chunk
            kept[pos] = prev.model_copy(
                update={
                    "chunk": chosen_chunk,
                    "score": max(prev.score, ev.score),
                    "source_engine": merged_eng,
                }
            )
            continue

        tok = set(_tokenize_cjk_and_words(ev.chunk.content))
        nums = tuple(_NUMERIC_TOKEN_RE.findall(ev.chunk.content))
        dup_pos: int | None = None
        for idx, prev in enumerate(kept):
            # Never collapse chunks with differing numeric facts (e.g. policy version/limit updates)
            if nums != kept_numbers[idx]:
                continue
            if _chunk_pair_similarity(ev, tok, prev, kept_tokens[idx]) >= safe_threshold:
                dup_pos = idx
                break

        if dup_pos is not None:
            if ev.source_engine not in kept[dup_pos].source_engine:
                merged_eng = "+".join(
                    sorted({*kept[dup_pos].source_engine.split("+"), ev.source_engine})
                )
                kept[dup_pos] = kept[dup_pos].model_copy(update={"source_engine": merged_eng})
            continue

        seen_hashes[h] = len(kept)
        kept.append(ev)
        kept_tokens.append(tok)
        kept_numbers.append(nums)
        if max_candidates is not None and len(kept) >= max_candidates:
            break

    return kept


# ---------------------------------------------------------------------------
# Step ④A: Hybrid Semantic/Lexical MMR with Optional Per-Document Cap
# ---------------------------------------------------------------------------


def mmr_select_hybrid(
    items: list[RetrievedEvidence],
    *,
    top_k: int,
    lambda_mult: float = 0.75,
    max_chunks_per_doc: int | None = None,
) -> list[RetrievedEvidence]:
    """Maximal Marginal Relevance using embedding cosine (when available) + lexical Jaccard."""
    if len(items) <= 1 or top_k <= 0:
        return items[:top_k]

    cap = max(1, int(max_chunks_per_doc)) if max_chunks_per_doc is not None else None
    token_sets = [set(_tokenize_cjk_and_words(e.chunk.content)) for e in items]
    selected_indices: list[int] = [0]
    doc_counts: dict[str, int] = defaultdict(int)
    doc_counts[items[0].chunk.doc_id] += 1
    remaining = list(range(1, len(items)))

    while remaining and len(selected_indices) < top_k:
        eligible = (
            [idx for idx in remaining if doc_counts[items[idx].chunk.doc_id] < cap]
            if cap is not None
            else remaining
        )
        if not eligible:
            break
        best_idx = eligible[0]
        best_mmr = -1e9
        for idx in eligible:
            rel = items[idx].score
            max_sim = 0.0
            for sel in selected_indices:
                sim = _chunk_pair_similarity(items[idx], token_sets[idx], items[sel], token_sets[sel])
                if sim > max_sim:
                    max_sim = sim
            mmr = lambda_mult * rel - (1.0 - lambda_mult) * max_sim
            if mmr > best_mmr:
                best_mmr = mmr
                best_idx = idx
        selected_indices.append(best_idx)
        doc_counts[items[best_idx].chunk.doc_id] += 1
        remaining.remove(best_idx)

    return [items[i] for i in selected_indices]


# ---------------------------------------------------------------------------
# Step ④B: RSE (Relevant Segment Extraction) for Long Contracts / Reports
# ---------------------------------------------------------------------------


def extract_relevant_segments(
    items: list[RetrievedEvidence],
    *,
    top_k: int,
    irrelevant_chunk_penalty: float = 0.20,
    max_gap_lines: int = 8,
    max_segment_chunks: int = 4,
    max_segment_chars: int = 3600,
) -> list[RetrievedEvidence]:
    """Dynamically stitch adjacent high-density chunks from the same document into coherent segments.

    Preserves exact verbatim text from each constituent chunk in ascending line order so
    `VerbatimCitationGate` continues to verify every verbatim substring cleanly.
    """
    if len(items) <= 1 or top_k <= 0:
        return items[:top_k]

    penalty = max(0.0, float(irrelevant_chunk_penalty))
    by_doc: dict[tuple[str, str], list[RetrievedEvidence]] = defaultdict(list)
    for ev in items:
        by_doc[(ev.chunk.tenant_id, ev.chunk.doc_id)].append(ev)

    stitched_candidates: list[tuple[float, RetrievedEvidence]] = []

    for (_tenant_id, _doc_id), doc_evs in by_doc.items():
        # Sort chunks within the document by line offset
        ordered = sorted(doc_evs, key=lambda e: (e.chunk.start_line, e.chunk.end_line, e.chunk.chunk_id))
        # Group into contiguous clusters where line gap <= max_gap_lines
        clusters: list[list[RetrievedEvidence]] = []
        current: list[RetrievedEvidence] = [ordered[0]]
        for ev in ordered[1:]:
            prev = current[-1]
            line_gap = ev.chunk.start_line - prev.chunk.end_line
            can_merge = (
                line_gap <= max_gap_lines
                and len(current) < max_segment_chunks
                and sum(len(x.chunk.content) for x in current) + len(ev.chunk.content) <= max_segment_chars
                and ev.chunk.acl_roles == prev.chunk.acl_roles
            )
            if can_merge:
                current.append(ev)
            else:
                clusters.append(current)
                current = [ev]
        clusters.append(current)

        for cluster in clusters:
            if len(cluster) == 1:
                ev0 = cluster[0]
                stitched_candidates.append((ev0.score, ev0))
                continue

            # Classic RSE maximum-density sub-segment selection inside the contiguous cluster
            best_val = -1e9
            best_slice = cluster
            n = len(cluster)
            for i in range(n):
                running = 0.0
                for j in range(i, n):
                    running += cluster[j].score - penalty
                    if running > best_val:
                        best_val = running
                        best_slice = cluster[i : j + 1]

            if len(best_slice) == 1:
                stitched_candidates.append((best_slice[0].score, best_slice[0]))
                continue

            anchor = max(best_slice, key=lambda e: e.score)
            merged_content = "\n\n".join(e.chunk.content for e in best_slice)
            merged_start = min(e.chunk.start_line for e in best_slice)
            merged_end = max(e.chunk.end_line for e in best_slice)
            merged_meta: dict[str, Any] = dict(anchor.chunk.metadata)
            merged_meta["rse_stitched"] = True
            merged_meta["rse_segment_count"] = len(best_slice)
            merged_meta["rse_constituent_chunk_ids"] = [e.chunk.chunk_id for e in best_slice]
            # Preserve strictest pre_boost_score if present on anchor
            merged_chunk = anchor.chunk.model_copy(
                update={
                    "content": merged_content,
                    "start_line": merged_start,
                    "end_line": merged_end,
                    "metadata": merged_meta,
                }
            )
            # Segment priority blends peak score + modest cluster density bonus, bounded to [0, 1]
            peak_score = max(e.score for e in best_slice)
            density_bonus = min(0.08, max(0.0, best_val - (peak_score - penalty)) * 0.05)
            final_score = round(min(1.0, peak_score + density_bonus), 6)
            stitched_ev = RetrievedEvidence(
                chunk=merged_chunk,
                score=final_score,
                source_engine=f"{anchor.source_engine}+rse",
            )
            stitched_candidates.append((final_score, stitched_ev))

    stitched_candidates.sort(key=lambda pair: pair[0], reverse=True)
    return [ev for _, ev in stitched_candidates[:top_k]]


# ---------------------------------------------------------------------------
# Step ⑤: Citation-Safe Extractive Contextual Compression
# ---------------------------------------------------------------------------


def _split_verbatim_sentences(text: str) -> list[str]:
    parts = [p.strip() for p in _SENTENCE_SPLIT_RE.split(text) if p and p.strip()]
    if len(parts) <= 1 and "\n" in text:
        parts = [line.strip() for line in text.splitlines() if line.strip()]
    return parts or ([text.strip()] if text.strip() else [])


def compress_evidence_context(
    query: str,
    items: list[RetrievedEvidence],
    *,
    trigger_tokens: int = 6000,
    target_ratio: float = 0.55,
    min_sentences_per_chunk: int = 2,
    force: bool = False,
    sentence_scorer: SentenceScorer | None = None,
) -> list[RetrievedEvidence]:
    """Extractive verbatim sentence compression triggered only when evidence exceeds token budget.

    CRITICAL INVARIANT:
    NEVER rewrites or mutates `chunk.content`. Writes the selected verbatim sentences into
    `chunk.metadata["compressed_content"]` so:
    1. Every sentence shown to the LLM is an EXACT verbatim substring of `chunk.content`;
    2. `VerbatimCitationGate` verifies LLM citations against `chunk.content` with 100% fidelity;
    3. `kb_fetch("chunk://N")` can still inspect the full uncompressed chunk on demand.
    """
    if not items:
        return []
    total_tokens = estimate_evidence_tokens(items)
    if not force and total_tokens <= trigger_tokens:
        return list(items)

    q_tokens = set(_tokenize_cjk_and_words(query))
    exact_symbols = {m.group(0).lower() for m in _EXACT_SYMBOL_RE.finditer(query)}
    ratio = max(0.2, min(0.95, float(target_ratio)))

    compressed: list[RetrievedEvidence] = []
    for ev in items:
        sentences = _split_verbatim_sentences(ev.chunk.content)
        if len(sentences) <= min_sentences_per_chunk:
            compressed.append(ev)
            continue

        keep_n = max(min_sentences_per_chunk, min(len(sentences), math.ceil(len(sentences) * ratio)))
        scored: list[tuple[float, int, str]] = []
        for idx, sent in enumerate(sentences):
            if sentence_scorer is not None:
                s_score = float(sentence_scorer(query, sent))
            else:
                s_toks = set(_tokenize_cjk_and_words(sent))
                overlap = (len(q_tokens & s_toks) / max(1, len(q_tokens))) if q_tokens else 0.0
                lowered = sent.lower()
                sym_boost = 0.5 if any(sym in lowered for sym in exact_symbols) else 0.0
                # Slight prior for heading/lead sentence
                lead_prior = 0.08 if idx == 0 else 0.0
                s_score = overlap + sym_boost + lead_prior
            scored.append((s_score, idx, sent))

        scored.sort(key=lambda triple: (-triple[0], triple[1]))
        chosen = sorted(scored[:keep_n], key=lambda triple: triple[1])
        compressed_text = "\n…\n".join(sent for _, _, sent in chosen)
        if len(compressed_text) >= len(ev.chunk.content):
            compressed.append(ev)
            continue

        new_meta = dict(ev.chunk.metadata)
        new_meta["compressed_content"] = compressed_text
        new_meta["context_compressed"] = True
        new_meta["compression_original_chars"] = len(ev.chunk.content)
        new_meta["compression_retained_chars"] = len(compressed_text)
        compressed.append(
            ev.model_copy(update={"chunk": ev.chunk.model_copy(update={"metadata": new_meta})})
        )

    return compressed
