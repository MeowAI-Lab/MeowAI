"""6-Step Deterministic Retrieval Rerank Pipeline (Ch 6 / Ch 22).

Pipeline order (strictly enforced):
1. Multi-channel candidate fusion via weighted RRF (k=60).
2. Cross-encoder / reranker scoring.
3. Recency Decay — applied STRICTLY BEFORE Top-K cut so newer policies beat stale ones.
4. MMR diversity deduplication (prevents single section flooding Top-K).
5. LongContextReorder — places highest-relevance chunks at start & end (anti-Lost-in-the-Middle).
6. Absolute Score Floor Gate — drops low-relevance noise so LLM refuses instead of hallucinating.
"""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import UTC, datetime

from meowrag.domain.models import RetrievedEvidence
from meowrag.domain.protocols import RerankerProvider
from meowrag.gateway.mock_provider import _tokenize_cjk_and_words


def rrf_fuse(
    ranked_lists: list[tuple[float, list[RetrievedEvidence]]],
    *,
    rrf_k: int = 60,
) -> list[RetrievedEvidence]:
    """Step 1: Weighted Reciprocal Rank Fusion across multiple recall channels."""
    scores: dict[str, float] = defaultdict(float)
    best_item: dict[str, RetrievedEvidence] = {}
    engines: dict[str, set[str]] = defaultdict(set)

    for weight, items in ranked_lists:
        for rank, ev in enumerate(items, start=1):
            cid = ev.chunk.chunk_id
            scores[cid] += weight / (rrf_k + rank)
            engines[cid].add(ev.source_engine)
            if cid not in best_item or ev.score > best_item[cid].score:
                best_item[cid] = ev

    if not scores:
        return []
    max_s = max(scores.values()) or 1.0
    fused = [
        best_item[cid].model_copy(
            update={
                "score": round(raw / max_s, 6),
                "source_engine": "+".join(sorted(engines[cid])),
            }
        )
        for cid, raw in scores.items()
    ]
    fused.sort(key=lambda e: e.score, reverse=True)
    return fused


def apply_recency_decay(
    items: list[RetrievedEvidence],
    *,
    half_life_days: float = 365.0,
    min_floor: float = 0.70,
    now: datetime | None = None,
) -> list[RetrievedEvidence]:
    """Step 3: Apply exponential recency decay BEFORE Top-K cut."""
    ref_time = now or datetime.now(UTC)
    decayed: list[RetrievedEvidence] = []
    for ev in items:
        age_days = max(0.0, (ref_time - ev.chunk.updated_at).total_seconds() / 86400.0)
        decay = min_floor + (1.0 - min_floor) * math.exp(-math.log(2) * age_days / max(1.0, half_life_days))
        decayed.append(ev.model_copy(update={"score": round(ev.score * decay, 6)}))
    decayed.sort(key=lambda e: e.score, reverse=True)
    return decayed


def mmr_select(
    items: list[RetrievedEvidence],
    *,
    top_k: int,
    lambda_mult: float = 0.75,
) -> list[RetrievedEvidence]:
    """Step 4: Maximal Marginal Relevance (Jaccard lexical diversity) selection."""
    if len(items) <= 1 or top_k <= 0:
        return items[:top_k]

    token_sets = [set(_tokenize_cjk_and_words(e.chunk.content)) for e in items]
    selected_indices: list[int] = [0]
    remaining = list(range(1, len(items)))

    while remaining and len(selected_indices) < top_k:
        best_idx = remaining[0]
        best_mmr = -1e9
        for idx in remaining:
            rel = items[idx].score
            max_sim = 0.0
            for sel in selected_indices:
                a, b = token_sets[idx], token_sets[sel]
                sim = (len(a & b) / len(a | b)) if (a or b) else 0.0
                if sim > max_sim:
                    max_sim = sim
            mmr = lambda_mult * rel - (1.0 - lambda_mult) * max_sim
            if mmr > best_mmr:
                best_mmr = mmr
                best_idx = idx
        selected_indices.append(best_idx)
        remaining.remove(best_idx)

    return [items[i] for i in selected_indices]


def long_context_reorder(items: list[RetrievedEvidence]) -> list[RetrievedEvidence]:
    """Step 5: Anti-Lost-in-the-Middle ordering (highest relevance at start & end, lower in middle).

    Input `items` MUST be sorted descending by score: [0, 1, 2, 3, 4, 5] -> [0, 2, 4, 5, 3, 1].
    """
    if len(items) <= 2:
        return list(items)
    front: list[RetrievedEvidence] = []
    back: list[RetrievedEvidence] = []
    for idx, item in enumerate(items):
        if idx % 2 == 0:
            front.append(item)
        else:
            back.append(item)
    back.reverse()
    return front + back


class SixStepRerankPipeline:
    """Full 6-step deterministic rerank & anti-noise pipeline."""

    def __init__(
        self,
        reranker: RerankerProvider,
        *,
        rrf_k: int = 60,
        recency_half_life_days: float = 365.0,
        mmr_lambda: float = 0.75,
        score_floor: float = 0.12,
        enable_long_context_reorder: bool = True,
    ) -> None:
        self._reranker = reranker
        self._rrf_k = rrf_k
        self._half_life = recency_half_life_days
        self._mmr_lambda = mmr_lambda
        self._score_floor = score_floor
        self._enable_lcr = enable_long_context_reorder

    async def execute(
        self,
        query: str,
        channels: list[tuple[float, list[RetrievedEvidence]]],
        *,
        top_k: int = 6,
        now: datetime | None = None,
    ) -> list[RetrievedEvidence]:
        # Step 1: Weighted RRF Fusion
        fused = rrf_fuse(channels, rrf_k=self._rrf_k)
        if not fused:
            return []

        # Step 2: Cross-Encoder Reranking (keep wider pool before Recency Decay & MMR!)
        candidate_pool_size = max(top_k * 3, 18)
        reranked = await self._reranker.rerank(query, fused[:candidate_pool_size], top_k=candidate_pool_size)

        # Step 3: Recency Decay BEFORE Top-K Cut
        decayed = apply_recency_decay(reranked, half_life_days=self._half_life, now=now)

        # Step 6a: Score Floor Gate (drop noise before MMR/reordering; WeKnora pre_boost_score invariant!)
        above_floor = [
            e
            for e in decayed
            if min(e.score, float(e.chunk.metadata.get("pre_boost_score", e.score))) >= self._score_floor
        ]
        if not above_floor:
            return []

        # Step 4: MMR Diversity Selection down to top_k
        diverse = mmr_select(above_floor, top_k=top_k, lambda_mult=self._mmr_lambda)

        # Step 5: LongContextReorder (anti-Lost-in-the-Middle)
        if self._enable_lcr:
            return long_context_reorder(diverse)
        return diverse
