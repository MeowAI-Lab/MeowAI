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

import asyncio
import math
import time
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
        rerank_timeout_seconds: float = 5.0,
        circuit_failure_threshold: int = 3,
        circuit_recovery_seconds: float = 30.0,
    ) -> None:
        self._reranker = reranker
        self._rrf_k = rrf_k
        self._half_life = recency_half_life_days
        self._mmr_lambda = mmr_lambda
        self._score_floor = score_floor
        self._enable_lcr = enable_long_context_reorder
        self._rerank_timeout = max(0.01, float(rerank_timeout_seconds))
        self._circuit_failure_threshold = max(1, int(circuit_failure_threshold))
        self._circuit_recovery_seconds = max(0.1, float(circuit_recovery_seconds))
        self._consecutive_failures: int = 0
        self._circuit_open_until: float = 0.0
        self._last_degraded: bool = False
        self._last_degraded_reason: str | None = None

    @property
    def last_degraded(self) -> bool:
        return self._last_degraded

    @property
    def last_degraded_reason(self) -> str | None:
        return self._last_degraded_reason

    @property
    def circuit_open(self) -> bool:
        return time.monotonic() < self._circuit_open_until

    @staticmethod
    def _tag_degraded(items: list[RetrievedEvidence], reason: str) -> list[RetrievedEvidence]:
        tagged: list[RetrievedEvidence] = []
        for ev in items:
            new_meta = dict(ev.chunk.metadata)
            new_meta["rerank_degraded"] = True
            new_meta["rerank_fallback_reason"] = reason
            tagged.append(
                ev.model_copy(
                    update={
                        "chunk": ev.chunk.model_copy(update={"metadata": new_meta}),
                    }
                )
            )
        return tagged

    @staticmethod
    def _effective_floor_score(ev: RetrievedEvidence) -> float:
        score = float(ev.score) if math.isfinite(ev.score) else 0.0
        raw_pre = ev.chunk.metadata.get("pre_boost_score")
        if raw_pre is None:
            return score
        try:
            pre_val = float(raw_pre)
        except (TypeError, ValueError):
            return 0.0
        if not math.isfinite(pre_val):
            return 0.0
        return min(score, pre_val)

    async def execute_with_status(
        self,
        query: str,
        channels: list[tuple[float, list[RetrievedEvidence]]],
        *,
        top_k: int = 6,
        now: datetime | None = None,
    ) -> tuple[list[RetrievedEvidence], bool, str | None]:
        """Stateless per-call rerank returning `(results, degraded, degraded_reason)`."""
        degraded = False
        degraded_reason: str | None = None

        # Step 1: Weighted RRF Fusion
        fused = rrf_fuse(channels, rrf_k=self._rrf_k)
        if not fused:
            self._last_degraded = False
            self._last_degraded_reason = None
            return [], False, None

        # Step 2: Cross-Encoder Reranking with timeout + circuit-breaker graceful fallback to RRF
        candidate_pool_size = max(top_k * 3, 18)
        candidates = fused[:candidate_pool_size]
        now_mono = time.monotonic()
        if now_mono < self._circuit_open_until:
            degraded = True
            degraded_reason = "rerank_circuit_open"
            reranked = self._tag_degraded(candidates, degraded_reason)
        else:
            try:
                reranked = await asyncio.wait_for(
                    self._reranker.rerank(query, candidates, top_k=candidate_pool_size),
                    timeout=self._rerank_timeout,
                )
                self._consecutive_failures = 0
                self._circuit_open_until = 0.0
            except Exception as exc:
                self._consecutive_failures += 1
                if self._consecutive_failures >= self._circuit_failure_threshold:
                    self._circuit_open_until = time.monotonic() + self._circuit_recovery_seconds
                degraded = True
                degraded_reason = f"rerank_fallback:{type(exc).__name__}"
                reranked = self._tag_degraded(candidates, degraded_reason)

        self._last_degraded = degraded
        self._last_degraded_reason = degraded_reason

        # Step 3: Recency Decay BEFORE Top-K Cut
        decayed = apply_recency_decay(reranked, half_life_days=self._half_life, now=now)

        # Step 6a: Score Floor Gate (drop noise before MMR/reordering; NaN-safe pre_boost_score invariant!)
        above_floor = [
            e for e in decayed if self._effective_floor_score(e) >= self._score_floor
        ]
        if not above_floor:
            return [], degraded, degraded_reason

        # Step 4: MMR Diversity Selection down to top_k
        diverse = mmr_select(above_floor, top_k=top_k, lambda_mult=self._mmr_lambda)

        # Step 5: LongContextReorder (anti-Lost-in-the-Middle)
        ordered = long_context_reorder(diverse) if self._enable_lcr else diverse
        return ordered, degraded, degraded_reason

    async def execute(
        self,
        query: str,
        channels: list[tuple[float, list[RetrievedEvidence]]],
        *,
        top_k: int = 6,
        now: datetime | None = None,
    ) -> list[RetrievedEvidence]:
        results, _degraded, _reason = await self.execute_with_status(
            query, channels, top_k=top_k, now=now
        )
        return results
