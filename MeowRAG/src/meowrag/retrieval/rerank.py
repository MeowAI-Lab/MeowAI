"""6-Step Deterministic Retrieval Rerank & Post-Retrieval Purification Pipeline (Ch 6 / Ch 22 / Stage 5).

Strict execution order:
0. Multi-channel candidate fusion via weighted RRF (`k=60`).
1. [Optional Pre-Rerank] Content deduplication / coarse pool compression (`deduplicate_candidates`).
2. [Core Hub] Cross-Encoder / ColBERT reranking with timeout + 3-strike circuit breaker fallback.
3. [Score Calibration] UTC-safe Recency Decay applied STRICTLY BEFORE Top-K cut (with `recency_exempt`).
   + Absolute Score Floor Gate (NaN-safe `pre_boost_score` + degraded raw-signal check).
4. [Refinement Mode] Either `mmr` (hybrid embedding+lexical diversity + per-doc cap) OR `rse`
   (Relevant Segment Extraction contiguous stitching for long contracts/reports).
5. [On-Demand Slimming] Citation-safe Extractive Contextual Compression when tokens > trigger budget.
6. [Final Ordering] LongContextReorder (anti-Lost-in-the-Middle).
"""

from __future__ import annotations

import asyncio
import math
import time
from collections import defaultdict
from datetime import UTC, datetime
from typing import Literal

from meowrag.domain.models import RetrievedEvidence
from meowrag.domain.protocols import RerankerProvider
from meowrag.retrieval.post_retrieval import (
    compress_evidence_context,
    deduplicate_candidates,
    extract_relevant_segments,
    mmr_select_hybrid,
)

RefinementMode = Literal["mmr", "rse"]


def rrf_fuse(
    ranked_lists: list[tuple[float, list[RetrievedEvidence]]],
    *,
    rrf_k: int = 60,
) -> list[RetrievedEvidence]:
    """Step 0: Weighted Reciprocal Rank Fusion across multiple recall channels."""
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
    """Step 3: Apply UTC-safe exponential recency decay BEFORE Top-K cut (respects `recency_exempt`)."""
    ref_time = now or datetime.now(UTC)
    if ref_time.tzinfo is None:
        ref_time = ref_time.replace(tzinfo=UTC)
    safe_floor = max(0.0, min(1.0, float(min_floor)))
    decayed: list[RetrievedEvidence] = []
    for ev in items:
        if ev.chunk.metadata.get("recency_exempt") is True:
            decayed.append(ev)
            continue
        updated = ev.chunk.updated_at
        if updated.tzinfo is None:
            updated = updated.replace(tzinfo=UTC)
        age_days = max(0.0, (ref_time - updated).total_seconds() / 86400.0)
        decay = safe_floor + (1.0 - safe_floor) * math.exp(
            -math.log(2) * age_days / max(1.0, half_life_days)
        )
        decayed.append(ev.model_copy(update={"score": round(ev.score * decay, 6)}))
    decayed.sort(key=lambda e: e.score, reverse=True)
    return decayed


def mmr_select(
    items: list[RetrievedEvidence],
    *,
    top_k: int,
    lambda_mult: float = 0.75,
    max_chunks_per_doc: int | None = None,
) -> list[RetrievedEvidence]:
    """Step 4A: Maximal Marginal Relevance (hybrid embedding cosine + lexical Jaccard)."""
    return mmr_select_hybrid(
        items,
        top_k=top_k,
        lambda_mult=lambda_mult,
        max_chunks_per_doc=max_chunks_per_doc,
    )


def long_context_reorder(items: list[RetrievedEvidence]) -> list[RetrievedEvidence]:
    """Step 6: Anti-Lost-in-the-Middle ordering (highest relevance at start & end, lower in middle).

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
    """Full 6-step deterministic rerank & post-retrieval purification pipeline."""

    def __init__(
        self,
        reranker: RerankerProvider,
        *,
        rrf_k: int = 60,
        rerank_candidate_pool: int | None = None,
        enable_pre_rerank_dedup: bool = True,
        pre_rerank_dedup_threshold: float = 0.92,
        enable_recency_decay: bool = True,
        recency_half_life_days: float = 365.0,
        recency_min_floor: float = 0.70,
        refinement_mode: RefinementMode = "mmr",
        mmr_lambda: float = 0.75,
        max_chunks_per_doc: int | None = None,
        rse_irrelevant_penalty: float = 0.20,
        rse_max_gap_lines: int = 8,
        enable_contextual_compression: bool = False,
        compression_trigger_tokens: int = 6000,
        compression_target_ratio: float = 0.55,
        score_floor: float = 0.12,
        enable_long_context_reorder: bool = True,
        rerank_timeout_seconds: float = 5.0,
        circuit_failure_threshold: int = 3,
        circuit_recovery_seconds: float = 30.0,
    ) -> None:
        self._reranker = reranker
        self._rrf_k = rrf_k
        self._rerank_candidate_pool = (
            max(1, int(rerank_candidate_pool)) if rerank_candidate_pool is not None else None
        )
        self._enable_pre_dedup = enable_pre_rerank_dedup
        self._pre_dedup_threshold = pre_rerank_dedup_threshold
        self._enable_recency_decay = enable_recency_decay
        self._half_life = recency_half_life_days
        self._recency_min_floor = recency_min_floor
        self._refinement_mode: RefinementMode = refinement_mode
        self._mmr_lambda = mmr_lambda
        self._max_chunks_per_doc = max_chunks_per_doc
        self._rse_penalty = rse_irrelevant_penalty
        self._rse_max_gap = rse_max_gap_lines
        self._enable_compression = enable_contextual_compression
        self._compression_trigger_tokens = max(100, int(compression_trigger_tokens))
        self._compression_ratio = compression_target_ratio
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
        meta = ev.chunk.metadata
        raw_pre = meta.get("pre_boost_score")
        if raw_pre is not None:
            try:
                pre_val = float(raw_pre)
            except (TypeError, ValueError):
                return 0.0
            if not math.isfinite(pre_val):
                return 0.0
            return min(score, pre_val)

        # Stage 5A.1: When reranker degrades to batch-normalized RRF (top-1 == 1.0), check
        # unnormalized raw recall signals (`raw_dense_cosine` / `raw_lexical_score`) if present!
        if meta.get("rerank_degraded") is True:
            raw_signals: list[float] = []
            for key in ("raw_dense_cosine", "raw_lexical_score"):
                val = meta.get(key)
                if val is not None:
                    try:
                        fval = float(val)
                        if math.isfinite(fval):
                            raw_signals.append(max(0.0, fval))
                    except (TypeError, ValueError):
                        continue
            if raw_signals:
                return min(score, max(raw_signals))
        return score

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

        # Step 0: Weighted RRF Fusion
        fused = rrf_fuse(channels, rrf_k=self._rrf_k)
        if not fused:
            self._last_degraded = False
            self._last_degraded_reason = None
            return [], False, None

        # Step ①: Optional Pre-Rerank Content Deduplication to trim duplicate compute before Cross-Encoder
        candidate_pool_size = (
            self._rerank_candidate_pool
            if self._rerank_candidate_pool is not None
            else max(top_k * 3, 18)
        )
        if self._enable_pre_dedup:
            candidates = deduplicate_candidates(
                fused,
                similarity_threshold=self._pre_dedup_threshold,
                max_candidates=candidate_pool_size,
            )
        else:
            candidates = fused[:candidate_pool_size]

        # Step ②: Cross-Encoder / Late-Interaction Reranking with timeout + circuit-breaker RRF fallback
        now_mono = time.monotonic()
        if now_mono < self._circuit_open_until:
            degraded = True
            degraded_reason = "rerank_circuit_open"
            reranked = self._tag_degraded(candidates, degraded_reason)
        else:
            try:
                reranked = await asyncio.wait_for(
                    self._reranker.rerank(query, candidates, top_k=len(candidates)),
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

        # Step ③: Recency Decay STRICTLY BEFORE Top-K Cut
        decayed = (
            apply_recency_decay(
                reranked,
                half_life_days=self._half_life,
                min_floor=self._recency_min_floor,
                now=now,
            )
            if self._enable_recency_decay
            else list(reranked)
        )

        # Absolute Score Floor Gate (NaN-safe pre_boost_score + degraded raw-signal check)
        above_floor = [
            e for e in decayed if self._effective_floor_score(e) >= self._score_floor
        ]
        if not above_floor:
            return [], degraded, degraded_reason

        # Step ④: Refinement Mode — MMR diversity vs RSE contiguous long-segment stitching
        if self._refinement_mode == "rse":
            refined = extract_relevant_segments(
                above_floor,
                top_k=top_k,
                irrelevant_chunk_penalty=self._rse_penalty,
                max_gap_lines=self._rse_max_gap,
            )
        else:
            refined = mmr_select(
                above_floor,
                top_k=top_k,
                lambda_mult=self._mmr_lambda,
                max_chunks_per_doc=self._max_chunks_per_doc,
            )

        # Step ⑤: On-Demand Citation-Safe Extractive Contextual Compression
        purified = (
            compress_evidence_context(
                query,
                refined,
                trigger_tokens=self._compression_trigger_tokens,
                target_ratio=self._compression_ratio,
            )
            if self._enable_compression
            else refined
        )

        # Step ⑥: LongContextReorder (zero-compute anti-Lost-in-the-Middle)
        ordered = long_context_reorder(purified) if self._enable_lcr else purified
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
