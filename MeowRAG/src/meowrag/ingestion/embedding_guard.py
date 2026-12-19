"""Embedding safety guards: startup ping probe & LightRAG 8-probe Vector-Space Provenance Gate."""

from __future__ import annotations

import math
from dataclasses import dataclass

from meowrag.domain.errors import EmbeddingDimensionMismatchError, VectorSpaceProvenanceError
from meowrag.domain.protocols import EmbeddingProvider
from meowrag.storage.memory_store import _cosine_similarity

DEFAULT_PROVENANCE_PROBES: tuple[str, ...] = (
    "enterprise policy compliance governance checklist",
    "system architecture availability reliability threshold",
    "service level agreement incident response window",
    "role based access control tenant isolation verification",
    "root cause diagnostic troubleshooting runbook steps",
    "data retention privacy redaction audit trail",
    "authentication token lifecycle expiration rotation",
    "usage metering quota budget ledger reconciliation",
)


@dataclass(frozen=True, slots=True)
class VectorSpaceFingerprint:
    model_id: str
    dimension: int
    probe_vectors: tuple[tuple[float, ...], ...]


async def validate_finite_vectors(vectors: list[list[float]], *, expected_dim: int) -> None:
    for idx, vec in enumerate(vectors):
        if len(vec) != expected_dim:
            raise EmbeddingDimensionMismatchError(
                f"Vector at index {idx} has dimension {len(vec)}, expected {expected_dim}."
            )
        if not all(math.isfinite(v) for v in vec):
            raise EmbeddingDimensionMismatchError(f"Non-finite (NaN/Inf) value in embedding vector {idx}.")


class VectorSpaceProvenanceGate:
    """8-probe cosine provenance check blocking silent cross-model vector corruption (LightRAG)."""

    def __init__(
        self,
        *,
        probes: tuple[str, ...] = DEFAULT_PROVENANCE_PROBES,
        min_avg_cosine: float = 0.985,
    ) -> None:
        self._probes = probes
        self._min_sim = min_avg_cosine

    async def capture_fingerprint(self, provider: EmbeddingProvider) -> VectorSpaceFingerprint:
        vecs = await provider.embed(list(self._probes), role="document")
        await validate_finite_vectors(vecs, expected_dim=provider.dimension)
        return VectorSpaceFingerprint(
            model_id=provider.model_id,
            dimension=provider.dimension,
            probe_vectors=tuple(tuple(v) for v in vecs),
        )

    async def verify_compatible(
        self,
        provider: EmbeddingProvider,
        baseline: VectorSpaceFingerprint,
    ) -> float:
        if provider.dimension != baseline.dimension:
            raise EmbeddingDimensionMismatchError(
                f"Embedding dimension drift: active={provider.dimension}, baseline={baseline.dimension}"
            )
        current = await self.capture_fingerprint(provider)
        sims = [
            _cosine_similarity(list(a), list(b))
            for a, b in zip(current.probe_vectors, baseline.probe_vectors, strict=True)
        ]
        min_sim = min(sims)
        if min_sim < self._min_sim:
            raise VectorSpaceProvenanceError(
                f"Vector-Space Provenance Drift detected (min_cosine={min_sim:.4f} < {self._min_sim:.4f}) "
                f"between active='{provider.model_id}' and baseline='{baseline.model_id}'."
            )
        return min_sim
