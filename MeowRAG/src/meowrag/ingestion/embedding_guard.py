"""Embedding safety guards: startup ping probe & LightRAG 8-probe Vector-Space Provenance Gate."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any

from meowrag.domain.errors import EmbeddingDimensionMismatchError, VectorSpaceProvenanceError
from meowrag.domain.protocols import EmbeddingProvider
from meowrag.storage.memory_store import _cosine_similarity

_GENERATIVE_MODEL_RE = re.compile(
    r"(?:^|/)(?:deepseek-r1|deepseek-chat|deepseek-reasoner|gpt-4|gpt-3\.5|claude-|o1(?:-|$)|o3(?:-|$)|o4(?:-|$)|gemini-[0-9.]+-(?:pro|flash)|qwen[0-9.]*-max|llama-[0-9.]+-.*instruct)",
    re.IGNORECASE,
)


def assert_not_generative_embedding_model(model_id: str) -> None:
    """Fail-Fast guard blocking accidental assignment of chat/reasoning LLMs to the Embedding slot."""
    cleaned = model_id.strip()
    if not cleaned:
        raise VectorSpaceProvenanceError("Embedding model_id must not be empty.")
    lowered = cleaned.lower()
    if "embed" in lowered or "bge" in lowered or "e5-" in lowered or "gte-" in lowered:
        return
    if _GENERATIVE_MODEL_RE.search(cleaned):
        raise VectorSpaceProvenanceError(
            f"Refusing to use generative/reasoning model {model_id!r} as an EmbeddingProvider. "
            "Configure a dedicated embedding model (e.g. text-embedding-3-small, bge-m3, gemini-embedding-001)."
        )


async def validate_embedding_provider(
    provider: EmbeddingProvider,
    *,
    check_model_name: bool = True,
) -> None:
    """Startup 'ping' dimension Fail-Fast probe + finiteness + generative-model guard."""
    if check_model_name:
        assert_not_generative_embedding_model(provider.model_id)
    vecs = await provider.embed(["ping"], role="query")
    if len(vecs) != 1 or len(vecs[0]) != provider.dimension:
        actual = len(vecs[0]) if vecs else 0
        raise EmbeddingDimensionMismatchError(
            f"Embedding provider '{provider.model_id}' returned dimension {actual}, "
            f"expected {provider.dimension}."
        )
    if not all(math.isfinite(v) for v in vecs[0]):
        raise EmbeddingDimensionMismatchError(
            f"Embedding provider '{provider.model_id}' produced non-finite values on ping."
        )

DEFAULT_PROVENANCE_PROBES: tuple[str, ...] = (
    "enterprise policy compliance governance checklist",
    "system architecture availability reliability threshold",
    "service level agreement incident response window",
    "role based access control tenant isolation verification",
    "企业知识库多租户权限隔离与合规审计规范",
    "故障码 ERR-SYS-402 总线电压异常与标准排查步骤",
    "产品质保条款、售后退换货政策与服务响应时效",
    "def calculate_budget_limit(max_usd: float) -> bool: return max_usd > 0",
)


@dataclass(frozen=True, slots=True)
class VectorSpaceFingerprint:
    model_id: str
    dimension: int
    probe_vectors: tuple[tuple[float, ...], ...]
    query_probe_vectors: tuple[tuple[float, ...], ...] = ()

    def to_json(self) -> str:
        payload: dict[str, Any] = {
            "model_id": self.model_id,
            "dimension": self.dimension,
            "probe_vectors": [list(v) for v in self.probe_vectors],
        }
        if self.query_probe_vectors:
            payload["query_probe_vectors"] = [list(v) for v in self.query_probe_vectors]
        return json.dumps(payload, separators=(",", ":"))

    @classmethod
    def from_json(cls, raw: str) -> VectorSpaceFingerprint:
        data: dict[str, Any] = json.loads(raw)
        raw_q = data.get("query_probe_vectors") or []
        return cls(
            model_id=str(data["model_id"]),
            dimension=int(data["dimension"]),
            probe_vectors=tuple(tuple(float(x) for x in vec) for vec in data["probe_vectors"]),
            query_probe_vectors=tuple(tuple(float(x) for x in vec) for vec in raw_q),
        )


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
        check_anisotropy: bool = True,
        max_offdiag_mean_cosine: float = 0.88,
    ) -> None:
        self._probes = probes
        self._min_sim = min_avg_cosine
        self._check_anisotropy = check_anisotropy
        self._max_offdiag_mean_cosine = max_offdiag_mean_cosine

    @staticmethod
    def compute_offdiag_mean_cosine(vectors: tuple[tuple[float, ...], ...] | list[list[float]]) -> float:
        """Compute mean pairwise cosine similarity across distinct probes (detects BERT pooler collapse)."""
        n = len(vectors)
        if n < 2:
            return 0.0
        total = 0.0
        pairs = 0
        for i in range(n):
            a = list(vectors[i])
            for j in range(i + 1, n):
                total += _cosine_similarity(a, list(vectors[j]))
                pairs += 1
        return total / max(1, pairs)

    async def capture_fingerprint(
        self,
        provider: EmbeddingProvider,
        *,
        include_query_role: bool = True,
    ) -> VectorSpaceFingerprint:
        assert_not_generative_embedding_model(provider.model_id)
        vecs = await provider.embed(list(self._probes), role="document")
        await validate_finite_vectors(vecs, expected_dim=provider.dimension)
        if self._check_anisotropy and len(vecs) >= 3:
            offdiag_mean = self.compute_offdiag_mean_cosine(vecs)
            if offdiag_mean >= self._max_offdiag_mean_cosine:
                raise VectorSpaceProvenanceError(
                    f"Anisotropic embedding collapse detected for model '{provider.model_id}' "
                    f"(off-diagonal mean cosine={offdiag_mean:.4f} >= {self._max_offdiag_mean_cosine:.4f}). "
                    "Do not use raw BERT pooler_output or collapsed representations."
                )
        q_vecs_tuple: tuple[tuple[float, ...], ...] = ()
        if include_query_role:
            q_vecs = await provider.embed(list(self._probes), role="query")
            await validate_finite_vectors(q_vecs, expected_dim=provider.dimension)
            q_vecs_tuple = tuple(tuple(v) for v in q_vecs)
        return VectorSpaceFingerprint(
            model_id=provider.model_id,
            dimension=provider.dimension,
            probe_vectors=tuple(tuple(v) for v in vecs),
            query_probe_vectors=q_vecs_tuple,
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
        check_query = bool(baseline.query_probe_vectors)
        current = await self.capture_fingerprint(provider, include_query_role=check_query)
        sims = [
            _cosine_similarity(list(a), list(b))
            for a, b in zip(current.probe_vectors, baseline.probe_vectors, strict=True)
        ]
        if check_query:
            sims.extend(
                _cosine_similarity(list(a), list(b))
                for a, b in zip(current.query_probe_vectors, baseline.query_probe_vectors, strict=True)
            )
        min_sim = min(sims)
        if min_sim < self._min_sim:
            raise VectorSpaceProvenanceError(
                f"Vector-Space Provenance Drift detected (min_cosine={min_sim:.4f} < {self._min_sim:.4f}) "
                f"between active='{provider.model_id}' and baseline='{baseline.model_id}'."
            )
        return min_sim
