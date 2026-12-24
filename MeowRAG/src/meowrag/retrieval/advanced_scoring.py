"""Stage 5 (Phase 5C): Advanced Recall & Late-Interaction Scoring (SPLADE & ColBERT MaxSim).

Zero mandatory heavy dependencies — plugs directly into `OptionalPluginRegistry.federated_retrievers`
and `SixStepRerankPipeline` while remaining 100% compatible with multi-representation models like
`BGE-M3` (dense + sparse lexical weights + ColBERT token vectors):
1. `SparseVectorProvider` + `LearnedSparseRetriever` (SPLADE / BGE-M3 sparse term-weight dot product)
   implementing `GraphOrTreeRetrieverProtocol` with strict tenant/ACL/category/metadata Pre-Filtering.
2. `TokenVectorProvider` + `colbert_maxsim_score` + `ColBERTLateInteractionReranker` implementing
   `RerankerProvider` with token-level MaxSim late interaction.
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any, Literal, Protocol, runtime_checkable

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document, RetrievedEvidence


@runtime_checkable
class SparseVectorProvider(Protocol):
    """Learned sparse representation encoder (e.g., SPLADE or BGE-M3 lexical weights)."""

    model_id: str

    async def encode_sparse(
        self,
        texts: list[str],
        *,
        role: Literal["document", "query"],
    ) -> list[dict[str, float]]: ...


@runtime_checkable
class TokenVectorProvider(Protocol):
    """Multi-vector token-level encoder (e.g., ColBERTv2 or BGE-M3 ColBERT head)."""

    model_id: str

    async def encode_tokens(
        self,
        texts: list[str],
        *,
        role: Literal["document", "query"],
    ) -> list[list[list[float]]]: ...


def sparse_dot_product(
    query_weights: dict[str, float],
    doc_weights: dict[str, float],
) -> float:
    """Sparse term-weight inner product (SPLADE / BGE-M3 lexical scoring)."""
    if not query_weights or not doc_weights:
        return 0.0
    if len(query_weights) > len(doc_weights):
        smaller, larger = doc_weights, query_weights
    else:
        smaller, larger = query_weights, doc_weights
    total = 0.0
    for term, w in smaller.items():
        other = larger.get(term)
        if other is not None:
            prod = w * other
            if math.isfinite(prod) and prod > 0.0:
                total += prod
    return total


def _token_cosine(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def colbert_maxsim_score(
    query_tokens: list[list[float]],
    doc_tokens: list[list[float]],
) -> float:
    """Normalized ColBERT MaxSim late-interaction score in `[0.0, 1.0]`.

    For each query token vector q_i, finds `max_j cos(q_i, d_j)` over all document
    token vectors, averages across query tokens, and clamps to `[0.0, 1.0]`.
    """
    if not query_tokens or not doc_tokens:
        return 0.0
    total = 0.0
    for q_vec in query_tokens:
        best = -1.0
        for d_vec in doc_tokens:
            sim = _token_cosine(q_vec, d_vec)
            if sim > best:
                best = sim
        total += max(0.0, best)
    avg = total / len(query_tokens)
    return round(max(0.0, min(1.0, avg)), 6)


class LearnedSparseRetriever:
    """SPLADE / BGE-M3 learned sparse recall channel (`GraphOrTreeRetrieverProtocol`).

    Enforces strict tenant, ACL, category & `FilterGroup` Pre-Filtering BEFORE scoring.
    """

    def __init__(
        self,
        sparse_encoder: SparseVectorProvider,
        *,
        engine_name: str = "learned_sparse_splade",
        channel_weight: float = 0.9,
    ) -> None:
        self._encoder = sparse_encoder
        self.engine_name = engine_name
        self.channel_weight = float(channel_weight)
        # (tenant_id, doc_id) -> list[(Chunk, sparse_weights)]
        self._doc_entries: dict[tuple[str, str], list[tuple[Chunk, dict[str, float]]]] = {}
        # tenant_id -> term -> set[(doc_id, chunk_idx)]
        self._inverted: dict[str, dict[str, list[tuple[str, int]]]] = defaultdict(
            lambda: defaultdict(list)
        )

    def _rebuild_tenant_inverted(self, tenant_id: str) -> None:
        inv: dict[str, list[tuple[str, int]]] = defaultdict(list)
        for (tid, doc_id), entries in self._doc_entries.items():
            if tid != tenant_id:
                continue
            for idx, (_ch, weights) in enumerate(entries):
                for term, w in weights.items():
                    if w > 0.0:
                        inv[term].append((doc_id, idx))
        self._inverted[tenant_id] = inv

    async def index_document(
        self,
        ctx: RequestContext,
        doc: Document,
        chunks: list[Chunk],
    ) -> None:
        if doc.tenant_id != ctx.tenant_id:
            raise PermissionError("Cannot index document outside caller tenant.")
        if not chunks:
            self._doc_entries.pop((doc.tenant_id, doc.doc_id), None)
            self._rebuild_tenant_inverted(doc.tenant_id)
            return

        texts = [c.index_text or c.content for c in chunks]
        sparse_vecs = await self._encoder.encode_sparse(texts, role="document")
        entries: list[tuple[Chunk, dict[str, float]]] = []
        for raw_ch, weights in zip(chunks, sparse_vecs, strict=True):
            ch = (
                raw_ch.model_copy(update={"metadata": {**raw_ch.metadata, "category": doc.category}})
                if "category" not in raw_ch.metadata
                else raw_ch
            )
            clean_w = {
                str(k): float(v) for k, v in weights.items() if math.isfinite(float(v)) and float(v) > 0.0
            }
            entries.append((ch, clean_w))
        self._doc_entries[(doc.tenant_id, doc.doc_id)] = entries
        self._rebuild_tenant_inverted(doc.tenant_id)

    async def remove_document(self, tenant_id: str, doc_id: str) -> bool:
        removed = self._doc_entries.pop((tenant_id, doc_id), None) is not None
        if removed:
            self._rebuild_tenant_inverted(tenant_id)
        return removed

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
        category: str | None = None,
        metadata_filter: Any | None = None,
    ) -> list[RetrievedEvidence]:
        from meowrag.retrieval.query_intelligence import FilterGroup, evaluate_filter_ast

        active_filter = metadata_filter if isinstance(metadata_filter, FilterGroup) else None
        q_vecs = await self._encoder.encode_sparse([query], role="query")
        if not q_vecs or not q_vecs[0]:
            return []
        q_weights = {
            str(k): float(v) for k, v in q_vecs[0].items() if math.isfinite(float(v)) and float(v) > 0.0
        }
        if not q_weights:
            return []

        inv = self._inverted.get(ctx.tenant_id)
        if not inv:
            return []

        # Candidate postings lookup + mandatory index-level Pre-Filtering BEFORE scoring
        candidate_refs: set[tuple[str, int]] = set()
        for term in q_weights:
            for ref in inv.get(term, ()):
                candidate_refs.add(ref)

        scored: list[tuple[float, Chunk]] = []
        for doc_id, idx in candidate_refs:
            entries = self._doc_entries.get((ctx.tenant_id, doc_id))
            if not entries or idx >= len(entries):
                continue
            ch, d_weights = entries[idx]
            if ch.tenant_id != ctx.tenant_id or not ctx.can_access_roles(ch.acl_roles):
                continue
            if category is not None and str(ch.metadata.get("category", "")) != category:
                continue
            if active_filter is not None:
                probe = RetrievedEvidence(chunk=ch, score=0.0, source_engine=self.engine_name)
                if not evaluate_filter_ast(probe, active_filter):
                    continue
            dot = sparse_dot_product(q_weights, d_weights)
            if dot > 0.0:
                scored.append((dot, ch))

        if not scored:
            return []

        max_dot = max(s for s, _ in scored) or 1.0
        scored.sort(key=lambda pair: pair[0], reverse=True)
        out: list[RetrievedEvidence] = []
        for raw_dot, ch in scored[:top_k]:
            # Normalize to [0, 1] while preserving unnormalized raw sparse score for refusal audits
            norm_score = round(min(1.0, raw_dot / max_dot), 6)
            meta = {
                **ch.metadata,
                "raw_sparse_score": round(raw_dot, 6),
                "pre_boost_score": round(min(1.0, raw_dot / (1.0 + raw_dot)), 6),
            }
            out.append(
                RetrievedEvidence(
                    chunk=ch.model_copy(update={"metadata": meta}),
                    score=norm_score,
                    source_engine=self.engine_name,
                )
            )
        return out


class ColBERTLateInteractionReranker:
    """ColBERT Token-level MaxSim late-interaction reranker implementing `RerankerProvider`.

    Reuses precomputed `chunk.metadata["token_embeddings"]` when available, otherwise encodes
    candidate chunks on the fly via `TokenVectorProvider`.
    """

    def __init__(
        self,
        token_encoder: TokenVectorProvider,
        *,
        model_id: str | None = None,
        blend_with_prior: float = 0.0,
    ) -> None:
        self._encoder = token_encoder
        self.model_id = model_id or f"colbert:{token_encoder.model_id}"
        self._blend = max(0.0, min(0.5, float(blend_with_prior)))

    async def rerank(
        self,
        query: str,
        items: list[RetrievedEvidence],
        *,
        top_k: int,
    ) -> list[RetrievedEvidence]:
        if not items or top_k <= 0:
            return []

        q_tok_batches = await self._encoder.encode_tokens([query], role="query")
        if not q_tok_batches or not q_tok_batches[0]:
            return items[:top_k]
        q_tokens = q_tok_batches[0]

        doc_tokens_by_idx: list[list[list[float]] | None] = [None] * len(items)
        missing_indices: list[int] = []
        missing_texts: list[str] = []

        for idx, ev in enumerate(items):
            cached = ev.chunk.metadata.get("token_embeddings")
            if isinstance(cached, list) and cached and isinstance(cached[0], list):
                doc_tokens_by_idx[idx] = cached
            else:
                missing_indices.append(idx)
                missing_texts.append(ev.chunk.content)

        if missing_texts:
            encoded = await self._encoder.encode_tokens(missing_texts, role="document")
            for pos, tok_vecs in zip(missing_indices, encoded, strict=True):
                doc_tokens_by_idx[pos] = tok_vecs

        scored: list[RetrievedEvidence] = []
        for idx, ev in enumerate(items):
            d_tokens = doc_tokens_by_idx[idx] or []
            maxsim = colbert_maxsim_score(q_tokens, d_tokens)
            final_score = (
                round(min(1.0, (1.0 - self._blend) * maxsim + self._blend * ev.score), 6)
                if self._blend > 0.0
                else maxsim
            )
            meta = {**ev.chunk.metadata, "colbert_maxsim": maxsim}
            scored.append(
                ev.model_copy(
                    update={
                        "chunk": ev.chunk.model_copy(update={"metadata": meta}),
                        "score": final_score,
                        "source_engine": f"{ev.source_engine}+colbert_maxsim",
                    }
                )
            )
        scored.sort(key=lambda e: e.score, reverse=True)
        return scored[:top_k]
