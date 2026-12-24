"""Standalone Pure-Algorithm Okapi BM25 Lexical Index Module (Phase 8A).

Decoupled, zero-dependency Okapi BM25 implementation (`k1=1.5, b=0.75`) featuring:
- CJK bigrams + alphanumeric/hyphenated exact-code tokenization.
- Exact Robertson-Sparck Jones IDF with length normalization (`dl / avgdl`).
- Exact-symbol boost for SKU/error codes (`ERR-SYS-402`, `ITEM-100`).
- Strict index-level tenant, ACL, category, and `FilterGroup` AST Pre-Filtering.
- Incremental document/chunk upsert & deletion without full index rebuilds.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from typing import Any

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, RetrievedEvidence
from meowrag.gateway.mock_provider import _tokenize_cjk_and_words

_EXACT_CODE_RE = re.compile(r"[A-Z]{2,}(?:-[A-Z0-9]+)+")


class OkapiBM25Index:
    """Pure-Python tenant & ACL pre-filtered Okapi BM25 lexical retrieval engine."""

    def __init__(
        self,
        *,
        k1: float = 1.5,
        b: float = 0.75,
        exact_code_boost: float = 1.5,
        engine_name: str = "okapi_bm25",
    ) -> None:
        self.engine_name = engine_name
        self._k1 = max(0.1, float(k1))
        self._b = max(0.0, min(1.0, float(b)))
        self._exact_code_boost = max(0.0, float(exact_code_boost))
        # Per-tenant stores: chunk_id -> (Chunk, term_freqs, doc_len)
        self._chunks: dict[str, dict[str, Chunk]] = defaultdict(dict)
        self._term_freqs: dict[str, dict[str, Counter[str]]] = defaultdict(dict)
        self._doc_lens: dict[str, dict[str, int]] = defaultdict(dict)
        self._df: dict[str, Counter[str]] = defaultdict(Counter)

    def upsert_chunks(self, chunks: list[Chunk]) -> None:
        """Incrementally add or replace chunks in the BM25 inverted statistics."""
        for ch in chunks:
            tid = ch.tenant_id
            cid = ch.chunk_id
            if cid in self._term_freqs[tid]:
                for term in self._term_freqs[tid][cid]:
                    self._df[tid][term] -= 1
                    if self._df[tid][term] <= 0:
                        del self._df[tid][term]
            searchable = ch.index_text or f"{ch.title} {ch.section_path} {ch.content}"
            toks = _tokenize_cjk_and_words(searchable)
            tf = Counter(toks)
            self._chunks[tid][cid] = ch
            self._term_freqs[tid][cid] = tf
            self._doc_lens[tid][cid] = max(1, len(toks))
            for term in tf:
                self._df[tid][term] += 1

    def remove_document(self, tenant_id: str, doc_id: str) -> int:
        """Remove all chunks belonging to `(tenant_id, doc_id)` cleanly from BM25 statistics."""
        tenant_chunks = self._chunks.get(tenant_id)
        if not tenant_chunks:
            return 0
        to_remove = [cid for cid, ch in tenant_chunks.items() if ch.doc_id == doc_id]
        for cid in to_remove:
            del tenant_chunks[cid]
            old_tf = self._term_freqs[tenant_id].pop(cid, None)
            self._doc_lens[tenant_id].pop(cid, None)
            if old_tf:
                for term in old_tf:
                    self._df[tenant_id][term] -= 1
                    if self._df[tenant_id][term] <= 0:
                        del self._df[tenant_id][term]
        return len(to_remove)

    def search(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 10,
        category: str | None = None,
        metadata_filter: Any | None = None,
        authorized_chunks: list[Chunk] | None = None,
    ) -> list[RetrievedEvidence]:
        """Score authorized chunks using Okapi BM25 strictly AFTER tenant/ACL/metadata Pre-Filtering."""
        from meowrag.retrieval.query_intelligence import FilterGroup, evaluate_filter_ast

        active_filter = metadata_filter if isinstance(metadata_filter, FilterGroup) else None
        q_tokens = _tokenize_cjk_and_words(query)
        if not q_tokens:
            return []
        q_terms = list(dict.fromkeys(q_tokens))
        exact_codes = _EXACT_CODE_RE.findall(query)

        # Allow callers (e.g. InMemoryKnowledgeStore) to score a pre-filtered candidate slice directly
        if authorized_chunks is not None:
            pool = authorized_chunks
            if not pool:
                return []
            n_docs = len(pool)
            local_tfs: list[tuple[Chunk, Counter[str], int]] = []
            local_df: Counter[str] = Counter()
            total_len = 0
            for ch in pool:
                searchable = ch.index_text or f"{ch.title} {ch.section_path} {ch.content}"
                toks = _tokenize_cjk_and_words(searchable)
                tf = Counter(toks)
                dl = max(1, len(toks))
                total_len += dl
                local_tfs.append((ch, tf, dl))
                for term in tf:
                    local_df[term] += 1
            avgdl = max(1.0, total_len / n_docs)
            scored_raw = self._score_pool(
                local_tfs,
                df=local_df,
                n_docs=n_docs,
                avgdl=avgdl,
                q_terms=q_terms,
                exact_codes=exact_codes,
            )
        else:
            tenant_chunks = self._chunks.get(ctx.tenant_id)
            if not tenant_chunks:
                return []
            eligible: list[tuple[Chunk, Counter[str], int]] = []
            for cid, ch in tenant_chunks.items():
                if not ctx.can_access_roles(ch.acl_roles):
                    continue
                if category is not None and str(ch.metadata.get("category", "")) != category:
                    continue
                if active_filter is not None:
                    probe = RetrievedEvidence(chunk=ch, score=0.0, source_engine="prefilter")
                    if not evaluate_filter_ast(probe, active_filter):
                        continue
                eligible.append((ch, self._term_freqs[ctx.tenant_id][cid], self._doc_lens[ctx.tenant_id][cid]))
            if not eligible:
                return []
            n_docs = len(tenant_chunks)
            avgdl = max(1.0, sum(self._doc_lens[ctx.tenant_id].values()) / max(1, n_docs))
            scored_raw = self._score_pool(
                eligible,
                df=self._df[ctx.tenant_id],
                n_docs=n_docs,
                avgdl=avgdl,
                q_terms=q_terms,
                exact_codes=exact_codes,
            )

        if not scored_raw:
            return []
        scored_raw.sort(key=lambda pair: pair[1], reverse=True)
        max_bm25 = scored_raw[0][1] or 1.0
        out: list[RetrievedEvidence] = []
        for ch, raw_bm25 in scored_raw[: max(1, int(top_k))]:
            norm_score = round(min(1.0, raw_bm25 / max_bm25), 6)
            enriched = ch.model_copy(
                update={"metadata": {**ch.metadata, "raw_lexical_score": round(raw_bm25, 6)}}
            )
            out.append(
                RetrievedEvidence(
                    chunk=enriched,
                    score=norm_score,
                    source_engine=self.engine_name,
                )
            )
        return out

    def _score_pool(
        self,
        pool: list[tuple[Chunk, Counter[str], int]],
        *,
        df: Counter[str],
        n_docs: int,
        avgdl: float,
        q_terms: list[str],
        exact_codes: list[str],
    ) -> list[tuple[Chunk, float]]:
        scored: list[tuple[Chunk, float]] = []
        k1 = self._k1
        b = self._b
        for ch, tf, dl in pool:
            score = 0.0
            for term in q_terms:
                freq = tf.get(term, 0)
                if freq <= 0:
                    continue
                doc_freq = df.get(term, 0)
                idf = math.log(1.0 + (n_docs - doc_freq + 0.5) / (doc_freq + 0.5))
                denom = freq + k1 * (1.0 - b + b * (dl / avgdl))
                score += idf * (freq * (k1 + 1.0)) / max(1e-9, denom)
            if exact_codes:
                hay = f"{ch.content} {ch.index_text}"
                if any(code in hay for code in exact_codes):
                    score += self._exact_code_boost
            if score > 0.0:
                scored.append((ch, score))
        return scored
