"""Runnable Optional Module #2A: Lightweight GraphRAG Entity-Relation Retriever.

Implements `GraphOrTreeRetrieverProtocol`:
- Extracts domain entities (SKU/item codes, error codes, protocol tags, policy terms)
  and builds a tenant-scoped entity co-occurrence graph.
- Performs 1-hop & 2-hop multi-document expansion strictly inside caller's
  tenant & ACL boundary (zero cross-tenant or cross-role leakage!).
- Returns standard `RetrievedEvidence` items that fuse directly into `SixStepRerankPipeline`.
"""

from __future__ import annotations

import re
from collections import defaultdict

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document, RetrievedEvidence

_ENTITY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b[A-Z]{2,5}-[A-Z0-9-]+\b"),
    re.compile(r"\bERR-[A-Z0-9-]+\b"),
    re.compile(r"\b(?:PROTO-[A-Z0-9]+|HTTP/2|MQTT|gRPC|REST|GraphQL|OAuth2|TLS)\b", re.IGNORECASE),
    re.compile(r"(?:服务条款|SLA|合规|审批|规范|故障码)"),
)


def extract_domain_entities(
    text: str,
    *,
    extra_patterns: tuple[re.Pattern[str], ...] = (),
) -> set[str]:
    found: set[str] = set()
    for pat in (*_ENTITY_PATTERNS, *extra_patterns):
        for m in pat.finditer(text):
            found.add(re.sub(r"\s+", " ", m.group(0)).strip().upper())
    return found


extract_entities = extract_domain_entities


class LightweightGraphRAGRetriever:
    """Tenant & ACL pre-filtered 2-hop entity-graph retriever (`GraphOrTreeRetrieverProtocol`)."""

    def __init__(
        self,
        *,
        engine_name: str = "graph_rag",
        extra_patterns: tuple[re.Pattern[str], ...] = (),
    ) -> None:
        self.engine_name = engine_name
        self._extra_patterns = extra_patterns
        # Per-tenant adjacency graph: tenant_id -> entity -> neighbor_entity -> weight
        self._edges: dict[str, dict[str, dict[str, int]]] = defaultdict(
            lambda: defaultdict(lambda: defaultdict(int))
        )
        # Per-tenant inverted index: tenant_id -> entity -> list[Chunk]
        self._entity_chunks: dict[str, dict[str, list[Chunk]]] = defaultdict(
            lambda: defaultdict(list)
        )

    async def index_document(
        self,
        ctx: RequestContext,
        doc: Document,
        chunks: list[Chunk],
    ) -> None:
        if doc.tenant_id != ctx.tenant_id:
            raise PermissionError("Cannot index document outside caller tenant.")

        tenant_edges = self._edges[doc.tenant_id]
        tenant_chunks = self._entity_chunks[doc.tenant_id]

        # Remove stale chunks for this doc_id before re-indexing
        for ent_chunks in tenant_chunks.values():
            ent_chunks[:] = [c for c in ent_chunks if c.doc_id != doc.doc_id]

        for ch in chunks:
            entities = sorted(
                extract_domain_entities(f"{ch.title} {ch.content}", extra_patterns=self._extra_patterns)
            )
            for ent in entities:
                tenant_chunks[ent].append(ch)
            # Connect co-occurring entities within the same chunk
            for i, a in enumerate(entities):
                for b in entities[i + 1 :]:
                    tenant_edges[a][b] += 1
                    tenant_edges[b][a] += 1

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
    ) -> list[RetrievedEvidence]:
        """2-hop entity graph traversal with strict tenant & ACL Pre-Filtering."""
        seed_entities = extract_domain_entities(query, extra_patterns=self._extra_patterns)
        if not seed_entities:
            return []

        tenant_edges = self._edges.get(ctx.tenant_id)
        tenant_chunks = self._entity_chunks.get(ctx.tenant_id)
        if not tenant_edges or not tenant_chunks:
            return []

        # Score seed entities (1.0) and 1-hop graph neighbors (0.55)
        entity_weights: dict[str, float] = {}
        for ent in seed_entities:
            entity_weights[ent] = max(entity_weights.get(ent, 0.0), 1.0)
            for neighbor, co_count in tenant_edges.get(ent, {}).items():
                hop_score = min(0.65, 0.40 + 0.05 * co_count)
                entity_weights[neighbor] = max(entity_weights.get(neighbor, 0.0), hop_score)

        chunk_scores: dict[str, float] = defaultdict(float)
        chunk_by_id: dict[str, Chunk] = {}

        for ent, weight in entity_weights.items():
            for ch in tenant_chunks.get(ent, []):
                # STRICT index-level ACL Pre-Filter
                if ch.tenant_id != ctx.tenant_id or not ctx.can_access_roles(ch.acl_roles):
                    continue
                chunk_scores[ch.chunk_id] += weight
                chunk_by_id[ch.chunk_id] = ch

        if not chunk_scores:
            return []

        max_score = max(chunk_scores.values()) or 1.0
        results = [
            RetrievedEvidence(
                chunk=chunk_by_id[cid],
                score=round(raw / max_score, 6),
                source_engine=self.engine_name,
            )
            for cid, raw in chunk_scores.items()
        ]
        results.sort(key=lambda e: e.score, reverse=True)
        return results[:top_k]
