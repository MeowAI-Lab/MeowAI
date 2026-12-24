"""Runnable Optional Module #2A (Wave 4 P7): GraphRAG Entity-Relation + Community Summary Retriever.

Implements `GraphOrTreeRetrieverProtocol` with:
- Domain entity extraction (deterministic regex + optional async LLM entity extractor hook).
- Tenant-scoped entity co-occurrence graph with 2-hop ACL pre-filtered local retrieval.
- Community clustering (`networkx` greedy modularity when `uv sync --extra graph` is installed,
  or deterministic connected-component fallback) + hierarchical `CommunitySummary` generation
  for cross-document global synthesis (`global_search`).
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document, RetrievedEvidence
from meowrag.domain.protocols import DocumentStore
from meowrag.ingestion.chunking import chunk_markdown_document

LLMEntityExtractor = Callable[[str], Awaitable[set[str]]]
LLMCommunitySummarizer = Callable[[list[str], list[str]], Awaitable[str]]


@runtime_checkable
class GraphPathPrunerProtocol(Protocol):
    """Pluggable GraphRAG path pruner (e.g. LightGBM+BERT edge scorer) preventing path explosion."""

    def score_neighbor(
        self,
        *,
        query: str,
        source_entity: str,
        neighbor_entity: str,
        edge_weight: int,
        neighbor_degree: int,
    ) -> float: ...


class DefaultGraphPathPruner:
    """Zero-dependency hub-damping + query-relevance edge pruner preventing 2-hop/3-hop explosion."""

    def score_neighbor(
        self,
        *,
        query: str,
        source_entity: str,
        neighbor_entity: str,
        edge_weight: int,
        neighbor_degree: int,
    ) -> float:
        del source_entity
        import math

        # Hub-damping penalizes ultra-high-degree generic nodes that cause graph path explosion
        hub_factor = 1.0 / math.log2(max(2, neighbor_degree + 1))
        weight_factor = min(1.0, math.log1p(max(1, edge_weight)) / 2.5)
        query_boost = 0.35 if neighbor_entity.lower() in query.lower() else 0.0
        return round(min(1.0, (0.45 * weight_factor + 0.55 * hub_factor) + query_boost), 6)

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


@dataclass(frozen=True, slots=True)
class CommunitySummary:
    community_id: str
    tenant_id: str
    entities: tuple[str, ...]
    doc_ids: tuple[str, ...]
    acl_roles: frozenset[str]
    summary: str
    member_chunk_ids: tuple[str, ...] = field(default_factory=tuple)


class LightweightGraphRAGRetriever:
    """Tenant & ACL pre-filtered 2-hop entity-graph + community summary retriever."""

    def __init__(
        self,
        *,
        engine_name: str = "graph_rag",
        extra_patterns: tuple[re.Pattern[str], ...] = (),
        llm_entity_extractor: LLMEntityExtractor | None = None,
        llm_summarizer: LLMCommunitySummarizer | None = None,
        path_pruner: GraphPathPrunerProtocol | None = None,
        max_neighbors_per_hop: int = 8,
        min_pruned_edge_score: float = 0.25,
    ) -> None:
        self.engine_name = engine_name
        self._extra_patterns = extra_patterns
        self._llm_entity_extractor = llm_entity_extractor
        self._llm_summarizer = llm_summarizer
        self._path_pruner: GraphPathPrunerProtocol = path_pruner or DefaultGraphPathPruner()
        self._max_neighbors_per_hop = max(1, int(max_neighbors_per_hop))
        self._min_pruned_edge_score = float(min_pruned_edge_score)
        self._edges: dict[str, dict[str, dict[str, int]]] = defaultdict(
            lambda: defaultdict(lambda: defaultdict(int))
        )
        # Track per-document edge pairs so re-index and delete never leave stale edges
        self._doc_edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
        self._entity_chunks: dict[str, dict[str, list[Chunk]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self._communities: dict[str, list[CommunitySummary]] = defaultdict(list)

    def _decrement_doc_edges(self, tenant_id: str, doc_id: str) -> None:
        old_pairs = self._doc_edges.pop((tenant_id, doc_id), [])
        if not old_pairs:
            return
        tenant_edges = self._edges.get(tenant_id)
        if not tenant_edges:
            return
        for a, b in old_pairs:
            if b in tenant_edges.get(a, {}):
                tenant_edges[a][b] -= 1
                if tenant_edges[a][b] <= 0:
                    del tenant_edges[a][b]
            if a in tenant_edges.get(b, {}):
                tenant_edges[b][a] -= 1
                if tenant_edges[b][a] <= 0:
                    del tenant_edges[b][a]

    async def remove_document(self, tenant_id: str, doc_id: str) -> None:
        self._decrement_doc_edges(tenant_id, doc_id)
        tenant_chunks = self._entity_chunks.get(tenant_id)
        if tenant_chunks:
            for ent in list(tenant_chunks.keys()):
                tenant_chunks[ent] = [c for c in tenant_chunks[ent] if c.doc_id != doc_id]
                if not tenant_chunks[ent]:
                    del tenant_chunks[ent]
        await self.rebuild_communities(tenant_id)

    async def rebuild_from_store(self, doc_store: DocumentStore, ctx: RequestContext) -> int:
        """Hydrate in-memory entity graph & community summaries from persistent `doc_store` after restart."""
        docs = await doc_store.list_documents(ctx)
        rebuilt = 0
        get_chunks_fn = getattr(doc_store, "get_document_chunks", None)
        for doc in docs:
            chunks: list[Chunk] = []
            if callable(get_chunks_fn):
                res = get_chunks_fn(ctx, doc.doc_id)
                chunks = await res if hasattr(res, "__await__") else list(res)
            if not chunks:
                chunks = chunk_markdown_document(doc)
            await self.index_document(ctx, doc, chunks)
            rebuilt += 1
        return rebuilt

    async def index_document(
        self,
        ctx: RequestContext,
        doc: Document,
        chunks: list[Chunk],
    ) -> None:
        if doc.tenant_id != ctx.tenant_id:
            raise PermissionError("Cannot index document outside caller tenant.")

        self._decrement_doc_edges(doc.tenant_id, doc.doc_id)
        tenant_edges = self._edges[doc.tenant_id]
        tenant_chunks = self._entity_chunks[doc.tenant_id]

        for ent_chunks in tenant_chunks.values():
            ent_chunks[:] = [c for c in ent_chunks if c.doc_id != doc.doc_id]

        new_pairs: list[tuple[str, str]] = []
        for raw_ch in chunks:
            ch = (
                raw_ch.model_copy(update={"metadata": {**raw_ch.metadata, "category": doc.category}})
                if "category" not in raw_ch.metadata
                else raw_ch
            )
            ent_set = extract_domain_entities(f"{ch.title} {ch.content}", extra_patterns=self._extra_patterns)
            if self._llm_entity_extractor is not None:
                llm_ents = await self._llm_entity_extractor(f"{ch.title}\n{ch.content}")
                ent_set.update(e.strip().upper() for e in llm_ents if e.strip())
            entities = sorted(ent_set)
            for ent in entities:
                tenant_chunks[ent].append(ch)
            for i, a in enumerate(entities):
                for b in entities[i + 1 :]:
                    tenant_edges[a][b] += 1
                    tenant_edges[b][a] += 1
                    new_pairs.append((a, b))

        self._doc_edges[(doc.tenant_id, doc.doc_id)] = new_pairs
        await self.rebuild_communities(doc.tenant_id)

    def _cluster_entities(self, tenant_id: str) -> list[list[str]]:
        """Cluster entities via optional networkx greedy modularity, falling back to BFS components."""
        adj = self._edges.get(tenant_id, {})
        all_nodes = sorted(set(self._entity_chunks.get(tenant_id, {}).keys()) | set(adj.keys()))
        if not all_nodes:
            return []

        try:
            import importlib

            nx: Any = importlib.import_module("networkx")
            comm_mod: Any = importlib.import_module("networkx.algorithms.community")
            greedy_modularity_communities = comm_mod.greedy_modularity_communities

            g = nx.Graph()
            for n in all_nodes:
                g.add_node(n)
            for a, nbrs in adj.items():
                for b, w in nbrs.items():
                    if a < b:
                        g.add_edge(a, b, weight=w)
            if g.number_of_edges() > 0:
                comms = greedy_modularity_communities(g, weight="weight")
                return [sorted(str(x) for x in c) for c in comms]
        except ImportError:
            pass

        # Pure-Python deterministic connected-component clustering fallback
        visited: set[str] = set()
        clusters: list[list[str]] = []
        for node in all_nodes:
            if node in visited:
                continue
            comp: list[str] = []
            q: deque[str] = deque([node])
            visited.add(node)
            while q:
                cur = q.popleft()
                comp.append(cur)
                for nbr in sorted(adj.get(cur, {}).keys()):
                    if nbr not in visited:
                        visited.add(nbr)
                        q.append(nbr)
            clusters.append(sorted(comp))
        return clusters

    async def rebuild_communities(self, tenant_id: str) -> list[CommunitySummary]:
        """Build tenant-scoped hierarchical community summaries (ACL = intersection/union-safe per member)."""
        clusters = self._cluster_entities(tenant_id)
        tenant_chunks = self._entity_chunks.get(tenant_id, {})
        summaries: list[CommunitySummary] = []

        for idx, entities in enumerate(clusters, start=1):
            member_chunks: dict[str, Chunk] = {}
            for ent in entities:
                for ch in tenant_chunks.get(ent, []):
                    member_chunks[ch.chunk_id] = ch
            if not member_chunks:
                continue
            # Fail-closed community ACL: if all constituent chunks share common role(s), build one summary;
            # otherwise partition by role so each role gets a safe summary of ONLY its authorized chunks.
            role_sets = [c.acl_roles for c in member_chunks.values()]
            common_roles = frozenset.intersection(*role_sets) if role_sets else frozenset({"public"})
            if common_roles:
                role_buckets: list[tuple[frozenset[str], list[Chunk]]] = [
                    (common_roles, list(member_chunks.values()))
                ]
            else:
                all_roles = sorted({r for rs in role_sets for r in rs})
                role_buckets = []
                for role in all_roles:
                    scoped = [c for c in member_chunks.values() if role in c.acl_roles or "public" in c.acl_roles]
                    if scoped:
                        role_buckets.append((frozenset({role}), scoped))
                if not role_buckets:
                    role_buckets = [(frozenset({"admin"}), list(member_chunks.values()))]

            for b_idx, (effective_roles, bucket_chunks) in enumerate(role_buckets, start=1):
                snippets = [c.content[:240] for c in bucket_chunks[:5]]
                if self._llm_summarizer is not None:
                    summary_text = await self._llm_summarizer(entities, snippets)
                else:
                    summary_text = (
                        f"Community #{idx} ({', '.join(entities[:6])}): "
                        + " | ".join(s.replace("\n", " ")[:120] for s in snippets[:3])
                    )
                suffix = f"_r{b_idx}" if len(role_buckets) > 1 else ""
                summaries.append(
                    CommunitySummary(
                        community_id=f"comm_{tenant_id}_{idx:03d}{suffix}",
                        tenant_id=tenant_id,
                        entities=tuple(entities),
                        doc_ids=tuple(sorted({c.doc_id for c in bucket_chunks})),
                        acl_roles=effective_roles,
                        summary=summary_text,
                        member_chunk_ids=tuple(sorted(c.chunk_id for c in bucket_chunks)),
                    )
                )

        self._communities[tenant_id] = summaries
        return list(summaries)

    async def global_search(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 4,
    ) -> list[CommunitySummary]:
        """Global GraphRAG search over ACL-authorized community summaries."""
        q_ents = extract_domain_entities(query, extra_patterns=self._extra_patterns)
        q_lower = query.lower()
        scored: list[tuple[float, CommunitySummary]] = []
        for comm in self._communities.get(ctx.tenant_id, []):
            if not ctx.can_access_roles(comm.acl_roles):
                continue
            ent_hits = sum(1 for e in comm.entities if e in q_ents or e.lower() in q_lower)
            word_hits = sum(1 for tok in re.findall(r"[\w\u4e00-\u9fff]{2,}", q_lower) if tok in comm.summary.lower())
            score = ent_hits * 2.0 + word_hits * 0.4
            if score > 0 or not q_ents:
                scored.append((score if score > 0 else 0.1, comm))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [c for _, c in scored[:top_k]]

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
        category: str | None = None,
        metadata_filter: Any | None = None,
    ) -> list[RetrievedEvidence]:
        """2-hop entity graph traversal with strict tenant, ACL, category & metadata Pre-Filtering."""
        from meowrag.retrieval.query_intelligence import FilterGroup, evaluate_filter_ast

        active_filter = metadata_filter if isinstance(metadata_filter, FilterGroup) else None
        seed_entities = extract_domain_entities(query, extra_patterns=self._extra_patterns)
        if not seed_entities:
            return []

        tenant_edges = self._edges.get(ctx.tenant_id)
        tenant_chunks = self._entity_chunks.get(ctx.tenant_id)
        if not tenant_edges or not tenant_chunks:
            return []

        def _chunk_allowed(c: Chunk) -> bool:
            if c.tenant_id != ctx.tenant_id or not ctx.can_access_roles(c.acl_roles):
                return False
            if category is not None and str(c.metadata.get("category", "")) != category:
                return False
            if active_filter is not None:
                probe = RetrievedEvidence(chunk=c, score=0.0, source_engine=self.engine_name)
                if not evaluate_filter_ast(probe, active_filter):
                    return False
            return True

        # Pre-Filtered edge traversal: only traverse edges backed by chunks authorized & matching filters
        auth_chunk_ids_by_ent: dict[str, set[str]] = {}
        for ent, chs in tenant_chunks.items():
            allowed_ids = {c.chunk_id for c in chs if _chunk_allowed(c)}
            if allowed_ids:
                auth_chunk_ids_by_ent[ent] = allowed_ids

        entity_weights: dict[str, float] = {}
        for ent in seed_entities:
            if ent not in auth_chunk_ids_by_ent:
                continue
            entity_weights[ent] = max(entity_weights.get(ent, 0.0), 1.0)
            # Prune candidate neighbors to prevent hub-node path explosion
            pruned_neighbors: list[tuple[str, float]] = []
            for neighbor, edge_w in tenant_edges.get(ent, {}).items():
                nbr_ids = auth_chunk_ids_by_ent.get(neighbor)
                if not nbr_ids:
                    continue
                shared_auth = len(auth_chunk_ids_by_ent[ent] & nbr_ids)
                if shared_auth <= 0:
                    continue
                nbr_degree = len(tenant_edges.get(neighbor, {}))
                pruned_score = self._path_pruner.score_neighbor(
                    query=query,
                    source_entity=ent,
                    neighbor_entity=neighbor,
                    edge_weight=edge_w,
                    neighbor_degree=nbr_degree,
                )
                if pruned_score >= self._min_pruned_edge_score:
                    hop_score = min(0.75, 0.35 + 0.40 * pruned_score)
                    pruned_neighbors.append((neighbor, hop_score))
            pruned_neighbors.sort(key=lambda pair: pair[1], reverse=True)
            for neighbor, hop_score in pruned_neighbors[: self._max_neighbors_per_hop]:
                entity_weights[neighbor] = max(entity_weights.get(neighbor, 0.0), hop_score)

        chunk_scores: dict[str, float] = defaultdict(float)
        chunk_by_id: dict[str, Chunk] = {}

        for ent, weight in entity_weights.items():
            ent_allowed_ids = auth_chunk_ids_by_ent.get(ent)
            if not ent_allowed_ids:
                continue
            for ch in tenant_chunks.get(ent, []):
                if ch.chunk_id not in ent_allowed_ids:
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
