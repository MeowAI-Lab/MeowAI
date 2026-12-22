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
from typing import Any

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document, RetrievedEvidence

LLMEntityExtractor = Callable[[str], Awaitable[set[str]]]
LLMCommunitySummarizer = Callable[[list[str], list[str]], Awaitable[str]]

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
    ) -> None:
        self.engine_name = engine_name
        self._extra_patterns = extra_patterns
        self._llm_entity_extractor = llm_entity_extractor
        self._llm_summarizer = llm_summarizer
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
        for ch in chunks:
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
            # Fail-closed community ACL: require caller to have access to ALL constituent chunks' roles
            # unless public; compute intersection of authorized role sets when non-empty.
            role_sets = [c.acl_roles for c in member_chunks.values()]
            common_roles = frozenset.intersection(*role_sets) if role_sets else frozenset({"public"})
            effective_roles = common_roles if common_roles else frozenset({"admin"})
            snippets = [c.content[:240] for c in list(member_chunks.values())[:5]]
            if self._llm_summarizer is not None:
                summary_text = await self._llm_summarizer(entities, snippets)
            else:
                summary_text = (
                    f"Community #{idx} ({', '.join(entities[:6])}): "
                    + " | ".join(s.replace("\n", " ")[:120] for s in snippets[:3])
                )
            summaries.append(
                CommunitySummary(
                    community_id=f"comm_{tenant_id}_{idx:03d}",
                    tenant_id=tenant_id,
                    entities=tuple(entities),
                    doc_ids=tuple(sorted({c.doc_id for c in member_chunks.values()})),
                    acl_roles=effective_roles,
                    summary=summary_text,
                    member_chunk_ids=tuple(sorted(member_chunks.keys())),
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
    ) -> list[RetrievedEvidence]:
        """2-hop entity graph traversal with strict tenant & ACL Pre-Filtering."""
        seed_entities = extract_domain_entities(query, extra_patterns=self._extra_patterns)
        if not seed_entities:
            return []

        tenant_edges = self._edges.get(ctx.tenant_id)
        tenant_chunks = self._entity_chunks.get(ctx.tenant_id)
        if not tenant_edges or not tenant_chunks:
            return []

        # ACL-filtered edge traversal: only traverse edges backed by chunks authorized for `ctx`
        auth_chunk_ids_by_ent: dict[str, set[str]] = {}
        for ent, chs in tenant_chunks.items():
            allowed_ids = {
                c.chunk_id for c in chs if c.tenant_id == ctx.tenant_id and ctx.can_access_roles(c.acl_roles)
            }
            if allowed_ids:
                auth_chunk_ids_by_ent[ent] = allowed_ids

        entity_weights: dict[str, float] = {}
        for ent in seed_entities:
            if ent not in auth_chunk_ids_by_ent:
                continue
            entity_weights[ent] = max(entity_weights.get(ent, 0.0), 1.0)
            for neighbor in tenant_edges.get(ent, {}):
                nbr_ids = auth_chunk_ids_by_ent.get(neighbor)
                if not nbr_ids:
                    continue
                shared_auth = len(auth_chunk_ids_by_ent[ent] & nbr_ids)
                if shared_auth <= 0:
                    continue
                hop_score = min(0.65, 0.40 + 0.05 * shared_auth)
                entity_weights[neighbor] = max(entity_weights.get(neighbor, 0.0), hop_score)

        chunk_scores: dict[str, float] = defaultdict(float)
        chunk_by_id: dict[str, Chunk] = {}

        for ent, weight in entity_weights.items():
            for ch in tenant_chunks.get(ent, []):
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
