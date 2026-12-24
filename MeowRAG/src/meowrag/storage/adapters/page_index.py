"""Runnable Optional Module #2B (Wave 4 P7): Vectorless Hierarchical PageIndex Tree Retriever.

Inspired by VectifyAI/PageIndex:
- Builds a true multi-level nested heading tree per document (`Root -> H1 -> H2 -> H3`)
  without requiring any vector embeddings.
- Supports beam-width pruning (`beam_width`) AND an optional async `llm_branch_selector`
  callback for reasoning-guided tree navigation under strict tenant & ACL Pre-Filtering.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document, RetrievedEvidence
from meowrag.domain.protocols import DocumentStore
from meowrag.gateway.mock_provider import _tokenize_cjk_and_words
from meowrag.ingestion.chunking import chunk_markdown_document

LLMBranchSelector = Callable[[str, list[dict[str, str]]], Awaitable[list[str]]]


@dataclass
class TreeNode:
    node_id: str
    title: str
    section_path: str
    tenant_id: str
    doc_id: str
    acl_roles: frozenset[str]
    category: str = ""
    depth: int = 0
    chunk: Chunk | None = None
    children: list[TreeNode] = field(default_factory=list)


class PageIndexTreeRetriever:
    """Vectorless multi-level hierarchical document tree retriever (`GraphOrTreeRetrieverProtocol`)."""

    def __init__(
        self,
        *,
        engine_name: str = "page_index_tree",
        beam_width: int = 4,
        llm_branch_selector: LLMBranchSelector | None = None,
    ) -> None:
        self.engine_name = engine_name
        self._beam_width = max(1, beam_width)
        self._llm_branch_selector = llm_branch_selector
        self._roots: dict[tuple[str, str], TreeNode] = {}

    async def remove_document(self, tenant_id: str, doc_id: str) -> None:
        self._roots.pop((tenant_id, doc_id), None)

    async def rebuild_from_store(self, doc_store: DocumentStore, ctx: RequestContext) -> int:
        """Hydrate in-memory document trees from persistent `doc_store` after service restart."""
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

        root = TreeNode(
            node_id=f"root::{doc.doc_id}",
            title=doc.title,
            section_path=doc.title,
            tenant_id=doc.tenant_id,
            doc_id=doc.doc_id,
            acl_roles=doc.acl_roles,
            category=doc.category,
            depth=0,
        )
        # Build true multi-level nested tree along " › " heading path segments
        node_index: dict[str, TreeNode] = {doc.title: root}
        counter = 0

        for raw_ch in chunks:
            ch = (
                raw_ch.model_copy(update={"metadata": {**raw_ch.metadata, "category": doc.category}})
                if "category" not in raw_ch.metadata
                else raw_ch
            )
            raw_path = ch.section_path or doc.title
            segments = [s.strip() for s in raw_path.split(" › ") if s.strip()] or [doc.title]
            parent = root
            acc_parts: list[str] = []
            for depth_idx, seg in enumerate(segments, start=1):
                acc_parts.append(seg)
                key = " › ".join(acc_parts)
                if key == doc.title and depth_idx == 1:
                    parent = root
                    continue
                existing = node_index.get(key)
                if existing is None:
                    counter += 1
                    existing = TreeNode(
                        node_id=f"sec::{doc.doc_id}::{counter}",
                        title=seg,
                        section_path=key,
                        tenant_id=doc.tenant_id,
                        doc_id=doc.doc_id,
                        acl_roles=ch.acl_roles,
                        category=doc.category,
                        depth=depth_idx,
                    )
                    node_index[key] = existing
                    parent.children.append(existing)
                else:
                    # Union intermediate section ACL roles across child chunks (leaves enforce their own ACL)
                    existing.acl_roles = existing.acl_roles | ch.acl_roles
                parent = existing

            leaf = TreeNode(
                node_id=ch.chunk_id,
                title=ch.title,
                section_path=ch.section_path,
                tenant_id=ch.tenant_id,
                doc_id=ch.doc_id,
                acl_roles=ch.acl_roles,
                category=doc.category,
                depth=parent.depth + 1,
                chunk=ch,
            )
            parent.children.append(leaf)

        self._roots[(doc.tenant_id, doc.doc_id)] = root

    def dump_tree_outline(self, ctx: RequestContext, doc_id: str) -> dict[str, Any] | None:
        """Return JSON-serializable outline tree for an authorized document."""
        root = self._roots.get((ctx.tenant_id, doc_id))
        if root is None or not ctx.can_access_roles(root.acl_roles):
            return None

        def _serialize(node: TreeNode) -> dict[str, Any]:
            return {
                "node_id": node.node_id,
                "title": node.title,
                "depth": node.depth,
                "is_leaf": node.chunk is not None,
                "children": [
                    _serialize(child)
                    for child in node.children
                    if ctx.can_access_roles(child.acl_roles)
                ],
            }

        return _serialize(root)

    def _collect_leaves(self, node: TreeNode, ctx: RequestContext) -> list[TreeNode]:
        out: list[TreeNode] = []
        for child in node.children:
            if not ctx.can_access_roles(child.acl_roles):
                continue
            if child.chunk is not None:
                out.append(child)
            else:
                out.extend(self._collect_leaves(child, ctx))
        return out

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
        category: str | None = None,
        metadata_filter: Any | None = None,
    ) -> list[RetrievedEvidence]:
        """Vectorless beam-pruned top-down tree navigation with strict tenant/ACL/category/metadata Pre-Filtering."""
        from meowrag.retrieval.query_intelligence import FilterGroup, evaluate_filter_ast

        active_filter = metadata_filter if isinstance(metadata_filter, FilterGroup) else None
        q_tokens = set(_tokenize_cjk_and_words(query))
        if not q_tokens:
            return []

        scored_leaves: list[RetrievedEvidence] = []
        for (tenant_id, _), root in self._roots.items():
            if tenant_id != ctx.tenant_id or not ctx.can_access_roles(root.acl_roles):
                continue
            if category is not None and root.category != category:
                continue

            root_tokens = set(_tokenize_cjk_and_words(root.title))
            root_bonus = 0.20 * (len(q_tokens & root_tokens) / len(q_tokens))

            # Collect top-level branches + direct leaves
            branches = [c for c in root.children if c.chunk is None and ctx.can_access_roles(c.acl_roles)]
            direct_leaves = [c for c in root.children if c.chunk is not None and ctx.can_access_roles(c.acl_roles)]

            selected_branches: list[TreeNode]
            if self._llm_branch_selector is not None and branches:
                candidates = [
                    {"node_id": b.node_id, "title": b.title, "section_path": b.section_path}
                    for b in branches
                ]
                chosen_ids = set(await self._llm_branch_selector(query, candidates))
                selected_branches = [b for b in branches if b.node_id in chosen_ids] or branches[: self._beam_width]
            else:
                ranked_branches = sorted(
                    branches,
                    key=lambda b: len(q_tokens & set(_tokenize_cjk_and_words(b.section_path)))
                    + 0.25
                    * sum(
                        len(q_tokens & set(_tokenize_cjk_and_words(lv.chunk.content)))
                        for lv in self._collect_leaves(b, ctx)
                        if lv.chunk is not None
                    ),
                    reverse=True,
                )
                selected_branches = ranked_branches[: self._beam_width]

            candidate_leaves: list[tuple[float, TreeNode]] = []
            for lv in direct_leaves:
                candidate_leaves.append((0.0, lv))
            for br in selected_branches:
                br_tokens = set(_tokenize_cjk_and_words(br.section_path))
                br_score = 0.35 * (len(q_tokens & br_tokens) / len(q_tokens))
                for lv in self._collect_leaves(br, ctx):
                    lv_sec_tokens = set(_tokenize_cjk_and_words(lv.section_path))
                    sec_score = max(br_score, 0.35 * (len(q_tokens & lv_sec_tokens) / len(q_tokens)))
                    candidate_leaves.append((sec_score, lv))

            for branch_score, leaf in candidate_leaves:
                if leaf.chunk is None:
                    continue
                if active_filter is not None:
                    probe = RetrievedEvidence(chunk=leaf.chunk, score=0.0, source_engine=self.engine_name)
                    if not evaluate_filter_ast(probe, active_filter):
                        continue
                leaf_tokens = set(_tokenize_cjk_and_words(leaf.chunk.content))
                leaf_overlap = len(q_tokens & leaf_tokens) / len(q_tokens)
                total = root_bonus + branch_score + 0.65 * leaf_overlap
                if total > 0.05:
                    scored_leaves.append(
                        RetrievedEvidence(
                            chunk=leaf.chunk,
                            score=round(min(1.0, total), 6),
                            source_engine=self.engine_name,
                        )
                    )

        scored_leaves.sort(key=lambda e: e.score, reverse=True)
        return scored_leaves[:top_k]
