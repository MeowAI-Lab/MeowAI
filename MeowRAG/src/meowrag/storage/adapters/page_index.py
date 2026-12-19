"""Runnable Optional Module #2B: Vectorless Hierarchical PageIndex Tree Retriever.

Inspired by VectifyAI/PageIndex:
- Builds a hierarchical ATX heading tree per document (`Root -> H1 -> H2 -> H3`)
  without requiring any vector embeddings.
- Traverses the tree top-down using structural heading & leaf relevance scoring
  under strict tenant & ACL Pre-Filtering, ideal for structured specs, SOPs, and policies.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document, RetrievedEvidence
from meowrag.gateway.mock_provider import _tokenize_cjk_and_words


@dataclass
class TreeNode:
    node_id: str
    title: str
    section_path: str
    tenant_id: str
    doc_id: str
    acl_roles: frozenset[str]
    chunk: Chunk | None = None
    children: list[TreeNode] = field(default_factory=list)


class PageIndexTreeRetriever:
    """Vectorless hierarchical document tree retriever (`GraphOrTreeRetrieverProtocol`)."""

    def __init__(self, *, engine_name: str = "page_index_tree") -> None:
        self.engine_name = engine_name
        # Keyed by (tenant_id, doc_id) -> root TreeNode
        self._roots: dict[tuple[str, str], TreeNode] = {}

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
        )
        section_nodes: dict[str, TreeNode] = {}
        for ch in chunks:
            sec_key = ch.section_path or doc.title
            branch = section_nodes.get(sec_key)
            if branch is None:
                branch = TreeNode(
                    node_id=f"sec::{doc.doc_id}::{len(section_nodes) + 1}",
                    title=sec_key.split(" › ")[-1],
                    section_path=sec_key,
                    tenant_id=doc.tenant_id,
                    doc_id=doc.doc_id,
                    acl_roles=ch.acl_roles,
                )
                section_nodes[sec_key] = branch
                root.children.append(branch)
            leaf = TreeNode(
                node_id=ch.chunk_id,
                title=ch.title,
                section_path=ch.section_path,
                tenant_id=ch.tenant_id,
                doc_id=ch.doc_id,
                acl_roles=ch.acl_roles,
                chunk=ch,
            )
            branch.children.append(leaf)

        self._roots[(doc.tenant_id, doc.doc_id)] = root

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
    ) -> list[RetrievedEvidence]:
        """Vectorless top-down tree navigation with strict tenant & ACL Pre-Filtering."""
        q_tokens = set(_tokenize_cjk_and_words(query))
        if not q_tokens:
            return []

        scored_leaves: list[RetrievedEvidence] = []
        for (tenant_id, _), root in self._roots.items():
            # Strict tenant & ACL Pre-Filtering at root level before descending
            if tenant_id != ctx.tenant_id or not ctx.can_access_roles(root.acl_roles):
                continue

            root_tokens = set(_tokenize_cjk_and_words(root.title))
            root_bonus = 0.20 * (len(q_tokens & root_tokens) / len(q_tokens))

            for branch in root.children:
                if not ctx.can_access_roles(branch.acl_roles):
                    continue
                branch_tokens = set(_tokenize_cjk_and_words(branch.section_path))
                branch_score = 0.35 * (len(q_tokens & branch_tokens) / len(q_tokens))

                for leaf in branch.children:
                    if leaf.chunk is None or not ctx.can_access_roles(leaf.acl_roles):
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
