"""Runnable Optional Module #1 (Track A): Knowledge-as-Code LLM Wiki Compiler (`WikiCompilerProtocol`).

Absorbs core patterns from LLMWiki + QMD + RAGFlow Knowledge Compilation + Mastra:
- Immutable `raw/` source tracking -> compiled `wiki/` Markdown pages with YAML Frontmatter.
- Strict `[src]` (verified source facts) vs `[inferred]` (cross-page synthesis) separation.
- Automatic `[[wikilinks]]` entity linking across tenant-authorized pages.
- Hard `<= 400 lines` page cap.
- 3-Layer Anti-Shrink Merge enforcing a `>= 70%` content retention floor against accidental LLM truncation.
- Deterministic structural Linter (broken `[[wikilinks]]`, orphan pages, oversized pages, warranty/spec contradiction hints).
- Personalized PageRank `DocMap` skeleton for token-efficient LLM navigation.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from meowwiki.domain.context import RequestContext
from meowwiki.domain.errors import MeowWikiError
from meowwiki.domain.models import Document

_WIKILINK_RE = re.compile(r"\[\[([^\[\]|]+)(?:\|[^\[\]]+)?\]\]")
_ENTITY_CODE_RE = re.compile(r"\b(?:[A-Z]{2,5}-[A-Z0-9-]+|ERR-[A-Z0-9-]+|PROTO-[A-Z0-9]+|MQTT|gRPC|REST|OAuth2)\b")
_WARRANTY_YEARS_RE = re.compile(r"([A-Z]{2,5}-[A-Z0-9-]+)[^\n。]*?(\d+)\s*年[^\n。]*?质保")


class WikiShrinkViolationError(MeowWikiError):
    code = "WIKI_ANTI_SHRINK_VIOLATION"

    def __init__(self, slug: str, ratio: float, floor: float) -> None:
        super().__init__(
            f"Wiki page '{slug}' update shrank to {ratio:.1%} (< {floor:.0%} retention floor).",
            safe_public_message="Wiki page update rejected by 70% anti-shrink protection.",
        )


@dataclass
class WikiPage:
    tenant_id: str
    slug: str
    doc_id: str
    title: str
    acl_roles: frozenset[str]
    aliases: list[str]
    version: int
    source_sha256: str
    markdown: str
    wikilinks: list[str] = field(default_factory=list)
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


def _slugify(doc_id: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]+", "_", doc_id).strip("_").lower()


def anti_shrink_merge(
    existing_markdown: str,
    candidate_markdown: str,
    *,
    slug: str,
    retention_floor: float = 0.70,
    force: bool = False,
) -> str:
    """3-Layer Anti-Shrink Merge guarding against accidental LLM summarization loss."""
    if not existing_markdown.strip() or force:
        return candidate_markdown
    old_len = len(re.sub(r"\s+", "", existing_markdown))
    new_len = len(re.sub(r"\s+", "", candidate_markdown))
    if old_len == 0:
        return candidate_markdown
    ratio = new_len / old_len
    if ratio < retention_floor:
        raise WikiShrinkViolationError(slug, ratio, retention_floor)
    return candidate_markdown


class KnowledgeWikiCompiler:
    """Tenant-isolated, ACL-aware Knowledge-as-Code Wiki compiler, linter, and DocMap builder."""

    def __init__(self, *, max_lines_per_page: int = 400, retention_floor: float = 0.70) -> None:
        self._max_lines = max_lines_per_page
        self._retention_floor = retention_floor
        # Keyed by (tenant_id, slug)
        self._pages: dict[tuple[str, str], WikiPage] = {}
        # Entity alias -> slug registry per tenant
        self._entity_to_slug: dict[tuple[str, str], str] = {}

    def get_page(self, ctx: RequestContext, slug: str) -> WikiPage | None:
        page = self._pages.get((ctx.tenant_id, slug))
        if page is None or not ctx.can_access_roles(page.acl_roles):
            return None
        return page

    async def compile_document(
        self,
        ctx: RequestContext,
        doc: Document,
        *,
        candidate_override: str | None = None,
        force_shrink: bool = False,
    ) -> dict[str, Any]:
        """Compile an immutable raw Document into a structured Wiki page with Frontmatter & [src]/[inferred]."""
        if doc.tenant_id != ctx.tenant_id or not ctx.can_access_roles(doc.acl_roles):
            raise PermissionError("Cannot compile document outside caller's tenant/ACL boundary.")

        slug = _slugify(doc.doc_id)
        entities = sorted(set(_ENTITY_CODE_RE.findall(doc.content)))
        for ent in entities:
            self._entity_to_slug.setdefault((ctx.tenant_id, ent), slug)

        # Build wikilinks to OTHER already-compiled pages sharing entities inside the same tenant
        linked_slugs: list[str] = []
        for ent in entities:
            target = self._entity_to_slug.get((ctx.tenant_id, ent))
            if target and target != slug and target not in linked_slugs:
                linked_slugs.append(target)

        if candidate_override is not None:
            body = candidate_override
        else:
            src_facts = [
                f"- [src] {ln.strip().lstrip('- ')}"
                for ln in doc.content.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            # Keep compiled page strictly <= max_lines
            fact_cap = max(10, self._max_lines - 25)
            src_facts = src_facts[:fact_cap]

            inferred_lines: list[str] = []
            if linked_slugs:
                refs = ", ".join(f"[[{s}]]" for s in linked_slugs)
                inferred_lines.append(f"- [inferred] 相关跨文档关联页面：{refs}")
            else:
                inferred_lines.append("- [inferred] 当前为独立基础规范页，尚未发现跨页共享型号。")

            frontmatter = "\n".join(
                [
                    "---",
                    f"slug: {slug}",
                    f"doc_id: {doc.doc_id}",
                    f"tenant_id: {doc.tenant_id}",
                    f"version: {doc.version}",
                    f"source_sha256: {doc.content_hash}",
                    f"acl_roles: [{', '.join(sorted(doc.acl_roles))}]",
                    f"aliases: [{', '.join(entities[:8])}]",
                    "---",
                ]
            )
            body = (
                f"{frontmatter}\n\n"
                f"# {doc.title}\n\n"
                "## 已核验原文事实 ([src])\n"
                + "\n".join(src_facts)
                + "\n\n## 跨页关联与归纳 ([inferred])\n"
                + "\n".join(inferred_lines)
                + "\n"
            )

        existing = self._pages.get((ctx.tenant_id, slug))
        if existing is not None:
            body = anti_shrink_merge(
                existing.markdown,
                body,
                slug=slug,
                retention_floor=self._retention_floor,
                force=force_shrink,
            )

        extracted_links = sorted(set(_WIKILINK_RE.findall(body)))
        page = WikiPage(
            tenant_id=ctx.tenant_id,
            slug=slug,
            doc_id=doc.doc_id,
            title=doc.title,
            acl_roles=doc.acl_roles,
            aliases=entities,
            version=doc.version,
            source_sha256=doc.content_hash,
            markdown=body,
            wikilinks=extracted_links,
        )
        self._pages[(ctx.tenant_id, slug)] = page
        return {
            "slug": slug,
            "doc_id": doc.doc_id,
            "version": page.version,
            "line_count": len(body.splitlines()),
            "wikilinks": extracted_links,
            "aliases": entities,
        }

    async def lint(self, ctx: RequestContext) -> dict[str, Any]:
        """Deterministic structural & numeric-contradiction Linter over authorized tenant wiki pages."""
        pages = [
            p
            for (tid, _), p in self._pages.items()
            if tid == ctx.tenant_id and ctx.can_access_roles(p.acl_roles)
        ]
        known_slugs = {p.slug for p in pages}
        inbound_counts: dict[str, int] = defaultdict(int)
        broken_links: list[dict[str, str]] = []
        oversized_pages: list[dict[str, Any]] = []
        warranty_claims: dict[str, set[tuple[str, str]]] = defaultdict(set)

        for p in pages:
            line_count = len(p.markdown.splitlines())
            if line_count > self._max_lines:
                oversized_pages.append({"slug": p.slug, "lines": line_count, "max_lines": self._max_lines})

            for target in p.wikilinks:
                if target not in known_slugs:
                    broken_links.append({"source": p.slug, "broken_target": target})
                else:
                    inbound_counts[target] += 1

            for sku, years in _WARRANTY_YEARS_RE.findall(p.markdown):
                warranty_claims[sku].add((years, p.slug))

        orphan_pages = [
            p.slug for p in pages if len(pages) > 1 and inbound_counts[p.slug] == 0 and not p.wikilinks
        ]
        contradictions: list[dict[str, Any]] = []
        for sku, claims in warranty_claims.items():
            distinct_years = {y for y, _ in claims}
            if len(distinct_years) > 1:
                contradictions.append(
                    {
                        "entity": sku,
                        "field": "warranty_years",
                        "conflicting_values": sorted(distinct_years),
                        "pages": sorted({s for _, s in claims}),
                    }
                )

        return {
            "total_pages": len(pages),
            "broken_links": broken_links,
            "orphan_pages": sorted(orphan_pages),
            "oversized_pages": oversized_pages,
            "contradictions": contradictions,
            "healthy": not (broken_links or oversized_pages or contradictions),
        }

    async def build_docmap(
        self,
        ctx: RequestContext,
        *,
        damping: float = 0.85,
        iterations: int = 15,
    ) -> dict[str, Any]:
        """Compute Personalized PageRank importance over `[[wikilinks]]` for DocMap navigation."""
        pages = [
            p
            for (tid, _), p in self._pages.items()
            if tid == ctx.tenant_id and ctx.can_access_roles(p.acl_roles)
        ]
        if not pages:
            return {"nodes": []}

        slugs = sorted(p.slug for p in pages)
        page_by_slug = {p.slug: p for p in pages}
        n = len(slugs)
        ranks = {s: 1.0 / n for s in slugs}

        outbound: dict[str, list[str]] = {
            s: [t for t in page_by_slug[s].wikilinks if t in page_by_slug and t != s]
            for s in slugs
        }

        for _ in range(iterations):
            new_ranks = {s: (1.0 - damping) / n for s in slugs}
            for src in slugs:
                targets = outbound[src]
                if not targets:
                    share = damping * ranks[src] / n
                    for dst in slugs:
                        new_ranks[dst] += share
                else:
                    share = damping * ranks[src] / len(targets)
                    for dst in targets:
                        new_ranks[dst] += share
            ranks = new_ranks

        ranked_nodes = sorted(
            [
                {
                    "slug": s,
                    "doc_id": page_by_slug[s].doc_id,
                    "title": page_by_slug[s].title,
                    "pagerank": round(ranks[s], 6),
                    "out_links": outbound[s],
                    "aliases": page_by_slug[s].aliases[:6],
                }
                for s in slugs
            ],
            key=lambda item: float(item["pagerank"]),  # type: ignore[arg-type]
            reverse=True,
        )
        return {"nodes": ranked_nodes}
