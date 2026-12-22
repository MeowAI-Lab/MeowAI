"""100% Standalone Zero-RAG 3-Tier Progressive Wiki Query Engine & `file-back` Compounding.

Executes completely WITHOUT Vector DBs or Embedding models:
- L1: Thin ACL-filtered `index.md` / `DocMap` orientation.
- L2: CJK FTS5 + BM25 strong-signal short-circuit + 4-signal `[[wikilinks]]` 2-hop graph + RE2 grep.
- L3: Primary `raw/` traceability + `VerbatimCitationGate` + Trust Calibration (`needs_human_verification`
      when hitting `contested`, `low`-confidence, or stale >90d pages).
- `file_back`: Compounds high-value answers into `wiki/syntheses/<slug>` (default `draft` + review queue).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowwiki.domain.context import RequestContext
from meowwiki.domain.models import Chunk, Citation, RetrievedEvidence
from meowwiki.retrieval.citation_gate import VerbatimCitationGate
from meowwiki.security.injection import assert_no_direct_injection
from meowwiki.security.pii import DualEndPIIGateway
from meowwiki.wiki.models import (
    WikiFrontmatter,
    WikiLogEntry,
    WikiPageRecord,
    WikiReviewItem,
)
from meowwiki.wiki.search import WikiSearchEngine
from meowwiki.wiki.store import SQLiteWikiStore

_EXACT_CODE_RE = re.compile(r"\b[A-Za-z]{2,8}-[A-Za-z0-9]{1,8}(?:-[A-Za-z0-9]{1,8})?\b")


class WikiQueryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    question: str
    answer: str
    citations: list[Citation] = Field(default_factory=list)
    consulted_slugs: list[str] = Field(default_factory=list)
    raw_sources_checked: list[str] = Field(default_factory=list)
    hop_count: int = Field(default=0, ge=0)
    bm25_short_circuit: bool = False
    refused: bool = False
    refusal_reason: str | None = None
    needs_human_verification: bool = False
    verification_warnings: list[str] = Field(default_factory=list)


class WikiQueryEngine:
    """Zero-vector 3-tier progressive Wiki QA & knowledge compounding engine."""

    def __init__(
        self,
        *,
        store: SQLiteWikiStore,
        search_engine: WikiSearchEngine,
        citation_gate: VerbatimCitationGate | None = None,
        pii_gateway: DualEndPIIGateway | None = None,
        stale_days: int = 90,
        score_floor: float = 0.15,
    ) -> None:
        self._store = store
        self._search = search_engine
        self._citation_gate = citation_gate or VerbatimCitationGate()
        self._pii = pii_gateway or DualEndPIIGateway()
        self._stale_days = stale_days
        self._score_floor = score_floor

    async def query(
        self,
        ctx: RequestContext,
        question: str,
        *,
        top_k: int = 5,
        page_type: str | None = None,
        now: datetime | None = None,
    ) -> WikiQueryResponse:
        """Execute standalone L1 -> L2 -> L3 Wiki navigation without any vector RAG."""
        safe_q = assert_no_direct_injection(question)
        redacted_q = (await self._pii.redact_for_llm(safe_q)).redacted_text

        hops = 0
        # L1: Thin index/navigation orient
        hops += 1
        search_res = await self._search.search(
            ctx,
            redacted_q,
            top_k=top_k,
            page_type=page_type,
        )

        # L2: Exact-code RE2 grep boost if query names SKU/error code
        codes = _EXACT_CODE_RE.findall(redacted_q)
        grep_hits: list[dict[str, Any]] = []
        if codes:
            hops += 1
            grep_hits = await self._search.grep_pages(ctx, re.escape(codes[0]), limit=10)

        above_floor = [h for h in search_res.hits if h.score >= self._score_floor]
        if not above_floor and not grep_hits:
            return WikiQueryResponse(
                run_id=ctx.run_id,
                question=redacted_q,
                answer="Wiki 知识库中未检索到与该问题充分匹配的已授权页面，已拒答以避免编造。",
                hop_count=hops,
                bm25_short_circuit=search_res.bm25_short_circuit,
                refused=True,
                refusal_reason="INSUFFICIENT_WIKI_EVIDENCE",
            )

        # L3: Inspect top matched Wiki pages & trace primary `raw/` anchors
        consulted_pages: list[WikiPageRecord] = []
        seen_slugs: set[str] = set()
        for hit in above_floor[:3]:
            if hit.page.frontmatter.slug not in seen_slugs:
                seen_slugs.add(hit.page.frontmatter.slug)
                consulted_pages.append(hit.page)
                hops += 1

        for gh in grep_hits[:2]:
            g_slug = str(gh["slug"])
            if g_slug not in seen_slugs:
                p = await self._store.get_page(ctx, g_slug)
                if p is not None:
                    seen_slugs.add(g_slug)
                    consulted_pages.append(p)
                    hops += 1

        # Build verifiable evidence pool & collect trust calibration warnings
        ref_now = now or datetime.now(UTC)
        stale_cutoff = ref_now - timedelta(days=self._stale_days)
        evidence_pool: dict[str, RetrievedEvidence] = {}
        citations: list[Citation] = []
        bullet_lines: list[str] = []
        raw_sources_checked: list[str] = []
        warnings: list[str] = []

        for page in consulted_pages:
            fm = page.frontmatter
            if fm.status == "contested":
                warnings.append(f"页面 [[{fm.slug}]] 当前存在跨源冲突（status=contested），请人工复核。")
            if fm.confidence == "low":
                warnings.append(f"页面 [[{fm.slug}]] 置信度较低（confidence=low）。")
            if fm.last_verified < stale_cutoff:
                warnings.append(f"页面 [[{fm.slug}]] 超过 {self._stale_days} 天未复核（stale）。")

            # Verify raw source existence (L3 primary source anchor)
            for raw_ref in fm.sources:
                src_id = raw_ref.split("#", 1)[0].removeprefix("raw/sources/").removesuffix(".md")
                raw_obj = await self._store.get_raw_source(ctx, src_id)
                if raw_obj is not None and raw_obj.rel_path not in raw_sources_checked:
                    raw_sources_checked.append(raw_obj.rel_path)

            chunk_id = f"wiki::{fm.slug}::v{fm.version}"
            ch = Chunk(
                chunk_id=chunk_id,
                doc_id=fm.slug,
                tenant_id=fm.tenant_id,
                title=fm.title,
                content=page.body,
                acl_roles=frozenset(fm.acl_roles),
            )
            evidence_pool[chunk_id] = RetrievedEvidence(
                chunk=ch,
                score=1.0,
                source_engine="wiki_zero_rag",
            )

            quote = self._pick_best_quote(page, redacted_q)
            if quote:
                citations.append(Citation(doc_id=fm.slug, chunk_id=chunk_id, verbatim_quote=quote))
                bullet_lines.append(f"- [[{fm.slug}|{fm.title}]]：{quote}")

        answer = "根据企业 LLM Wiki（零向量直检）已授权证据：\n" + "\n".join(bullet_lines)
        verified_citations = self._citation_gate.verify(
            answer=answer,
            citations=citations,
            evidence_pool=evidence_pool,
            require_citations=True,
        )

        # Redact final answer for human UI (Fail-Closed PII)
        safe_answer = (await self._pii.redact_for_human_ui(answer)).redacted_text

        return WikiQueryResponse(
            run_id=ctx.run_id,
            question=redacted_q,
            answer=safe_answer,
            citations=verified_citations,
            consulted_slugs=[p.frontmatter.slug for p in consulted_pages],
            raw_sources_checked=raw_sources_checked,
            hop_count=hops,
            bm25_short_circuit=search_res.bm25_short_circuit,
            refused=False,
            needs_human_verification=bool(warnings),
            verification_warnings=warnings,
        )

    @staticmethod
    def _pick_best_quote(page: WikiPageRecord, query: str) -> str:
        q_terms = [w.lower() for w in re.findall(r"[A-Za-z0-9_-]{2,}|[\u4e00-\u9fff]{2,}", query)]
        best_line = ""
        best_hits = -1
        for raw_ln in page.body.splitlines():
            ln = raw_ln.strip()
            if len(ln) < 6 or ln.startswith("#") or ln.startswith("<!--"):
                continue
            low = ln.lower()
            hits = sum(1 for t in q_terms if t in low)
            if hits > best_hits:
                best_hits = hits
                best_line = ln
        if best_line:
            return best_line[:140]
        return page.body.strip()[:140]

    async def file_back(
        self,
        ctx: RequestContext,
        *,
        title: str,
        question: str,
        answer: str,
        source_slugs: list[str],
        auto_publish: bool = False,
    ) -> dict[str, Any]:
        """Compound a verified high-value Q&A synthesis back into `wiki/syntheses/` (Ch 06).

        Defaults to `status="draft"` + `WikiReviewItem(kind="edit_proposal")` so unreviewed
        chat outputs NEVER silently pollute shared enterprise Wiki pages.
        """
        safe_title = (await self._pii.redact_for_human_ui(title)).redacted_text
        safe_question = (await self._pii.redact_for_human_ui(question)).redacted_text
        safe_answer = (await self._pii.redact_for_human_ui(answer)).redacted_text
        slug_tail = re.sub(r"[^a-zA-Z0-9_-]+", "-", safe_title.lower()).strip("-") or f"syn-{ctx.run_id[-6:]}"
        slug = f"syntheses/{slug_tail[:80]}"

        # Collect authoritative source refs & derive conservative ACL from consulted pages (never downgrade to public!)
        collected_sources: set[str] = set()
        valid_links: list[str] = []
        consulted_acl_sets: list[set[str]] = []
        for s in source_slugs:
            p = await self._store.get_page(ctx, s)
            if p is not None:
                valid_links.append(p.frontmatter.slug)
                collected_sources.update(p.frontmatter.sources)
                consulted_acl_sets.append(set(p.frontmatter.acl_roles))

        if consulted_acl_sets:
            if any("public" not in aset for aset in consulted_acl_sets):
                non_pub_sets = [aset - {"public"} for aset in consulted_acl_sets if (aset - {"public"})]
                common_non_pub = set.intersection(*non_pub_sets) if non_pub_sets else set()
                derived_acl = sorted(common_non_pub) if common_non_pub else ["admin"]
            else:
                common_all = set.intersection(*consulted_acl_sets)
                derived_acl = sorted(common_all) if common_all else ["public"]
        else:
            non_pub_caller = ctx.acl_roles - {"public"}
            derived_acl = sorted(non_pub_caller) if non_pub_caller else ["public"]

        links_md = ", ".join(f"[[{s}]]" for s in valid_links) if valid_links else "无"
        body = (
            f"# {safe_title}\n\n"
            f"## 原始问题\n{safe_question.strip()}\n\n"
            f"## 综合结论 ([inferred])\n{safe_answer.strip()}\n\n"
            f"## 引用 Wiki 页面\n- [inferred] 参考页面：{links_md}\n"
        )

        fm = WikiFrontmatter(
            slug=slug,
            title=safe_title,
            type="synthesis",
            summary=f"问答沉淀：{safe_question[:40]}",
            tags=["synthesis", "file-back"],
            status="active" if auto_publish else "draft",
            confidence="high" if valid_links else "medium",
            sources=sorted(collected_sources),
            tenant_id=ctx.tenant_id,
            acl_roles=derived_acl,
        )
        saved = await self._store.save_page(
            WikiPageRecord(frontmatter=fm, body=body),
            reason="file_back_synthesis",
            author_id=ctx.user_id,
            caller_ctx=ctx,
        )

        review_id: str | None = None
        if not auto_publish:
            rev = await self._store.create_review(
                WikiReviewItem(
                    tenant_id=ctx.tenant_id,
                    kind="edit_proposal",
                    slug=saved.frontmatter.slug,
                    severity="LOW",
                    summary=f"问答沉淀待审发布：{title}",
                    diff_preview=safe_answer[:300],
                )
            )
            review_id = rev.review_id

        await self._store.append_log(
            WikiLogEntry(
                tenant_id=ctx.tenant_id,
                operation="file_back",
                summary=f"Filed synthesis '{title}' (status={saved.frontmatter.status})",
                affected_slugs=[saved.frontmatter.slug],
            )
        )
        return {
            "slug": saved.frontmatter.slug,
            "version": saved.frontmatter.version,
            "status": saved.frontmatter.status,
            "review_id": review_id,
        }
