"""Dual-Layer Wiki Health Linter (3-Part Prompt Formula), AutoFix & `sweep_reviews`.

Absorbs LLMWiki + WeKnora + Ch 06/09 best practices:
- Tier 1 Deterministic Linter (0 Token, ms-level):
  1. Broken `[[wikilinks]]` + Wanted-Pages (Knowledge Gap) frequency ranking.
  2. Orphan pages — strictly counts inbound links from OTHER content pages only
     (NEVER counts `index.md`/`sub-index`/`overview.md`, fixing classic false-negative trap!).
  3. Missing `raw/` source file references.
  4. Oversized pages (`> 400 lines`).
  5. Stale pages (`last_verified > 90 days`).
  6. Cross-page numeric warranty contradictions.
- Every defect uses the 3-Part Prompt Formula: `[VIOLATION] ... | [FIX] ... | [DOC] SCHEMA.md §...`.
- `auto_fix` + `sweep_reviews` automatically resolves fixed review queue items!
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowwiki.domain.context import RequestContext
from meowwiki.wiki.models import WikiFrontmatter, WikiLogEntry, WikiPageRecord
from meowwiki.wiki.store import SQLiteWikiStore

_WARRANTY_CLAIM_RE = re.compile(r"\b([A-Z]{2,8}-[A-Z0-9-]+)\b[^\n。]*?(\d+)\s*年[^\n。]*?质保")
_IGNORED_INDEX_SLUGS: frozenset[str] = frozenset({"index", "overview", "log"})


class WikiLintIssue(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    code: str
    severity: str
    slug: str
    violation: str
    fix: str
    doc_ref: str
    target: str | None = None

    @property
    def prompt_message(self) -> str:
        return f"[VIOLATION] {self.violation} | [FIX] {self.fix} | [DOC] {self.doc_ref}"


class WikiLintReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_pages: int
    healthy: bool
    issues: list[WikiLintIssue] = Field(default_factory=list)
    wanted_pages: list[dict[str, Any]] = Field(default_factory=list)
    orphan_slugs: list[str] = Field(default_factory=list)
    broken_link_count: int = 0
    contradiction_count: int = 0
    stale_count: int = 0
    oversized_count: int = 0


class WikiLinter:
    """0-Token deterministic structural + numeric contradiction Linter with AutoFix & review sweeping."""

    def __init__(
        self,
        store: SQLiteWikiStore,
        *,
        max_lines_per_page: int = 400,
        stale_days: int = 90,
    ) -> None:
        self._store = store
        self._max_lines = max_lines_per_page
        self._stale_days = stale_days

    async def run_lint(
        self,
        ctx: RequestContext,
        *,
        now: datetime | None = None,
    ) -> WikiLintReport:
        """Run 0-Token structural & contradiction audit over caller's authorized Wiki pages."""
        pages = await self._store.list_pages(ctx)
        raw_sources = await self._store.list_raw_sources(ctx)
        raw_rel_paths = {s.rel_path for s in raw_sources}

        known_slugs = {p.frontmatter.slug for p in pages}
        content_pages = [
            p
            for p in pages
            if p.frontmatter.slug not in _IGNORED_INDEX_SLUGS
            and not p.frontmatter.slug.startswith("sub-index/")
        ]

        inbound_from_content: dict[str, int] = defaultdict(int)
        wanted_counter: Counter[str] = Counter()
        warranty_claims: dict[str, set[tuple[str, str]]] = defaultdict(set)
        issues: list[WikiLintIssue] = []

        ref_now = now or datetime.now(UTC)
        stale_cutoff = ref_now - timedelta(days=self._stale_days)

        broken_count = 0
        oversized_count = 0
        stale_count = 0

        for page in content_pages:
            fm = page.frontmatter
            slug = fm.slug

            # 1. Oversized page check (> 400 lines)
            if page.line_count > self._max_lines:
                oversized_count += 1
                issues.append(
                    WikiLintIssue(
                        code="OVERSIZED_PAGE",
                        severity="MEDIUM",
                        slug=slug,
                        violation=f"Page '{slug}' has {page.line_count} lines (exceeds {self._max_lines} cap).",
                        fix=f"Split '{slug}' into a ~150-line hub page plus atomic sub-pages linked via [[wikilinks]].",
                        doc_ref="SCHEMA.md §5",
                    )
                )

            # 2. Broken [[wikilinks]] & Wanted-Pages ranking
            for target in page.wikilinks:
                if target in known_slugs:
                    if target != slug:
                        inbound_from_content[target] += 1
                else:
                    broken_count += 1
                    wanted_counter[target] += 1
                    issues.append(
                        WikiLintIssue(
                            code="BROKEN_WIKILINK",
                            severity="HIGH",
                            slug=slug,
                            target=target,
                            violation=f"Page '{slug}' links to missing target '[[{target}]]'.",
                            fix=f"Create stub page '{target}' via auto_fix or rewrite [[{target}]] to an existing slug.",
                            doc_ref="SCHEMA.md §2",
                        )
                    )

            # 3. Raw source anchor existence (checked even when raw_rel_paths is empty!)
            for raw_ref in fm.sources:
                base_path = raw_ref.split("#", 1)[0]
                if base_path not in raw_rel_paths:
                    issues.append(
                        WikiLintIssue(
                            code="MISSING_RAW_SOURCE",
                            severity="HIGH",
                            slug=slug,
                            target=base_path,
                            violation=f"Frontmatter source '{base_path}' on '{slug}' does not exist in raw/.",
                            fix=f"Restore '{base_path}' into raw/sources/ or retract stale claims from '{slug}'.",
                            doc_ref="SCHEMA.md §1",
                        )
                    )

            # 4. Staleness (> 90 days since last_verified)
            if fm.last_verified < stale_cutoff:
                stale_count += 1
                issues.append(
                    WikiLintIssue(
                        code="STALE_PAGE",
                        severity="LOW",
                        slug=slug,
                        violation=f"Page '{slug}' has not been verified for over {self._stale_days} days.",
                        fix=f"Re-verify '{slug}' against primary raw/ sources and refresh `last_verified`.",
                        doc_ref="SCHEMA.md §2",
                    )
                )

            # 5. Collect warranty year claims for cross-page contradiction detection
            for sku, years in _WARRANTY_CLAIM_RE.findall(page.body):
                warranty_claims[sku].add((years, slug))

        # 6. Orphan page check (strictly inbound from OTHER content pages — excludes index.md!)
        orphan_slugs: list[str] = []
        if len(content_pages) > 1:
            for page in content_pages:
                slug = page.frontmatter.slug
                if inbound_from_content[slug] == 0 and not [t for t in page.wikilinks if t in known_slugs]:
                    orphan_slugs.append(slug)
                    issues.append(
                        WikiLintIssue(
                            code="ORPHAN_PAGE",
                            severity="LOW",
                            slug=slug,
                            violation=f"Page '{slug}' has 0 inbound content-page links and 0 valid outgoing links.",
                            fix=f"Add relevant [[{slug}]] links from parent concept/source pages.",
                            doc_ref="SCHEMA.md §2",
                        )
                    )

        # 7. Cross-page warranty contradictions
        contradiction_count = 0
        for sku, claims in warranty_claims.items():
            distinct_years = sorted({y for y, _ in claims})
            if len(distinct_years) > 1:
                contradiction_count += 1
                affected = sorted({s for _, s in claims})
                issues.append(
                    WikiLintIssue(
                        code="CROSS_PAGE_CONTRADICTION",
                        severity="HIGH",
                        slug=affected[0],
                        target=sku,
                        violation=(
                            f"Entity '{sku}' has conflicting warranty years {distinct_years} across pages {affected}."
                        ),
                        fix=(
                            "Mark outdated page `status: superseded` or place both claims under "
                            "`## Contested / Disagreements` with `status: contested`."
                        ),
                        doc_ref="SCHEMA.md §3",
                    )
                )

        wanted_pages = [
            {"target_slug": target, "inbound_refs": count}
            for target, count in wanted_counter.most_common(20)
        ]

        missing_raw_count = sum(1 for iss in issues if iss.code == "MISSING_RAW_SOURCE")
        has_high_or_structural = bool(
            broken_count or oversized_count or contradiction_count or missing_raw_count
        )
        return WikiLintReport(
            total_pages=len(content_pages),
            healthy=not has_high_or_structural,
            issues=issues,
            wanted_pages=wanted_pages,
            orphan_slugs=sorted(orphan_slugs),
            broken_link_count=broken_count,
            contradiction_count=contradiction_count,
            stale_count=stale_count,
            oversized_count=oversized_count,
        )

    async def auto_fix(
        self,
        ctx: RequestContext,
        *,
        create_stubs_for_broken_links: bool = True,
    ) -> dict[str, Any]:
        """Deterministically create draft stubs for broken wikilinks and sweep resolved reviews."""
        report = await self.run_lint(ctx)
        created_stubs: list[str] = []

        if create_stubs_for_broken_links:
            non_pub_caller = ctx.acl_roles - {"public"}
            safe_stub_acl = sorted(non_pub_caller) if non_pub_caller else ["public"]
            for item in report.wanted_pages:
                target_slug = str(item["target_slug"]).strip("/")
                if not target_slug or await self._store.get_page(ctx, target_slug) is not None:
                    continue
                leaf = target_slug.split("/")[-1]
                page_type = (
                    "entity"
                    if target_slug.startswith("entities/")
                    else ("concept" if target_slug.startswith("concepts/") else "concept")
                )
                stub = WikiPageRecord(
                    frontmatter=WikiFrontmatter(
                        slug=target_slug,
                        title=f"{leaf}（待补充 Stub）",
                        type=page_type,  # type: ignore[arg-type]
                        summary=f"由 WikiLinter AutoFix 自动创建的红链占位页：{leaf}",
                        status="draft",
                        confidence="low",
                        tenant_id=ctx.tenant_id,
                        acl_roles=safe_stub_acl,
                    ),
                    body=(
                        f"# {leaf}（待补充 Stub）\n\n"
                        "## Open Questions\n"
                        f"- [open-question] 该页面由红链自动创建，请补充来自 `raw/` 的权威原文资料。\n"
                    ),
                )
                await self._store.save_page(
                    stub,
                    reason="linter_autofix_stub",
                    author_id=ctx.user_id,
                    caller_ctx=ctx,
                )
                created_stubs.append(target_slug)

        swept = await self.sweep_reviews(ctx)
        if created_stubs:
            await self._store.append_log(
                WikiLogEntry(
                    tenant_id=ctx.tenant_id,
                    operation="lint",
                    summary=f"AutoFix created {len(created_stubs)} stub(s), swept {swept} resolved review(s)",
                    affected_slugs=created_stubs,
                )
            )
        return {
            "created_stubs": created_stubs,
            "swept_reviews": swept,
        }

    async def sweep_reviews(self, ctx: RequestContext) -> int:
        """Auto-resolve open review items whose underlying Wiki defects have been fixed (LLMWiki)."""
        report = await self.run_lint(ctx)
        active_by_kind: dict[str, set[str]] = defaultdict(set)
        for issue in report.issues:
            if issue.code == "BROKEN_WIKILINK":
                active_by_kind["broken_link"].add(issue.slug)
            elif issue.code == "ORPHAN_PAGE":
                active_by_kind["orphan"].add(issue.slug)
            elif issue.code == "CROSS_PAGE_CONTRADICTION":
                active_by_kind["contradiction"].add(issue.slug)
            elif issue.code == "STALE_PAGE":
                active_by_kind["stale"].add(issue.slug)

        open_reviews = await self._store.list_reviews(ctx, status="open")
        resolved_count = 0
        for item in open_reviews:
            # Never auto-close HIGH contradictions or retraction-generated stale reviews without human sign-off!
            if (
                item.kind in ("broken_link", "orphan")
                and item.slug not in active_by_kind.get(item.kind, set())
                and await self._store.resolve_review(ctx, item.review_id, status="resolved")
            ):
                resolved_count += 1
        return resolved_count

    async def run_cursor_batched_lint(
        self,
        ctx: RequestContext,
        *,
        batch_size: int = 200,
    ) -> dict[str, Any]:
        """WeKnora cursor-batched low-memory Lint + LLMWiki Levenshtein/Bigram link suggestions + 0-100 health score."""
        import difflib

        pages = await self._store.list_pages(ctx)
        all_slugs = [p.frontmatter.slug for p in pages]
        slug_set = set(all_slugs)
        batches_processed = 0
        suggestions: list[dict[str, Any]] = []

        for start in range(0, len(pages), max(1, batch_size)):
            batch = pages[start : start + max(1, batch_size)]
            batches_processed += 1
            for page in batch:
                for target in page.wikilinks:
                    if target not in slug_set:
                        matches = difflib.get_close_matches(target, all_slugs, n=1, cutoff=0.74)
                        suggestions.append(
                            {
                                "source_slug": page.frontmatter.slug,
                                "broken_target": target,
                                "suggested_slug": matches[0] if matches else None,
                            }
                        )

        full_report = await self.run_lint(ctx)
        penalty = (
            full_report.broken_link_count * 8
            + full_report.contradiction_count * 15
            + len(full_report.orphan_slugs) * 4
            + full_report.oversized_count * 5
            + full_report.stale_count * 3
        )
        health_score = max(0, min(100, 100 - penalty))
        return {
            "total_pages": full_report.total_pages,
            "batches_processed": batches_processed,
            "batch_size": max(1, batch_size),
            "health_score": health_score,
            "healthy": full_report.healthy,
            "broken_link_suggestions": suggestions,
            "report": full_report.model_dump(mode="json"),
        }
