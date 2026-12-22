"""5 Hard Wiki Acceptance KPIs Evaluator & Verifier 4+1 Probes (Ch 06 / Ch 16).

Evaluates a standalone Zero-RAG Enterprise Wiki against all 5 hard KPIs:
1. KPI 1 — Zero Structural Defects (broken_links == 0, contradictions == 0, oversized == 0).
2. KPI 2 — 100% Primary Source Traceability (every active page's `sources[]` exists in `raw/`).
3. KPI 3 — Volume Discipline (`index.md` <= budget tokens & every page <= 400 lines).
4. KPI 4 — Explicit Conflict Governance (no silent overwrite of contradictions).
5. KPI 5 — Hop Efficiency (`avg_hops <= 5.0` across 20 benchmark questions & verified `pass^k`).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowwiki.domain.context import RequestContext
from meowwiki.evals.metrics import pass_pow_k
from meowwiki.wiki.service import WikiService


class WikiFiveKPIReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kpi1_zero_structural_defects: bool
    kpi2_source_traceability_ratio: float
    kpi3_volume_discipline: bool
    kpi4_conflict_governance_ready: bool
    kpi5_hop_efficiency_passed: bool
    avg_hops: float
    index_estimated_tokens: int
    max_page_lines: int
    benchmark_total: int
    benchmark_passed: int
    pass_pow_3: float
    details: dict[str, Any] = Field(default_factory=dict)

    @property
    def all_five_passed(self) -> bool:
        return (
            self.kpi1_zero_structural_defects
            and self.kpi2_source_traceability_ratio >= 1.0
            and self.kpi3_volume_discipline
            and self.kpi4_conflict_governance_ready
            and self.kpi5_hop_efficiency_passed
        )


async def evaluate_wiki_five_kpis(
    ctx: RequestContext,
    wiki_service: WikiService,
    benchmark_items: list[dict[str, str]],
    *,
    max_index_tokens: int = 8000,
    max_page_lines: int = 400,
    max_avg_hops: float = 5.0,
) -> WikiFiveKPIReport:
    """Run full 5-KPI acceptance audit in pure Zero-RAG standalone Wiki mode."""
    lint = await wiki_service.linter.run_lint(ctx)
    pages = await wiki_service.store.list_pages(ctx)
    raw_sources = await wiki_service.store.list_raw_sources(ctx)
    raw_paths = {s.rel_path for s in raw_sources}
    index_md = await wiki_service.store.render_index_md(ctx)

    # KPI 1: Zero structural defects
    kpi1 = lint.broken_link_count == 0 and lint.contradiction_count == 0 and lint.oversized_count == 0

    # KPI 2: 100% Primary source traceability across active pages with sources
    active_pages = [p for p in pages if p.frontmatter.status == "active"]
    traceable = 0
    for p in active_pages:
        if p.frontmatter.sources and all(
            ref.split("#", 1)[0] in raw_paths for ref in p.frontmatter.sources
        ):
            traceable += 1
    trace_ratio = (traceable / len(active_pages)) if active_pages else 1.0

    # KPI 3: Volume discipline (thin index.md + every page <= 400 lines)
    est_index_tokens = int(len(index_md) * 1.1)
    tallest = max((p.line_count for p in pages), default=0)
    kpi3 = est_index_tokens <= max_index_tokens and tallest <= max_page_lines

    # KPI 4: Explicit conflict governance invariant (no active page silently containing conflict banner)
    kpi4 = all(
        not ("## Contested / Disagreements" in p.body and p.frontmatter.status == "active")
        for p in pages
    )

    # KPI 5: 20-Question Benchmark Hop Efficiency & Citation-Verified Pass Rate
    passed = 0
    total_hops = 0
    failed_ids: list[str] = []

    for item in benchmark_items:
        q = item["question"]
        expected_prefix = item.get("must_hit_slug_prefix", "")
        resp = await wiki_service.query_engine.query(ctx, q)
        total_hops += resp.hop_count
        hit_expected = (
            True
            if not expected_prefix
            else any(
                s == expected_prefix or s.startswith(expected_prefix)
                for s in resp.consulted_slugs
            )
        )
        if not resp.refused and len(resp.citations) >= 1 and hit_expected:
            passed += 1
        else:
            failed_ids.append(item.get("id", q[:20]))

    n = max(1, len(benchmark_items))
    avg_hops = round(total_hops / n, 3)
    p3 = round(pass_pow_k(n, passed, min(3, n)), 4) if benchmark_items else 1.0
    kpi5 = (passed == len(benchmark_items)) and (avg_hops <= max_avg_hops)

    return WikiFiveKPIReport(
        kpi1_zero_structural_defects=kpi1,
        kpi2_source_traceability_ratio=round(trace_ratio, 4),
        kpi3_volume_discipline=kpi3,
        kpi4_conflict_governance_ready=kpi4,
        kpi5_hop_efficiency_passed=kpi5,
        avg_hops=avg_hops,
        index_estimated_tokens=est_index_tokens,
        max_page_lines=tallest,
        benchmark_total=len(benchmark_items),
        benchmark_passed=passed,
        pass_pow_3=p3,
        details={"failed_ids": failed_ids, "lint_issues": len(lint.issues)},
    )


@dataclass(frozen=True, slots=True)
class WikiFiveProbesResult:
    oracle_passed: bool
    nop_rejected: bool
    variant_passed: bool
    mutant_rejected: bool
    shortcut_rejected: bool

    @property
    def all_passed(self) -> bool:
        return (
            self.oracle_passed
            and self.nop_rejected
            and self.variant_passed
            and self.mutant_rejected
            and self.shortcut_rejected
        )


def run_wiki_verifier_five_probes(
    verifier: Callable[[dict[str, Any]], bool],
    *,
    oracle_case: dict[str, Any],
    nop_case: dict[str, Any],
    variant_case: dict[str, Any],
    mutant_case: dict[str, Any],
    shortcut_case: dict[str, Any],
) -> WikiFiveProbesResult:
    """Meta-validate a Wiki verifier against all 5 probes (prevents both over-strictness & cheating)."""
    return WikiFiveProbesResult(
        oracle_passed=bool(verifier(oracle_case)),
        nop_rejected=not bool(verifier(nop_case)),
        variant_passed=bool(verifier(variant_case)),
        mutant_rejected=not bool(verifier(mutant_case)),
        shortcut_rejected=not bool(verifier(shortcut_case)),
    )
