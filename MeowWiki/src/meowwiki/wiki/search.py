"""Zero-Vector Multi-Signal Wiki Search, 4-Signal Wikilink Graph Expansion & Personalized PageRank DocMap.

100% independent of Vector DBs & Embedding models:
- BM25 Strong-Signal Short-Circuit (QMD: topScore >= 0.85 & gap >= 0.15).
- 4-Signal 2-Hop Graph Expansion (LLMWiki: direct_link=3.0, co_source=4.0, Adamic-Adar=1.5, type_affinity=1.0)
  strictly constrained to caller's authorized tenant/ACL view!
- ReDoS-safe linear regex grep across authorized Wiki pages.
- Fuzzy slug self-healing (`find_similar_slugs`) via difflib.
- Personalized PageRank `DocMap`.
"""

from __future__ import annotations

import asyncio
import difflib
import math
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from meowwiki.domain.context import RequestContext
from meowwiki.retrieval.explorer import validate_safe_regex
from meowwiki.wiki.models import WikiPageRecord
from meowwiki.wiki.store import SQLiteWikiStore


@dataclass(frozen=True, slots=True)
class WikiSearchHit:
    page: WikiPageRecord
    score: float
    matched_via: str
    snippet: str


@dataclass(frozen=True, slots=True)
class WikiSearchResult:
    query: str
    hits: list[WikiSearchHit] = field(default_factory=list)
    bm25_short_circuit: bool = False
    expanded_graph_slugs: list[str] = field(default_factory=list)


def _extract_snippet(page: WikiPageRecord, query: str, max_chars: int = 240) -> str:
    q_words = [w for w in re.findall(r"[A-Za-z0-9_-]{2,}|[\u4e00-\u9fff]{2,}", query) if w]
    for line in page.body.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        if any(w.lower() in clean.lower() for w in q_words):
            return clean[:max_chars]
    for line in page.body.splitlines():
        clean = line.strip()
        if clean and not clean.startswith("#"):
            return clean[:max_chars]
    return page.frontmatter.summary[:max_chars]


class WikiSearchEngine:
    """Zero-vector multi-signal search & PageRank DocMap engine over SQLiteWikiStore."""

    def __init__(
        self,
        store: SQLiteWikiStore,
        *,
        short_circuit_top_score: float = 0.85,
        short_circuit_gap: float = 0.15,
        rrf_k: int = 60,
    ) -> None:
        self._store = store
        self._sc_top = short_circuit_top_score
        self._sc_gap = short_circuit_gap
        self._rrf_k = rrf_k

    async def search(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 8,
        page_type: str | None = None,
        tag: str | None = None,
        enable_graph_expansion: bool = True,
    ) -> WikiSearchResult:
        """Run CJK FTS5 BM25 + optional 4-signal 2-hop wikilink graph expansion."""
        fts_hits = await self._store.fts_search(
            ctx,
            query,
            top_k=max(top_k * 2, 12),
            page_type=page_type,
            tag=tag,
        )
        if not fts_hits:
            return WikiSearchResult(query=query, hits=[], bm25_short_circuit=False)

        top1 = fts_hits[0][1]
        top2 = fts_hits[1][1] if len(fts_hits) > 1 else 0.0
        short_circuit = top1 >= self._sc_top and (top1 - top2) >= self._sc_gap

        if short_circuit or not enable_graph_expansion:
            return WikiSearchResult(
                query=query,
                hits=[
                    WikiSearchHit(
                        page=p,
                        score=s,
                        matched_via="fts5_bm25_short_circuit" if short_circuit else "fts5_bm25",
                        snippet=_extract_snippet(p, query),
                    )
                    for p, s in fts_hits[:top_k]
                ],
                bm25_short_circuit=short_circuit,
            )

        # 4-Signal 2-Hop Graph Expansion over caller's authorized pages only (strict ACL Pre-Filter!)
        all_auth_pages = await self._store.list_pages(ctx)
        by_slug = {p.frontmatter.slug: p for p in all_auth_pages}

        # Build authorized undirected adjacency + source sets for Adamic-Adar & co-source signals
        adj: dict[str, set[str]] = defaultdict(set)
        for p in all_auth_pages:
            src = p.frontmatter.slug
            for tgt in p.wikilinks:
                if tgt in by_slug and tgt != src:
                    adj[src].add(tgt)
                    adj[tgt].add(src)

        graph_scores: dict[str, float] = defaultdict(float)
        # Only expand high-signal seeds (>= 40% of top1 FTS score) so low-score noise never forms hijack cliques!
        seed_floor = max(0.15, top1 * 0.40)
        seed_slugs = [p.frontmatter.slug for p, s in fts_hits[:4] if s >= seed_floor]

        for seed_slug in seed_slugs:
            seed_page = by_slug.get(seed_slug)
            if seed_page is None:
                continue
            seed_sources = set(seed_page.frontmatter.sources)
            seed_neighbors = adj.get(seed_slug, set())

            for cand_slug, cand_page in by_slug.items():
                if cand_slug == seed_slug:
                    continue
                if page_type is not None and cand_page.frontmatter.type != page_type:
                    continue
                if tag is not None and tag not in cand_page.frontmatter.tags:
                    continue

                sig_score = 0.0
                # Signal 1: Direct wikilink (3.0)
                if cand_slug in seed_neighbors:
                    sig_score += 3.0
                # Signal 2: Co-source shared raw document (4.0)
                if seed_sources and (seed_sources & set(cand_page.frontmatter.sources)):
                    sig_score += 4.0
                # Signal 3: Adamic-Adar 2-hop shared neighbors (1.5)
                shared = seed_neighbors & adj.get(cand_slug, set())
                if shared:
                    aa = sum(1.0 / math.log(max(2, len(adj[n]) + 1)) for n in shared)
                    sig_score += 1.5 * min(2.0, aa)
                # Signal 4: Same page type affinity (1.0)
                if sig_score > 0 and cand_page.frontmatter.type == seed_page.frontmatter.type:
                    sig_score += 1.0

                if sig_score > 0:
                    graph_scores[cand_slug] = max(graph_scores[cand_slug], sig_score)

        # Score-preserving absolute-scale hybrid fusion (SurfSense principle):
        # preserves large BM25 score gaps while letting 4-signal graph expansion enrich top-K!
        fts_score_map = {p.frontmatter.slug: s for p, s in fts_hits}
        max_fts = max(fts_score_map.values(), default=1.0) or 1.0
        max_graph = max(graph_scores.values(), default=1.0) or 1.0

        all_candidate_slugs = set(fts_score_map) | set(graph_scores)
        fused: dict[str, float] = {}
        for slug in all_candidate_slugs:
            norm_fts = fts_score_map.get(slug, 0.0) / max_fts
            norm_graph = graph_scores.get(slug, 0.0) / max_graph
            fused[slug] = 0.75 * norm_fts + 0.25 * norm_graph

        max_f = max(fused.values(), default=1.0) or 1.0
        fts_set = set(fts_score_map)
        hits: list[WikiSearchHit] = []
        expanded_slugs: list[str] = []

        for slug, raw_s in sorted(fused.items(), key=lambda kv: kv[1], reverse=True)[:top_k]:
            page = by_slug.get(slug)
            if page is None:
                continue
            via = "fts5+graph4" if (slug in fts_set and slug in graph_scores) else (
                "fts5_bm25" if slug in fts_set else "graph4_2hop"
            )
            if slug not in fts_set:
                expanded_slugs.append(slug)
            hits.append(
                WikiSearchHit(
                    page=page,
                    score=round(raw_s / max_f, 6),
                    matched_via=via,
                    snippet=_extract_snippet(page, query),
                )
            )

        return WikiSearchResult(
            query=query,
            hits=hits,
            bm25_short_circuit=False,
            expanded_graph_slugs=expanded_slugs,
        )

    async def grep_pages(
        self,
        ctx: RequestContext,
        pattern: str,
        *,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """ReDoS-safe linear regex search across authorized Wiki pages (bounded time/bytes/limit)."""
        validate_safe_regex(pattern)
        compiled = re.compile(pattern, re.IGNORECASE)
        safe_limit = max(1, min(int(limit), 100))
        pages = await self._store.list_pages(ctx)

        def _scan_sync() -> list[dict[str, Any]]:
            matches: list[dict[str, Any]] = []
            scanned = 0
            deadline = time.monotonic() + 2.0
            for p in pages:
                for line_no, line in enumerate(p.markdown.splitlines(), start=1):
                    if time.monotonic() > deadline:
                        return matches
                    bounded_line = line[:65536]
                    scanned += len(bounded_line.encode("utf-8"))
                    if scanned > 1_048_576:
                        return matches
                    if compiled.search(bounded_line):
                        matches.append(
                            {
                                "slug": p.frontmatter.slug,
                                "title": p.frontmatter.title,
                                "line_no": line_no,
                                "line_text": bounded_line.strip(),
                            }
                        )
                        if len(matches) >= safe_limit:
                            return matches
            return matches

        return await asyncio.to_thread(_scan_sync)

    async def find_similar_slugs(self, ctx: RequestContext, missing_slug: str, *, n: int = 3) -> list[str]:
        """Self-healing fuzzy slug suggestion when an Agent mistypes a Wiki page slug (QMD/PageIndex)."""
        pages = await self._store.list_pages(ctx)
        candidates = [p.frontmatter.slug for p in pages]
        return difflib.get_close_matches(missing_slug, candidates, n=n, cutoff=0.45)

    async def build_docmap(
        self,
        ctx: RequestContext,
        *,
        damping: float = 0.85,
        iterations: int = 15,
    ) -> dict[str, Any]:
        """ACL-filtered Personalized PageRank DocMap over `wiki_page_links`."""
        pages = await self._store.list_pages(ctx)
        if not pages:
            return {"nodes": [], "edges": [], "total_pages": 0, "total_edges": 0}

        slugs = sorted(p.frontmatter.slug for p in pages)
        by_slug = {p.frontmatter.slug: p for p in pages}
        n = len(slugs)
        ranks = {s: 1.0 / n for s in slugs}
        outbound = {
            s: [t for t in by_slug[s].wikilinks if t in by_slug and t != s]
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

        nodes = sorted(
            [
                {
                    "slug": s,
                    "title": by_slug[s].frontmatter.title,
                    "type": by_slug[s].frontmatter.type,
                    "status": by_slug[s].frontmatter.status,
                    "summary": by_slug[s].frontmatter.summary,
                    "pagerank": round(ranks[s], 6),
                    "out_links": outbound[s],
                    "aliases": by_slug[s].frontmatter.aliases[:6],
                }
                for s in slugs
            ],
            key=lambda item: float(item["pagerank"]),  # type: ignore[arg-type]
            reverse=True,
        )
        edges = [
            {"source": src, "target": dst}
            for src in slugs
            for dst in outbound[src]
        ]
        return {"nodes": nodes, "edges": edges, "total_pages": n, "total_edges": len(edges)}

    async def absolute_hybrid_probe(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_threshold: float = 0.85,
        gap_threshold: float = 0.15,
        coverage_threshold: float = 0.80,
    ) -> dict[str, Any]:
        """SurfSense absolute lexical coverage + QMD 0-LLM strong-signal `/probe` shortcut (no RRF distortion)."""
        q_terms = {
            t.lower()
            for t in re.findall(r"[A-Za-z0-9_.-]{2,}|[\u4e00-\u9fff]{2}|[\u4e00-\u9fff]", query)
            if t.strip()
        }
        pages = await self._store.list_pages(ctx)
        if not q_terms or not pages:
            return {
                "shortcut_eligible": False,
                "top_score": 0.0,
                "score_gap": 0.0,
                "lexical_coverage": 0.0,
                "hit_slug": None,
                "digest_snippet": "",
            }

        scored: list[tuple[float, float, WikiPageRecord]] = []
        for p in pages:
            haystack = (
                f"{p.frontmatter.title} {p.frontmatter.summary} "
                f"{' '.join(p.frontmatter.aliases)} {' '.join(p.frontmatter.tags)} {p.body}"
            ).lower()
            matched = sum(1 for term in q_terms if term in haystack)
            coverage = matched / len(q_terms)
            title_bonus = 0.15 if any(t in p.frontmatter.title.lower() for t in q_terms) else 0.0
            abs_score = round(min(1.0, 0.85 * coverage + title_bonus), 4)
            scored.append((abs_score, round(coverage, 4), p))

        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        top_score, top_cov, top_page = scored[0]
        second_score = scored[1][0] if len(scored) > 1 else 0.0
        gap = round(top_score - second_score, 4)
        eligible = (
            top_score >= top_threshold
            and gap >= gap_threshold
            and top_cov >= coverage_threshold
            and top_page.frontmatter.status == "active"
        )
        return {
            "shortcut_eligible": eligible,
            "top_score": top_score,
            "score_gap": gap,
            "lexical_coverage": top_cov,
            "hit_slug": top_page.frontmatter.slug,
            "hit_title": top_page.frontmatter.title,
            "hit_status": top_page.frontmatter.status,
            "digest_snippet": _extract_snippet(top_page, query),
        }
