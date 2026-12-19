"""W2 tests: 100% Zero-Vector Standalone Wiki Ingest, Search, Query, file-back, Linter, AutoFix & Dreaming."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from tests.fixtures import DEFAULT_TENANT_ID, build_minimal_sample_documents

from meowwiki.domain.context import RequestContext
from meowwiki.wiki.dreaming import WikiDreamingEngine
from meowwiki.wiki.ingest import WikiIngestEngine, normalize_mermaid_blocks
from meowwiki.wiki.linter import WikiLinter
from meowwiki.wiki.models import RawSource, WikiFrontmatter, WikiPageRecord, WikiReviewItem
from meowwiki.wiki.query_engine import WikiQueryEngine
from meowwiki.wiki.search import WikiSearchEngine
from meowwiki.wiki.store import SQLiteWikiStore


async def _seed_zero_rag_sample_wiki(store: SQLiteWikiStore) -> WikiIngestEngine:
    ingest = WikiIngestEngine(store)
    for doc in build_minimal_sample_documents():
        ctx = RequestContext(
            tenant_id=doc.tenant_id,
            user_id="wiki_seeder",
            acl_roles=doc.acl_roles | {"public"},
        )
        raw = RawSource(
            source_id=doc.doc_id,
            tenant_id=doc.tenant_id,
            title=doc.title,
            rel_path=f"raw/sources/{doc.doc_id}.md",
            category=doc.category,
            content=doc.content,
            acl_roles=doc.acl_roles,
        )
        await ingest.ingest_source(ctx, raw)
    return ingest


@pytest.mark.unit
def test_mermaid_normalizer_quotes_special_chars_and_strips_html() -> None:
    raw_md = (
        "```mermaid\n"
        "flowchart LR\n"
        "  A[Gateway (GW)<br/>PoE] --> B[PROTO-2 Bus: max_current_unit]\n"
        "```\n"
    )
    cleaned = normalize_mermaid_blocks(raw_md)
    assert "<br/>" not in cleaned
    assert 'A["Gateway (GW) / PoE"]' in cleaned
    assert 'B["PROTO-2 Bus: max_current_unit"]' in cleaned


@pytest.mark.regression
async def test_w2_zero_rag_ingest_fanout_conflict_retract_search_query_and_fileback(tmp_path: Path) -> None:
    store = SQLiteWikiStore(tmp_path / "wiki_w2.db")
    ingest = await _seed_zero_rag_sample_wiki(store)
    search = WikiSearchEngine(store)
    query_engine = WikiQueryEngine(store=store, search_engine=search)

    eng_ctx = RequestContext(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="eng_w2",
        acl_roles=frozenset({"public", "engineer", "support", "sales"}),
    )

    # 1. Verify fan-out created both `sources/*` and `entities/*` pages (ZERO vector DB used!)
    pages = await store.list_pages(eng_ctx)
    slugs = {p.frontmatter.slug for p in pages}
    assert "sources/doc_hardware_modules_spec" in slugs
    assert "entities/item-100" in slugs
    assert "entities/err-sys-402" in slugs
    # Finance confidential doc MUST NOT leak into engineer view
    assert "sources/doc_internal_pricing_confidential" not in slugs

    # 2. Standalone Zero-RAG 3-tier Wiki Query on ERR-SYS-402 & ITEM-100
    resp = await query_engine.query(eng_ctx, "现场出现 ERR-SYS-402 故障码怎么排查？")
    assert resp.refused is False
    assert resp.hop_count <= 5
    assert len(resp.citations) >= 1
    assert any("err-sys-402" in s or "troubleshooting" in s for s in resp.consulted_slugs)
    assert len(resp.raw_sources_checked) >= 1

    # 3. Fuzzy slug self-healing suggestion
    similar = await search.find_similar_slugs(eng_ctx, "entities/item-10")
    assert "entities/item-100" in similar

    # 4. PageRank DocMap works with ACL Pre-Filtering
    docmap = await search.build_docmap(eng_ctx)
    assert docmap["total_pages"] >= 8
    assert all(n["slug"] != "sources/doc_internal_pricing_confidential" for n in docmap["nodes"])

    # 5. `file-back` compounds answer into `draft` synthesis + HITL review item
    fb = await query_engine.file_back(
        eng_ctx,
        title="PROTO-2 总线排障综合指南",
        question="ERR-SYS-402 怎么排查？",
        answer=resp.answer,
        source_slugs=resp.consulted_slugs,
        auto_publish=False,
    )
    assert fb["status"] == "draft" and fb["review_id"] is not None

    # 6. Contradictory source triggers `status=contested` + HIGH review item + `needs_human_verification=True`
    conflicting_raw = RawSource(
        source_id="src_legacy_brochure_2021",
        tenant_id=DEFAULT_TENANT_ID,
        title="2021 旧版画册（过时质保）",
        rel_path="raw/sources/src_legacy_brochure_2021.md",
        category="legacy",
        content="# 旧画册\nCTL-02 提供 8 年质保。\n",
        acl_roles=frozenset({"public", "engineer"}),
    )
    # First add an explicit 3-year warranty claim on CTL-02 so contradiction fires cleanly
    explicit_raw = RawSource(
        source_id="src_warranty_bus_explicit",
        tenant_id=DEFAULT_TENANT_ID,
        title="PROTO-2 质保补充说明",
        rel_path="raw/sources/src_warranty_bus_explicit.md",
        category="policy",
        content="# PROTO-2 质保\nCTL-02 提供 3 年质保。\n",
        acl_roles=frozenset({"public", "engineer"}),
    )
    await ingest.ingest_source(eng_ctx, explicit_raw)
    conflict_res = await ingest.ingest_source(eng_ctx, conflicting_raw)
    assert conflict_res["conflicts_detected"] >= 1

    bus_page = await store.get_page(eng_ctx, "entities/ctl-02")
    assert bus_page is not None and bus_page.frontmatter.status == "contested"

    contested_resp = await query_engine.query(eng_ctx, "CTL-02 质保几年？")
    assert contested_resp.needs_human_verification is True
    assert any("contested" in w for w in contested_resp.verification_warnings)

    # 7. Source retraction cleans up single-source pages & marks multi-source pages for recompile
    retract_res = await ingest.retract_source(eng_ctx, "src_legacy_brochure_2021")
    assert retract_res["retracted"] is True
    assert "sources/src_legacy_brochure_2021" in retract_res["deleted_pages"]
    assert "entities/ctl-02" in retract_res["recompile_pages"]

    store.close()


@pytest.mark.unit
async def test_w2_linter_three_part_prompt_autofix_sweep_reviews_and_dreaming(tmp_path: Path) -> None:
    store = SQLiteWikiStore(tmp_path / "wiki_lint_dream.db")
    linter = WikiLinter(store, max_lines_per_page=400, stale_days=90)
    dreamer = WikiDreamingEngine(store)
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="steward_1", acl_roles=frozenset({"public", "engineer"}))

    # Create a page with a broken red-link, an isolated orphan page, and a stale timestamp
    old_time = datetime.now(UTC) - timedelta(days=120)
    page_a = WikiPageRecord(
        frontmatter=WikiFrontmatter(
            slug="concepts/daylight-harvesting",
            title="环境自适应环境闭环控制",
            type="concept",
            summary="靠窗 400 Lux 环境闭环控制策略",
            tenant_id=DEFAULT_TENANT_ID,
            acl_roles=["public", "engineer"],
            last_verified=old_time,
        ),
        body="# 环境自适应\n参见 [[entities/mon-01]]。\n",
    )
    orphan_page = WikiPageRecord(
        frontmatter=WikiFrontmatter(
            slug="concepts/isolated-note",
            title="孤立笔记",
            type="concept",
            summary="无任何链接的孤页",
            tenant_id=DEFAULT_TENANT_ID,
            acl_roles=["public", "engineer"],
        ),
        body="# 孤立笔记\n暂无任何内外链。\n",
    )
    await store.save_page(page_a)
    await store.save_page(orphan_page)
    # Seed an open review item for the broken link so we can test `sweep_reviews`
    await store.create_review(
        WikiReviewItem(
            tenant_id=DEFAULT_TENANT_ID,
            kind="broken_link",
            slug="concepts/daylight-harvesting",
            summary="Broken link to mon-01",
        )
    )

    report = await linter.run_lint(ctx)
    assert report.healthy is False
    assert report.broken_link_count == 1
    assert report.stale_count == 1
    assert "concepts/isolated-note" in report.orphan_slugs
    assert report.wanted_pages[0]["target_slug"] == "entities/mon-01"
    # Verify 3-Part Prompt Formula `[VIOLATION] | [FIX] | [DOC]`
    assert all(
        "[VIOLATION]" in iss.prompt_message and "[FIX]" in iss.prompt_message and "[DOC]" in iss.prompt_message
        for iss in report.issues
    )

    # AutoFix creates missing stub AND `sweep_reviews` auto-resolves the broken_link review item!
    fix_res = await linter.auto_fix(ctx, create_stubs_for_broken_links=True)
    assert "entities/mon-01" in fix_res["created_stubs"]
    assert fix_res["swept_reviews"] == 1
    assert (await linter.run_lint(ctx)).broken_link_count == 0
    assert await store.list_reviews(ctx, status="open") == []

    # Nightly Dreaming: dry_run=True preview -> dry_run=False draft PR -> biz_date anti-reentrancy lock
    notes = [
        "今天临时查一下测试数据",  # Ephemeral -> MUST be filtered!
        "商场中庭接入单元改造项目建议优先核对吊顶承重与 IP54 防护，联系人 13812345678",  # PII scrubbed!
    ]
    preview = await dreamer.run_nightly_dream(ctx, session_notes=notes, biz_date="2026-12-17", dry_run=True)
    assert preview["action"] == "dry_run_preview"
    assert preview["accepted_notes"] == 1 and preview["rejected_notes"] == 1
    assert "13812345678" not in preview["preview_markdown"]

    applied = await dreamer.run_nightly_dream(ctx, session_notes=notes, biz_date="2026-12-17", dry_run=False)
    assert applied["action"] == "draft_pr_created"
    assert applied["proposed_slug"] == "syntheses/dream-2026-12-17"

    # Re-running same biz_date window MUST be skipped by anti-reentrancy lock!
    dup = await dreamer.run_nightly_dream(ctx, session_notes=notes, biz_date="2026-12-17", dry_run=False)
    assert dup["action"] == "skipped_already_completed_window"

    store.close()
