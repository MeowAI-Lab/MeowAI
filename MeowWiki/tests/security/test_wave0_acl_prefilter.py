"""Wave 0 Security Test for MeowWiki: SQL Pre-Filtering ACL (never crowded out by unauthorized high-score pages)."""

from __future__ import annotations

from pathlib import Path

import pytest

from meowwiki.domain.context import RequestContext
from meowwiki.wiki.models import WikiFrontmatter, WikiPageRecord
from meowwiki.wiki.store import SQLiteWikiStore


@pytest.mark.regression
async def test_fts_search_sql_prefilters_acl_before_limit(tmp_path: Path) -> None:
    store = SQLiteWikiStore(tmp_path / "acl_prefilter.db")
    tenant = "tenant_acl_test"

    # Insert 45 high-density finance-only pages matching "alpha_beacon" (exceeds LIMIT max(top_k*4, 30) = 30!)
    for i in range(45):
        await store.save_page(
            WikiPageRecord(
                frontmatter=WikiFrontmatter(
                    slug=f"entities/finance-secret-{i:02d}",
                    tenant_id=tenant,
                    title=f"alpha_beacon 财务机密 {i:02d}",
                    type="entity",
                    summary="alpha_beacon alpha_beacon alpha_beacon",
                    acl_roles=frozenset({"finance"}),
                ),
                body=f"# alpha_beacon {i}\nalpha_beacon alpha_beacon 内部财务保密条目 {i}。",
            ),
            reason="seed_secret",
            author_id="seeder",
        )

    # Insert 1 public page matching "alpha_beacon" with lower term density
    await store.save_page(
        WikiPageRecord(
            frontmatter=WikiFrontmatter(
                slug="entities/public-guide",
                tenant_id=tenant,
                title="公开指南",
                type="entity",
                summary="标准说明",
                acl_roles=frozenset({"public"}),
            ),
            body="# 公开指南\n本文包含 alpha_beacon 公开参数参考。",
        ),
        reason="seed_public",
        author_id="seeder",
    )

    eng_ctx = RequestContext(
        tenant_id=tenant,
        user_id="eng_1",
        acl_roles=frozenset({"public", "engineer"}),
    )
    results = await store.fts_search(eng_ctx, "alpha_beacon", top_k=5)
    slugs = [p.frontmatter.slug for p, _ in results]
    assert slugs == ["entities/public-guide"]
    store.close()
