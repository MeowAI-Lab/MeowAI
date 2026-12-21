"""Wave 1 Tests for MeowWiki: Chinese non-colliding slugs & retract_source entity page rebuild."""

from __future__ import annotations

from pathlib import Path

import pytest

from meowwiki.domain.context import RequestContext
from meowwiki.wiki.ingest import WikiIngestEngine, _slugify_segment
from meowwiki.wiki.models import RawSource
from meowwiki.wiki.store import SQLiteWikiStore


@pytest.mark.regression
async def test_w1_08_chinese_slugs_do_not_collide_and_retract_rebuilds_entity_page(tmp_path: Path) -> None:
    # A-08: Pure Chinese titles/source_ids must produce distinct non-colliding slugs
    s1 = _slugify_segment("产品画册")
    s2 = _slugify_segment("接线图纸")
    assert s1 != s2
    assert s1 != "item" and s2 != "item"
    # Pure ASCII slugs remain clean & deterministic
    assert _slugify_segment("ML-EMG-10W") == "ml-emg-10w"

    store = SQLiteWikiStore(tmp_path / "w1_wiki.db")
    engine = WikiIngestEngine(store)
    ctx = RequestContext(tenant_id="tenant_w1", user_id="u1", acl_roles=frozenset({"public", "engineer"}))

    # Ingest two pure-Chinese source IDs -> must yield 2 separate pages under sources/
    r1 = await engine.ingest_source(
        ctx,
        RawSource(
            source_id="产品画册",
            tenant_id="tenant_w1",
            title="产品画册",
            rel_path="raw/sources/brochure.md",
            category="spec",
            content="# 产品画册\nDEV-900 支持标准接口。\n",
            acl_roles=frozenset({"public"}),
        ),
    )
    r2 = await engine.ingest_source(
        ctx,
        RawSource(
            source_id="接线图纸",
            tenant_id="tenant_w1",
            title="接线图纸",
            rel_path="raw/sources/wiring.md",
            category="spec",
            content="# 接线图纸\nDEV-900 临时错误参数 9999V 需要撤回。\n",
            acl_roles=frozenset({"public"}),
        ),
    )
    src_slugs_1 = [s for s in r1["affected_slugs"] if s.startswith("sources/")]
    src_slugs_2 = [s for s in r2["affected_slugs"] if s.startswith("sources/")]
    assert src_slugs_1 != src_slugs_2

    # Entity page entities/dev-900 initially has facts from BOTH sources
    ent_before = await store.get_page(ctx, "entities/dev-900")
    assert ent_before is not None
    assert "支持标准接口" in ent_before.body
    assert "9999V" in ent_before.body

    # A-09: Retracting "接线图纸" MUST rebuild entities/dev-900 removing the retracted claim!
    retract_res = await engine.retract_source(ctx, "接线图纸")
    assert retract_res["retracted"] is True
    assert "entities/dev-900" in retract_res["rebuilt_pages"]

    ent_after = await store.get_page(ctx, "entities/dev-900")
    assert ent_after is not None
    assert "支持标准接口" in ent_after.body
    assert "9999V" not in ent_after.body
    store.close()
