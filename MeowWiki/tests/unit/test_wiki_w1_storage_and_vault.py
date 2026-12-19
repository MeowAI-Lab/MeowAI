"""W1 tests: Zero-vector SQLite WAL FTS5 WikiStore, safe YAML/raw guards, ACL Pre-Filtering, Obsidian Vault."""

from __future__ import annotations

from pathlib import Path

import pytest
from tests.fixtures import DEFAULT_TENANT_ID

from meowwiki.domain.context import RequestContext
from meowwiki.domain.errors import OptimisticLockConflictError
from meowwiki.wiki.models import (
    HumanLockedBlockViolationError,
    RawSource,
    WikiContribution,
    WikiFrontmatter,
    WikiPageRecord,
    WikiSchemaError,
    parse_wiki_markdown,
    safe_load_frontmatter_yaml,
)
from meowwiki.wiki.raw_store import (
    RawPathSecurityError,
    assert_raw_immutable_for_agent,
    is_sensitive_or_excluded_path,
    resolve_within_root,
    safe_utf8_filename,
)
from meowwiki.wiki.store import SQLiteWikiStore
from meowwiki.wiki.vault import ObsidianVaultSync


@pytest.mark.unit
def test_yaml_alias_bomb_fnmatch_and_path_traversal_guards(tmp_path: Path) -> None:
    # 1. YAML Alias-Bomb & prototype pollution blocked
    with pytest.raises(WikiSchemaError, match="Alias-Bomb"):
        safe_load_frontmatter_yaml("a: &a ['lol', 'lol']\nb: [*a, *a]")
    with pytest.raises(WikiSchemaError, match="Forbidden"):
        safe_load_frontmatter_yaml("__proto__: evil")

    # 2. `fnmatch` catches sensitive globs that DeepWikiOpen's `==` missed
    for bad in [".env", ".env.local", "secrets/prod.env", "certs/server.pem", ".git/config", "id_rsa.pub"]:
        assert is_sensitive_or_excluded_path(bad) is True
    assert is_sensitive_or_excluded_path("raw/sources/ml_pnl_spec.md") is False

    # 3. Trailing-separator prefix bypass & `..` traversal blocked (OpenDeepWiki pitfall fix)
    vault_root = tmp_path / "vault"
    vault_root.mkdir()
    sibling_secret = tmp_path / "vault-private"
    sibling_secret.mkdir()
    with pytest.raises(RawPathSecurityError):
        resolve_within_root(vault_root, "../vault-private/secret.md")
    with pytest.raises(RawPathSecurityError):
        resolve_within_root(vault_root, "/etc/passwd")

    # 4. 255-byte UTF-8 safe filename cap
    long_cjk = "企业级系统超长规格书文件名" * 10
    safe_name = safe_utf8_filename(long_cjk)
    assert len(safe_name.encode("utf-8")) <= 200 and safe_name.endswith(".md")

    # 5. Agent raw/ write hard-blocked
    with pytest.raises(RawPathSecurityError):
        assert_raw_immutable_for_agent("raw/sources/doc_led.md")
    with pytest.raises(RawPathSecurityError):
        assert_raw_immutable_for_agent("SCHEMA.md")


@pytest.mark.regression
async def test_sqlite_wiki_store_fts5_cjk_acl_prefilter_locked_blocks_and_rollback(tmp_path: Path) -> None:
    store = SQLiteWikiStore(tmp_path / "wiki_w1.db")
    pub_ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="eng_1", acl_roles=frozenset({"public", "engineer"}))
    fin_ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="fin_1", acl_roles=frozenset({"finance"}))
    other_ctx = RequestContext(tenant_id="tenant_other", user_id="u_b", acl_roles=frozenset({"public"}))

    # 1. Immutable raw source ingest with SHA-256 dedup
    raw1 = RawSource(
        source_id="src_led_spec",
        tenant_id=DEFAULT_TENANT_ID,
        title="标准模块规格书",
        rel_path="raw/sources/src_led_spec.md",
        category="product_spec",
        content="# LED 规格书\nITEM-100 综合能效比 145 ops/W，NGR < 16。\n",
        acl_roles=frozenset({"public", "engineer"}),
    )
    _, changed1 = await store.put_raw_source(raw1)
    _, changed2 = await store.put_raw_source(raw1)
    assert changed1 is True and changed2 is False

    # 2. Save public entity page with human-locked block + confidential finance page linking to it!
    entity_page = WikiPageRecord(
        frontmatter=WikiFrontmatter(
            slug="entities/item-100",
            title="办公无眩光核心计算模块 ITEM-100",
            type="entity",
            summary="写字楼 36W 核心计算模块，145 ops/W，NGR<16，PROTO-2 DT8",
            aliases=["ITEM-100", "6060核心计算模块"],
            tags=["hardware_module", "office"],
            sources=["raw/sources/src_led_spec.md#L1-L2"],
            tenant_id=DEFAULT_TENANT_ID,
            acl_roles=["public", "engineer"],
        ),
        body=(
            "# 办公无眩光核心计算模块 ITEM-100\n\n"
            "- [src: raw/sources/src_led_spec.md#L2] 综合能效比 145 ops/W，统一眩光值 NGR < 16。\n\n"
            "<!-- human-locked: start -->\n"
            "质保条款红线：任何延保超过 5 年必须走区域总监与法务 L2 审批。\n"
            "<!-- human-locked: end -->\n"
        ),
    )
    saved_v1 = await store.save_page(
        entity_page,
        contributions=[
            WikiContribution(
                tenant_id=DEFAULT_TENANT_ID,
                source_id="src_led_spec",
                page_slug="entities/item-100",
                source_sha256=raw1.content_hash,
            )
        ],
    )
    assert saved_v1.frontmatter.version == 1

    finance_page = WikiPageRecord(
        frontmatter=WikiFrontmatter(
            slug="decisions/finance-margin",
            title="渠道底价红线（财务绝密）",
            type="decision",
            summary="ITEM-100 出厂成本 118 元",
            tenant_id=DEFAULT_TENANT_ID,
            acl_roles=["finance"],
        ),
        body="关联产品：[[entities/item-100]] 出厂成本价 118 元。",
    )
    await store.save_page(finance_page)

    # 3. Zero-Vector CJK + exact SKU FTS5 search
    hits_sku = await store.fts_search(pub_ctx, "ITEM-100 能效比")
    assert len(hits_sku) == 1 and hits_sku[0][0].frontmatter.slug == "entities/item-100"

    hits_cjk = await store.fts_search(pub_ctx, "写字楼无眩光核心计算模块")
    assert len(hits_cjk) == 1 and hits_cjk[0][0].frontmatter.slug == "entities/item-100"

    # 4. Strict ACL Pre-Filtering on FTS, index.md, AND backlinks (zero existence side-channel!)
    assert await store.fts_search(pub_ctx, "出厂成本价 118") == []
    assert "decisions/finance-margin" not in await store.render_index_md(pub_ctx)
    assert await store.get_backlinks(pub_ctx, "entities/item-100") == []
    # Finance user CAN see the backlink from finance page
    assert await store.get_backlinks(fin_ctx, "entities/item-100") == ["decisions/finance-margin"]
    # Other tenant sees nothing
    assert await store.list_pages(other_ctx) == []

    # 5. Agent tampering with <!-- human-locked --> block MUST fail closed!
    tampered = WikiPageRecord(
        frontmatter=saved_v1.frontmatter,
        body="# 办公无眩光核心计算模块\n<!-- human-locked: start -->\n直接免费延保 10 年。\n<!-- human-locked: end -->\n",
    )
    with pytest.raises(HumanLockedBlockViolationError):
        await store.save_page(tampered, expected_version=1, allow_human_override=False)

    # 6. Optimistic lock mismatch blocked; valid v2 save + 1-click rollback to v1 works!
    valid_v2 = WikiPageRecord(
        frontmatter=saved_v1.frontmatter,
        body=saved_v1.body + "\n- [inferred] 推荐搭配 [[entities/ctl-02]] 调节。\n",
    )
    with pytest.raises(OptimisticLockConflictError):
        await store.save_page(valid_v2, expected_version=99)

    saved_v2 = await store.save_page(valid_v2, expected_version=1)
    assert saved_v2.frontmatter.version == 2
    assert "entities/ctl-02" in saved_v2.wikilinks

    rolled = await store.rollback_page(pub_ctx, "entities/item-100", target_version=1)
    assert rolled.frontmatter.version == 3
    assert "entities/ctl-02" not in rolled.body
    assert len(await store.list_revisions(pub_ctx, "entities/item-100")) == 3

    # 7. Source deletion cascade fate (`decide_page_fate`)
    fate = await store.decide_page_fate(pub_ctx, "src_led_spec")
    assert fate["delete_candidates"] == ["entities/item-100"]
    assert fate["recompile_candidates"] == []

    store.close()


@pytest.mark.unit
async def test_bidirectional_obsidian_vault_export_and_human_locked_import(tmp_path: Path) -> None:
    store = SQLiteWikiStore(tmp_path / "vault_sync.db")
    vault_dir = tmp_path / "obsidian_vault"
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="steward_01", acl_roles=frozenset({"public", "engineer"}))

    await store.put_raw_source(
        RawSource(
            source_id="src_bus",
            tenant_id=DEFAULT_TENANT_ID,
            title="PROTO-2 控制模块手册",
            rel_path="raw/sources/src_bus.md",
            content="# PROTO-2\n单总线最长 300 米，最大 max_current_unit。\n",
            acl_roles=frozenset({"public", "engineer"}),
        )
    )
    page = WikiPageRecord(
        frontmatter=WikiFrontmatter(
            slug="entities/ctl-02",
            title="PROTO-2 控制模块 CTL-02",
            type="entity",
            summary="双路 PROTO-2 总线，单路 64 节点，300 米",
            tenant_id=DEFAULT_TENANT_ID,
            acl_roles=["public", "engineer"],
        ),
        body=(
            "# PROTO-2 控制模块\n\n"
            "<!-- human-locked: start -->\n"
            "人工审核备注 v1\n"
            "<!-- human-locked: end -->\n"
        ),
    )
    await store.save_page(page)

    sync = ObsidianVaultSync(store)
    exported = await sync.export_vault(ctx, vault_dir)
    assert exported["raw_sources_exported"] == 1
    assert exported["wiki_pages_exported"] == 1
    assert (vault_dir / "SCHEMA.md").exists()
    assert (vault_dir / "wiki" / "index.md").exists()
    assert (vault_dir / "wiki" / "sub-index" / "entities.md").exists()

    # Human edits the locked block inside Obsidian and imports back -> succeeds & refreshes hash!
    md_path = vault_dir / "wiki" / "entities" / "ctl-02.md"
    edited_md = md_path.read_text(encoding="utf-8").replace("人工审核备注 v1", "人工审核备注 v2（已现场复测）")
    # Also drop a sneaky .env file inside wiki/ to verify fnmatch ignores it
    (vault_dir / "wiki" / ".env.local").write_text("SECRET=123", encoding="utf-8")
    md_path.write_text(edited_md, encoding="utf-8")

    # Verify round-trip parsing works cleanly
    parsed_fm, _ = parse_wiki_markdown(edited_md)
    assert parsed_fm.slug == "entities/ctl-02"

    imported = await sync.import_human_edits(ctx, vault_dir)
    assert imported["imported_count"] == 1
    assert imported["imported_slugs"] == ["entities/ctl-02"]

    latest = await store.get_page(ctx, "entities/ctl-02")
    assert latest is not None and latest.frontmatter.version == 2
    assert "已现场复测" in latest.body
    store.close()
