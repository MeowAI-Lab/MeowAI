"""Wave 4 (P2) + Wave A (A-03): Contract tests for MeowWiki PostgresWikiStore DDL, NOT NULL columns & CJK FTS."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

import pytest

from meowwiki.domain.context import RequestContext
from meowwiki.wiki.models import WikiFrontmatter, WikiPageRecord
from meowwiki.wiki.postgres_store import POSTGRES_WIKI_SCHEMA_SQL, PostgresWikiStore


@pytest.mark.unit
def test_p2_meowwiki_postgres_schema_enforces_rls_and_fts() -> None:
    assert "ENABLE ROW LEVEL SECURITY" in POSTGRES_WIKI_SCHEMA_SQL
    assert "app.tenant_id" in POSTGRES_WIKI_SCHEMA_SQL
    assert "app.acl_roles" in POSTGRES_WIKI_SCHEMA_SQL
    assert "search_tokens" in POSTGRES_WIKI_SCHEMA_SQL
    assert "fts_tsv" in POSTGRES_WIKI_SCHEMA_SQL
    store = PostgresWikiStore("postgresql://user:pass@localhost:5432/meowwiki")
    with pytest.raises(RuntimeError, match="not opened"):
        store._require_pool()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_a03_meowwiki_postgres_upsert_all_not_null_columns_and_cjk_query() -> None:
    executed: list[tuple[str, tuple[Any, ...] | None]] = []

    class _FakeCursor:
        async def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
            executed.append((sql.strip(), params))

        async def fetchone(self) -> tuple[Any, ...] | None:
            return None

        async def fetchall(self) -> list[tuple[Any, ...]]:
            return [
                ("entities/expense-policy", "报销制度", "entity", "差旅报销标准", "差旅住宿标准上限", 1, "active", 0.92)
            ]

    class _FakeConn:
        @asynccontextmanager
        async def transaction(self) -> Any:
            yield self

        @asynccontextmanager
        async def cursor(self) -> Any:
            yield _FakeCursor()

    class _FakePool:
        @asynccontextmanager
        async def connection(self) -> Any:
            yield _FakeConn()

        async def close(self) -> None:
            return None

    store = PostgresWikiStore("postgresql://fake", pool=_FakePool())
    await store.ensure_schema()

    page = WikiPageRecord(
        frontmatter=WikiFrontmatter(
            slug="entities/expense-policy",
            title="报销制度",
            type="entity",
            summary="差旅报销标准",
            tenant_id="tenant_a",
            acl_roles=["public"],
        ),
        body="员工差旅报销需在 15 天内提交发票。",
    )
    await store.upsert_page(page)
    insert_sql, insert_params = next((s, p) for s, p in executed if "INSERT INTO wiki_pages" in s)
    assert "page_id" in insert_sql
    assert "markdown" in insert_sql
    assert "source_sha256" in insert_sql
    assert "search_tokens" in insert_sql
    assert insert_params is not None
    # Verify search_tokens param (index 19) contains CJK bigrams
    assert "报销" in str(insert_params[19]) and "发票" in str(insert_params[19])

    ctx = RequestContext(tenant_id="tenant_a", user_id="u1", acl_roles=frozenset({"public"}))
    hits = await store.search_pages_prefiltered(ctx, "差旅报销发票")
    assert len(hits) == 1
    search_sql, search_params = next((s, p) for s, p in executed if "FROM wiki_pages" in s)
    assert "plainto_tsquery('simple'" in search_sql
    assert search_params is not None and "差旅" in str(search_params[0]) and "报销" in str(search_params[0])
    await store.close()
