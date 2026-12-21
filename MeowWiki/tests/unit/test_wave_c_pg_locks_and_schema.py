"""Wave C (C-03 & C-05) Tests: Wiki Postgres `pg_advisory_xact_lock`, Optimistic Lock & Schema Version Check."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

import pytest
from meowcore.schema_version import SchemaVersionMismatchError

from meowwiki.domain.errors import OptimisticLockConflictError
from meowwiki.wiki.models import WikiFrontmatter, WikiPageRecord
from meowwiki.wiki.postgres_store import PostgresWikiStore


class _FakePgCursor:
    def __init__(self, *, select_rows: list[tuple[Any, ...]] | None = None) -> None:
        self.executed: list[tuple[str, Any]] = []
        self._select_rows = list(select_rows or [])

    async def execute(self, sql: str, params: Any = None) -> None:
        self.executed.append((sql, params))

    async def fetchone(self) -> tuple[Any, ...] | None:
        if self._select_rows:
            return self._select_rows.pop(0)
        return None

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._select_rows)


class _FakePgPool:
    def __init__(self, cursor: _FakePgCursor) -> None:
        self._cursor = cursor

    @asynccontextmanager
    async def connection(self) -> Any:
        cursor = self._cursor

        class _Conn:
            @asynccontextmanager
            async def transaction(self) -> Any:
                yield

            @asynccontextmanager
            async def cursor(self) -> Any:
                yield cursor

        yield _Conn()


def _sample_page(*, version: int = 2) -> WikiPageRecord:
    fm = WikiFrontmatter(
        id="pg_arch_1",
        slug="architecture/overview",
        title="System Architecture Overview",
        type="concept",
        summary="Canonical architecture invariants.",
        tenant_id="tenant_a",
        version=version,
    )
    return WikiPageRecord(
        frontmatter=fm,
        body="Core service boundaries and storage isolation details.",
        markdown="# System Architecture Overview\n\nCore service boundaries and storage isolation details.",
        source_sha256="abc123def456",
        line_count=3,
    )


@pytest.mark.unit
@pytest.mark.asyncio
async def test_c03_pg_wiki_advisory_lock_and_optimistic_lock_conflict() -> None:
    """C-03 (W-02): upsert_page acquires pg_advisory_xact_lock first and fails closed on stale expected_version."""
    # Case 1: expected_version matches actual DB version (1) -> acquires advisory lock, checks FOR UPDATE, writes v2
    cur_ok = _FakePgCursor(select_rows=[(1,)])
    store_ok = PostgresWikiStore("postgresql://fake", pool=_FakePgPool(cur_ok))
    await store_ok.upsert_page(_sample_page(version=2), expected_version=1)
    sqls = [sql for sql, _ in cur_ok.executed]
    assert "pg_advisory_xact_lock" in sqls[0]
    assert "FOR UPDATE" in sqls[1]
    assert "INSERT INTO wiki_pages" in sqls[2]

    # Case 2: expected_version=1 but DB is already at version=3 -> OptimisticLockConflictError and ZERO write!
    cur_conflict = _FakePgCursor(select_rows=[(3,)])
    store_conflict = PostgresWikiStore("postgresql://fake", pool=_FakePgPool(cur_conflict))
    with pytest.raises(OptimisticLockConflictError):
        await store_conflict.upsert_page(_sample_page(version=2), expected_version=1)
    conflict_sqls = [sql for sql, _ in cur_conflict.executed]
    assert "pg_advisory_xact_lock" in conflict_sqls[0]
    assert not any("INSERT INTO wiki_pages" in s for s in conflict_sqls)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_c05_pg_wiki_schema_version_check() -> None:
    """C-05: ensure_schema initializes meow_schema_versions and fails closed against newer DB schema."""
    cur_init = _FakePgCursor(select_rows=[])
    store_init = PostgresWikiStore("postgresql://fake", pool=_FakePgPool(cur_init))
    await store_init.ensure_schema()
    assert any("meow_schema_versions" in sql for sql, _ in cur_init.executed)

    cur_future = _FakePgCursor(select_rows=[(9, "future_schema", "2028-01-01T00:00:00Z")])
    store_future = PostgresWikiStore("postgresql://fake", pool=_FakePgPool(cur_future))
    with pytest.raises(SchemaVersionMismatchError):
        await store_future.ensure_schema()
