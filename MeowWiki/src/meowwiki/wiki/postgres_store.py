"""Wave 4 (P2) + Wave A (A-03): Production PostgreSQL 16 (CJK FTS + RLS) Wiki Store Adapter.

Single source of truth: loads canonical DDL directly from `pg_schema.sql` (eliminating schema drift),
populates all required NOT NULL columns (`page_id`, `markdown`, `source_sha256`, `search_tokens`),
and tokenizes both writes and queries with `meowcore.build_cjk_search_tokens` so Chinese FTS works
natively on vanilla PG16 without custom C extensions.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
from pathlib import Path
from typing import Any

from meowcore.schema_version import ensure_postgres_schema_version
from meowcore.text_search import build_cjk_search_tokens

from meowwiki.domain.context import RequestContext
from meowwiki.domain.errors import OptimisticLockConflictError
from meowwiki.wiki.models import WikiPageRecord

_PG_SCHEMA_PATH = Path(__file__).resolve().parent / "pg_schema.sql"


def _wiki_advisory_lock_key(tenant_id: str, slug: str) -> int:
    """Deterministic 64-bit signed Postgres transaction advisory lock key for (tenant_id, slug)."""
    digest = hashlib.sha256(f"meowwiki:{tenant_id}:{slug}".encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def _load_pg_schema_sql() -> str:
    return _PG_SCHEMA_PATH.read_text(encoding="utf-8")


POSTGRES_WIKI_SCHEMA_SQL: str = _load_pg_schema_sql()


class PostgresWikiStore:
    """Async PostgreSQL 16 + RLS store for MeowWiki (`uv sync --extra storage`)."""

    def __init__(
        self,
        dsn: str,
        *,
        pool_min_size: int = 2,
        pool_max_size: int = 10,
        pool: Any | None = None,
    ) -> None:
        self._dsn = dsn
        self._pool_min_size = pool_min_size
        self._pool_max_size = pool_max_size
        self._pool: Any = pool

    async def open(self) -> None:
        if self._pool is not None:
            return
        try:
            async_pool_cls = importlib.import_module("psycopg_pool").AsyncConnectionPool
        except ImportError as exc:
            raise RuntimeError(
                "psycopg[binary,pool] is required for PostgresWikiStore. Install via `uv sync --extra storage`."
            ) from exc
        self._pool = async_pool_cls(
            conninfo=self._dsn,
            min_size=self._pool_min_size,
            max_size=self._pool_max_size,
            open=False,
        )
        await self._pool.open()

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    def _require_pool(self) -> Any:
        if self._pool is None:
            raise RuntimeError("PostgresWikiStore is not opened. Call `await store.open()` first.")
        return self._pool

    async def ensure_schema(self) -> None:
        ddl = await asyncio.to_thread(_load_pg_schema_sql)
        pool = self._require_pool()
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute(ddl)
            await ensure_postgres_schema_version(
                cur,
                component="meowwiki_postgres",
                expected_version=2,
                description="PG16 CJK search_tokens FTS + RLS + advisory-locked wiki_pages",
            )

    @staticmethod
    async def _bind_rls(cur: Any, ctx: RequestContext) -> None:
        await cur.execute("SELECT set_config('app.tenant_id', %s, true)", (ctx.tenant_id,))
        await cur.execute("SELECT set_config('app.acl_roles', %s, true)", (",".join(sorted(ctx.acl_roles)),))

    async def upsert_page(
        self,
        page: WikiPageRecord,
        *,
        expected_version: int | None = None,
    ) -> None:
        pool = self._require_pool()
        fm = page.frontmatter
        search_tokens = build_cjk_search_tokens(
            f"{fm.title} {fm.summary} {' '.join(fm.aliases)} {' '.join(fm.tags)} {page.body}"
        )
        lock_key = _wiki_advisory_lock_key(fm.tenant_id, fm.slug)
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            # Wave C-03 (W-02): serialize concurrent writers per (tenant_id, slug) inside transaction
            await cur.execute("SELECT pg_advisory_xact_lock(%s)", (lock_key,))

            effective_version = fm.version
            if expected_version is not None:
                await cur.execute(
                    "SELECT version FROM wiki_pages WHERE tenant_id = %s AND slug = %s FOR UPDATE",
                    (fm.tenant_id, fm.slug),
                )
                row = await cur.fetchone()
                actual_version = int(row[0]) if row is not None else 0
                if actual_version != expected_version:
                    raise OptimisticLockConflictError(
                        f"Optimistic lock conflict for wiki_page:{fm.slug} "
                        f"(expected v{expected_version}, actual v{actual_version})."
                    )
                effective_version = max(fm.version, actual_version + 1)

            await cur.execute(
                """
                INSERT INTO wiki_pages (
                    tenant_id, slug, page_id, title, page_type, summary, aliases, tags,
                    status, confidence, sources, acl_roles, locked_by_human, valid_from,
                    valid_to, git_commit_sha, version, body, markdown, search_tokens,
                    human_locked_hashes, source_sha256, line_count, created_at, updated_at, last_verified
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s,
                    %s::jsonb, %s, %s, %s, %s, %s
                )
                ON CONFLICT (tenant_id, slug) DO UPDATE SET
                    page_id = EXCLUDED.page_id,
                    title = EXCLUDED.title,
                    page_type = EXCLUDED.page_type,
                    summary = EXCLUDED.summary,
                    aliases = EXCLUDED.aliases,
                    tags = EXCLUDED.tags,
                    status = EXCLUDED.status,
                    confidence = EXCLUDED.confidence,
                    sources = EXCLUDED.sources,
                    acl_roles = EXCLUDED.acl_roles,
                    locked_by_human = EXCLUDED.locked_by_human,
                    valid_from = EXCLUDED.valid_from,
                    valid_to = EXCLUDED.valid_to,
                    git_commit_sha = EXCLUDED.git_commit_sha,
                    version = EXCLUDED.version,
                    body = EXCLUDED.body,
                    markdown = EXCLUDED.markdown,
                    search_tokens = EXCLUDED.search_tokens,
                    human_locked_hashes = EXCLUDED.human_locked_hashes,
                    source_sha256 = EXCLUDED.source_sha256,
                    line_count = EXCLUDED.line_count,
                    updated_at = EXCLUDED.updated_at,
                    last_verified = EXCLUDED.last_verified
                """,
                (
                    fm.tenant_id,
                    fm.slug,
                    fm.id,
                    fm.title,
                    fm.type,
                    fm.summary,
                    list(fm.aliases),
                    list(fm.tags),
                    fm.status,
                    fm.confidence,
                    list(fm.sources),
                    sorted(set(fm.acl_roles)),
                    fm.locked_by_human,
                    fm.valid_from,
                    fm.valid_to,
                    fm.git_commit_sha,
                    effective_version,
                    page.body,
                    page.markdown,
                    search_tokens,
                    json.dumps(page.human_locked_hashes, ensure_ascii=False),
                    page.source_sha256,
                    page.line_count,
                    fm.created_at,
                    fm.updated_at,
                    fm.last_verified,
                ),
            )

    async def search_pages_prefiltered(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 8,
    ) -> list[dict[str, Any]]:
        """SQL-level tenant + ACL Pre-Filtered CJK full-text search (strictly BEFORE LIMIT!)."""
        pool = self._require_pool()
        roles = sorted(ctx.acl_roles)
        pg_query = build_cjk_search_tokens(query, include_unigrams=False) or query
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await self._bind_rls(cur, ctx)
            await cur.execute(
                """
                SELECT slug, title, page_type, summary, body, version, status,
                       ts_rank_cd(fts_tsv, plainto_tsquery('simple', %s)) AS score
                FROM wiki_pages
                WHERE tenant_id = %s
                  AND ('public' = ANY(acl_roles) OR acl_roles && %s::TEXT[])
                  AND fts_tsv @@ plainto_tsquery('simple', %s)
                ORDER BY score DESC
                LIMIT %s
                """,
                (pg_query, ctx.tenant_id, roles, pg_query, top_k),
            )
            rows = await cur.fetchall()
        return [
            {
                "slug": str(r[0]),
                "title": str(r[1]),
                "type": str(r[2]),
                "summary": str(r[3]),
                "snippet": str(r[4])[:320],
                "version": int(r[5]),
                "status": str(r[6]),
                "score": float(r[7]),
            }
            for r in rows
        ]
