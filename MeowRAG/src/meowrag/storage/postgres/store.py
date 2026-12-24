"""Production PostgreSQL 16 (pgvector + FTS + RLS) DocumentStore & VectorIndex adapter.

Enforces:
- Transaction-scoped `SET LOCAL app.tenant_id` and `SET LOCAL app.acl_roles` (PG RLS).
- Explicit index-level SQL `WHERE tenant_id = %s AND ('public' = ANY(acl_roles) OR acl_roles && %s)`.
- Advisory transaction lock (`pg_advisory_xact_lock`) preventing split-brain double writes.
- `embed_before_replace` semantics inside a single ACID transaction.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from meowcore.schema_version import ensure_postgres_schema_version
from meowcore.text_search import build_cjk_search_tokens, extract_cjk_query_tokens

from meowrag.domain.context import RequestContext
from meowrag.domain.models import (
    Chunk,
    ContentStatus,
    Document,
    GrepMatch,
    OutlineItem,
    RetrievedEvidence,
    TaintLevel,
)
from meowrag.storage.memory_store import utf8_truncate_lines

_SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def _read_schema_sql() -> str:
    return _SCHEMA_PATH.read_text(encoding="utf-8")


def _advisory_lock_key(tenant_id: str, doc_id: str) -> int:
    digest = hashlib.sha256(f"{tenant_id}:{doc_id}".encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


_PG_TS_SAFE_RE = re.compile(r"^[a-z0-9_\u4e00-\u9fff]+$")


def build_pg_or_tsquery(query: str, *, max_tokens: int = 48) -> str:
    """Build a safe OR-joined PostgreSQL `to_tsquery('simple', ...)` expression.

    Replaces `plainto_tsquery` (which joins all CJK bigrams with AND and causes zero recall
    whenever a query contains a single conversational word absent from the corpus).
    """
    tokens = extract_cjk_query_tokens(query, max_tokens=max_tokens)
    safe = [tok for tok in tokens if _PG_TS_SAFE_RE.match(tok)]
    if not safe:
        return ""
    return " | ".join(safe)


class PostgresKnowledgeStore:
    """Async PostgreSQL 16 adapter backed by psycopg3 AsyncConnectionPool."""

    def __init__(
        self,
        dsn: str,
        *,
        rrf_k: int = 60,
        recency_half_life_days: float = 365.0,
        pool_min_size: int = 2,
        pool_max_size: int = 10,
        hnsw_ef_search: int | None = None,
        hnsw_iterative_scan: Literal["off", "relaxed_order", "strict_order"] | None = None,
    ) -> None:
        self._dsn = dsn
        self._rrf_k = rrf_k
        self._recency_half_life_days = recency_half_life_days
        self._pool_min_size = pool_min_size
        self._pool_max_size = pool_max_size
        self._hnsw_ef_search = max(1, min(1000, int(hnsw_ef_search))) if hnsw_ef_search is not None else None
        self._hnsw_iterative_scan = hnsw_iterative_scan
        self._pool: Any = None

    async def open(self) -> None:
        import importlib

        try:
            psycopg_pool: Any = importlib.import_module("psycopg_pool")
            async_pool_cls: Any = psycopg_pool.AsyncConnectionPool
        except ImportError as exc:
            raise RuntimeError(
                "psycopg[binary,pool] is required for PostgresKnowledgeStore. "
                "Install via `uv sync --extra storage`."
            ) from exc
        self._pool = async_pool_cls(
            conninfo=self._dsn,
            min_size=self._pool_min_size,
            max_size=self._pool_max_size,
            open=False,
        )
        await self._pool.open()

    async def ensure_schema(self) -> None:
        """Apply idempotent PG16 pgvector + FTS + RLS DDL from schema.sql and verify schema_version."""
        ddl = await asyncio.to_thread(_read_schema_sql)
        pool = self._require_pool()
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute(ddl)
            await ensure_postgres_schema_version(
                cur,
                component="meowrag_postgres",
                expected_version=2,
                description="PG16 pgvector + CJK search_tokens FTS + RLS schema",
            )

    async def ensure_hnsw_index(
        self,
        dimension: int,
        *,
        m: int = 16,
        ef_construction: int = 64,
    ) -> None:
        """Create a fixed-dimension pgvector HNSW cosine index once embedding dimension is pinned."""
        dim = int(dimension)
        if dim < 1 or dim > 16000:
            raise ValueError(f"Invalid HNSW vector dimension: {dim}")
        safe_m = max(4, min(64, int(m)))
        safe_ef = max(16, min(512, int(ef_construction)))
        pool = self._require_pool()
        ddl = (
            f"CREATE INDEX IF NOT EXISTS idx_chunks_embed_hnsw_{dim} "
            f"ON chunks USING hnsw ((embedding::vector({dim})) vector_cosine_ops) "
            f"WITH (m = {safe_m}, ef_construction = {safe_ef})"
        )
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute(ddl)

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    def _require_pool(self) -> Any:
        if self._pool is None:
            raise RuntimeError("PostgresKnowledgeStore is not opened. Call `await store.open()` first.")
        return self._pool

    @staticmethod
    async def _bind_rls(cur: Any, ctx: RequestContext) -> None:
        await cur.execute("SELECT set_config('app.tenant_id', %s, true)", (ctx.tenant_id,))
        roles_csv = ",".join(sorted(ctx.acl_roles))
        await cur.execute("SELECT set_config('app.acl_roles', %s, true)", (roles_csv,))

    async def upsert_document(self, doc: Document, chunks: list[Chunk]) -> None:
        # Validate finiteness before touching database (embed_before_replace invariant)
        for ch in chunks:
            if ch.tenant_id != doc.tenant_id or ch.doc_id != doc.doc_id:
                raise ValueError("Chunk tenant_id/doc_id must match parent Document.")
            if ch.embedding is not None and not all(math.isfinite(v) for v in ch.embedding):
                raise ValueError(f"Non-finite embedding detected in chunk {ch.chunk_id}.")

        pool = self._require_pool()
        lock_id = _advisory_lock_key(doc.tenant_id, doc.doc_id)
        write_ctx = RequestContext(
            tenant_id=doc.tenant_id,
            user_id="pg_writer",
            acl_roles=doc.acl_roles | {"admin"},
        )
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await self._bind_rls(cur, write_ctx)
            await cur.execute("SELECT pg_advisory_xact_lock(%s)", (lock_id,))
            await cur.execute(
                """
                INSERT INTO documents (
                    tenant_id, doc_id, title, category, content, acl_roles, version,
                    updated_at, content_hash, status, taint_level, metadata
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (tenant_id, doc_id) DO UPDATE SET
                    title = EXCLUDED.title,
                    category = EXCLUDED.category,
                    content = EXCLUDED.content,
                    acl_roles = EXCLUDED.acl_roles,
                    version = EXCLUDED.version,
                    updated_at = EXCLUDED.updated_at,
                    content_hash = EXCLUDED.content_hash,
                    status = EXCLUDED.status,
                    taint_level = EXCLUDED.taint_level,
                    metadata = EXCLUDED.metadata
                """,
                (
                    doc.tenant_id,
                    doc.doc_id,
                    doc.title,
                    doc.category,
                    doc.content,
                    sorted(doc.acl_roles),
                    doc.version,
                    doc.updated_at,
                    doc.content_hash,
                    doc.status.value,
                    doc.taint_level.value,
                    json.dumps(doc.metadata, ensure_ascii=False),
                ),
            )
            await cur.execute(
                "DELETE FROM chunks WHERE tenant_id = %s AND doc_id = %s",
                (doc.tenant_id, doc.doc_id),
            )
            for ch in chunks:
                vec_lit = (
                    "[" + ",".join(f"{v:.8f}" for v in ch.embedding) + "]"
                    if ch.embedding is not None
                    else None
                )
                search_toks = build_cjk_search_tokens(
                    ch.index_text or f"{ch.title} {ch.section_path} {ch.content}"
                )
                ch_meta = dict(ch.metadata)
                if ch.parent_chunk_id:
                    ch_meta["parent_chunk_id"] = ch.parent_chunk_id
                await cur.execute(
                    """
                    INSERT INTO chunks (
                        tenant_id, chunk_id, doc_id, title, section_path, content, index_text, search_tokens,
                        start_line, end_line, page_no, acl_roles, updated_at,
                        content_hash, embedding, taint_level, metadata
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s::vector, %s, %s::jsonb
                    )
                    """,
                    (
                        ch.tenant_id,
                        ch.chunk_id,
                        ch.doc_id,
                        ch.title,
                        ch.section_path,
                        ch.content,
                        ch.index_text,
                        search_toks,
                        ch.start_line,
                        ch.end_line,
                        ch.page_no,
                        sorted(ch.acl_roles),
                        ch.updated_at,
                        ch.content_hash,
                        vec_lit,
                        ch.taint_level.value,
                        json.dumps(ch_meta, ensure_ascii=False),
                    ),
                )

    async def upsert_chunks(self, chunks: list[Chunk]) -> None:
        if not chunks:
            return
        pool = self._require_pool()
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            for ch in chunks:
                if ch.embedding is not None and not all(math.isfinite(v) for v in ch.embedding):
                    raise ValueError(f"Non-finite embedding detected in chunk {ch.chunk_id}.")
                write_ctx = RequestContext(
                    tenant_id=ch.tenant_id,
                    user_id="pg_writer",
                    acl_roles=ch.acl_roles | {"admin"},
                )
                await self._bind_rls(cur, write_ctx)
                await cur.execute(
                    "SELECT doc_id FROM chunks WHERE tenant_id = %s AND chunk_id = %s",
                    (ch.tenant_id, ch.chunk_id),
                )
                existing_owner = await cur.fetchone()
                if existing_owner is not None and str(existing_owner[0]) != ch.doc_id:
                    raise ValueError(
                        f"Cross-document chunk_id collision rejected for chunk_id={ch.chunk_id!r}."
                    )
                vec_lit = (
                    "[" + ",".join(f"{v:.8f}" for v in ch.embedding) + "]"
                    if ch.embedding is not None
                    else None
                )
                search_toks = build_cjk_search_tokens(
                    ch.index_text or f"{ch.title} {ch.section_path} {ch.content}"
                )
                ch_meta = dict(ch.metadata)
                if ch.parent_chunk_id:
                    ch_meta["parent_chunk_id"] = ch.parent_chunk_id
                await cur.execute(
                    """
                    INSERT INTO chunks (
                        tenant_id, chunk_id, doc_id, title, section_path, content, index_text, search_tokens,
                        start_line, end_line, page_no, acl_roles, updated_at,
                        content_hash, embedding, taint_level, metadata
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s::vector, %s, %s::jsonb
                    )
                    ON CONFLICT (tenant_id, chunk_id) DO UPDATE SET
                        title = EXCLUDED.title,
                        section_path = EXCLUDED.section_path,
                        content = EXCLUDED.content,
                        index_text = EXCLUDED.index_text,
                        search_tokens = EXCLUDED.search_tokens,
                        start_line = EXCLUDED.start_line,
                        end_line = EXCLUDED.end_line,
                        page_no = EXCLUDED.page_no,
                        acl_roles = EXCLUDED.acl_roles,
                        content_hash = EXCLUDED.content_hash,
                        embedding = EXCLUDED.embedding,
                        taint_level = EXCLUDED.taint_level,
                        metadata = EXCLUDED.metadata,
                        updated_at = EXCLUDED.updated_at
                    """,
                    (
                        ch.tenant_id,
                        ch.chunk_id,
                        ch.doc_id,
                        ch.title,
                        ch.section_path,
                        ch.content,
                        ch.index_text,
                        search_toks,
                        ch.start_line,
                        ch.end_line,
                        ch.page_no,
                        sorted(ch.acl_roles),
                        ch.updated_at,
                        ch.content_hash,
                        vec_lit,
                        ch.taint_level.value,
                        json.dumps(ch_meta, ensure_ascii=False),
                    ),
                )

    async def delete_document(self, ctx: RequestContext, doc_id: str) -> bool:
        pool = self._require_pool()
        roles = sorted(ctx.acl_roles)
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await self._bind_rls(cur, ctx)
            await cur.execute(
                """
                DELETE FROM documents
                WHERE tenant_id = %s AND doc_id = %s
                  AND ('public' = ANY(acl_roles) OR 'admin' = ANY(%s::text[]) OR acl_roles && %s::text[])
                """,
                (ctx.tenant_id, doc_id, roles, roles),
            )
            return bool(cur.rowcount)

    async def delete_document_chunks(self, ctx: RequestContext, doc_id: str) -> int:
        pool = self._require_pool()
        roles = sorted(ctx.acl_roles)
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await self._bind_rls(cur, ctx)
            await cur.execute(
                """
                DELETE FROM chunks
                WHERE tenant_id = %s AND doc_id = %s
                  AND ('public' = ANY(acl_roles) OR 'admin' = ANY(%s::text[]) OR acl_roles && %s::text[])
                """,
                (ctx.tenant_id, doc_id, roles, roles),
            )
            return int(cur.rowcount or 0)

    async def get_document(self, ctx: RequestContext, doc_id: str) -> Document | None:
        pool = self._require_pool()
        roles = sorted(ctx.acl_roles)
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await self._bind_rls(cur, ctx)
            await cur.execute(
                """
                SELECT tenant_id, doc_id, title, category, content, acl_roles, version,
                       updated_at, content_hash, status, taint_level, metadata
                FROM documents
                WHERE tenant_id = %s AND doc_id = %s
                  AND ('public' = ANY(acl_roles) OR 'admin' = ANY(%s::text[]) OR acl_roles && %s::text[])
                """,
                (ctx.tenant_id, doc_id, roles, roles),
            )
            row = await cur.fetchone()
            if row is None:
                return None
            return self._row_to_doc(row)

    async def get_document_chunks(self, ctx: RequestContext, doc_id: str) -> list[Chunk]:
        """Return persisted chunks (with embeddings) for incremental reuse across restarts."""
        doc = await self.get_document(ctx, doc_id)
        if doc is None:
            return []
        pool = self._require_pool()
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await self._bind_rls(cur, ctx)
            await cur.execute(
                """
                SELECT tenant_id, chunk_id, doc_id, title, section_path, content, index_text,
                       start_line, end_line, page_no, acl_roles, updated_at, content_hash,
                       embedding::text, taint_level, metadata
                FROM chunks
                WHERE tenant_id = %s AND doc_id = %s
                ORDER BY start_line ASC, chunk_id ASC
                """,
                (ctx.tenant_id, doc_id),
            )
            rows = await cur.fetchall()
            out: list[Chunk] = []
            for r in rows:
                emb: list[float] | None = None
                raw_emb = r[13]
                if isinstance(raw_emb, str) and raw_emb.startswith("[") and raw_emb.endswith("]"):
                    parsed = [float(x.strip()) for x in raw_emb[1:-1].split(",") if x.strip()]
                    if parsed:
                        emb = parsed
                meta = r[15] or {}
                parent_id = meta.get("parent_chunk_id") if isinstance(meta, dict) else None
                out.append(
                    Chunk(
                        tenant_id=r[0],
                        chunk_id=r[1],
                        doc_id=r[2],
                        parent_chunk_id=str(parent_id) if parent_id else None,
                        title=r[3],
                        section_path=r[4],
                        content=r[5],
                        index_text=str(r[6] or ""),
                        start_line=r[7],
                        end_line=r[8],
                        page_no=r[9],
                        acl_roles=frozenset(r[10]),
                        updated_at=r[11],
                        content_hash=r[12],
                        embedding=emb,
                        taint_level=TaintLevel(r[14]),
                        metadata=meta,
                    )
                )
            return out

    async def get_meta_kv(self, key: str) -> str | None:
        pool = self._require_pool()
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT meta_value FROM store_metadata WHERE meta_key = %s", (key,))
            row = await cur.fetchone()
            return str(row[0]) if row is not None else None

    async def set_meta_kv(self, key: str, value: str) -> None:
        pool = self._require_pool()
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO store_metadata (meta_key, meta_value, updated_at)
                VALUES (%s, %s, NOW())
                ON CONFLICT (meta_key) DO UPDATE SET
                    meta_value = EXCLUDED.meta_value,
                    updated_at = NOW()
                """,
                (key, value),
            )

    async def list_documents(
        self,
        ctx: RequestContext,
        *,
        category: str | None = None,
        prefix: str | None = None,
    ) -> list[Document]:
        pool = self._require_pool()
        roles = sorted(ctx.acl_roles)
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await self._bind_rls(cur, ctx)
            clauses = [
                "tenant_id = %s",
                "('public' = ANY(acl_roles) OR 'admin' = ANY(%s::text[]) OR acl_roles && %s::text[])",
            ]
            params: list[Any] = [ctx.tenant_id, roles, roles]
            if category is not None:
                clauses.append("category = %s")
                params.append(category)
            if prefix is not None:
                clauses.append("(doc_id LIKE %s OR title LIKE %s)")
                like = f"{prefix}%"
                params.extend([like, like])
            sql = (
                "SELECT tenant_id, doc_id, title, category, content, acl_roles, version, "
                "updated_at, content_hash, status, taint_level, metadata "
                f"FROM documents WHERE {' AND '.join(clauses)} ORDER BY doc_id"
            )
            await cur.execute(sql, tuple(params))
            rows = await cur.fetchall()
            return [self._row_to_doc(r) for r in rows]

    async def get_outline(self, ctx: RequestContext, doc_id: str) -> list[OutlineItem]:
        doc = await self.get_document(ctx, doc_id)
        if doc is None:
            return []
        lines = doc.content.splitlines()
        raw_headings: list[tuple[int, str, int]] = []
        in_fence = False
        for idx, line in enumerate(lines, start=1):
            if line.strip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            m = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
            if m:
                raw_headings.append((len(m.group(1)), m.group(2), idx))
        return [
            OutlineItem(
                level=lvl,
                heading=heading,
                start_line=start,
                end_line=raw_headings[i + 1][2] - 1 if i + 1 < len(raw_headings) else max(start, len(lines)),
            )
            for i, (lvl, heading, start) in enumerate(raw_headings)
        ]

    async def read_section(
        self,
        ctx: RequestContext,
        doc_id: str,
        *,
        start_line: int = 1,
        end_line: int | None = None,
        max_bytes: int = 30720,
    ) -> tuple[str, str | None]:
        doc = await self.get_document(ctx, doc_id)
        if doc is None:
            return "", None
        lines = doc.content.splitlines()
        safe_start = max(1, start_line)
        safe_end = min(len(lines), end_line) if end_line is not None else len(lines)
        if safe_start > len(lines) or safe_start > safe_end:
            return "", None
        formatted, next_line = utf8_truncate_lines(
            lines[safe_start - 1 : safe_end], start_line_no=safe_start, max_bytes=max_bytes
        )
        return formatted, (f"{doc_id}:{next_line}" if next_line is not None else None)

    async def grep_documents(
        self,
        ctx: RequestContext,
        pattern: str,
        *,
        doc_ids: list[str] | None = None,
        limit: int = 20,
    ) -> list[GrepMatch]:
        import time

        from meowrag.retrieval.explorer import validate_safe_regex

        validate_safe_regex(pattern)
        compiled = re.compile(pattern, re.IGNORECASE)
        safe_limit = max(1, min(int(limit), 100))
        docs = await self.list_documents(ctx)
        doc_filter = set(doc_ids) if doc_ids else None

        def _scan() -> list[GrepMatch]:
            matches: list[GrepMatch] = []
            scanned_bytes = 0
            deadline = time.monotonic() + 2.0
            for doc in docs:
                if doc_filter is not None and doc.doc_id not in doc_filter:
                    continue
                for line_no, line in enumerate(doc.content.splitlines(), start=1):
                    if time.monotonic() > deadline:
                        return matches
                    bounded_line = line[:65536]
                    scanned_bytes += len(bounded_line.encode("utf-8"))
                    if scanned_bytes > 1_048_576:
                        return matches
                    if compiled.search(bounded_line):
                        matches.append(
                            GrepMatch(
                                doc_id=doc.doc_id,
                                title=doc.title,
                                line_no=line_no,
                                line_text=bounded_line.strip(),
                            )
                        )
                        if len(matches) >= safe_limit:
                            return matches
            return matches

        return await asyncio.to_thread(_scan)

    async def search_hybrid(
        self,
        ctx: RequestContext,
        query: str,
        query_embedding: list[float] | None,
        *,
        top_k: int = 10,
        category: str | None = None,
        metadata_filter: Any | None = None,
    ) -> list[RetrievedEvidence]:
        """Single-query SQL RRF (OR-FTS + pgvector) with strict index-level Pre-Filtering + RLS."""
        from meowrag.retrieval.query_intelligence import FilterGroup, compile_filter_ast_sql

        pool = self._require_pool()
        vec_lit = (
            "[" + ",".join(f"{v:.8f}" for v in query_embedding) + "]"
            if query_embedding is not None
            else None
        )
        roles = sorted(ctx.acl_roles)
        pg_ts_expr = build_pg_or_tsquery(query)
        exact_codes = re.findall(r"[A-Z]{2,}(?:-[A-Z0-9]+)+", query)

        filter_sql = ""
        filter_params: list[Any] = []
        if isinstance(metadata_filter, FilterGroup):
            filter_sql, filter_params = compile_filter_ast_sql(metadata_filter, dialect="postgres")
        filter_clause = f" AND ({filter_sql})" if filter_sql else ""

        sql = f"""
            WITH authorized AS (
                SELECT c.*
                FROM chunks c
                JOIN documents d ON d.tenant_id = c.tenant_id AND d.doc_id = c.doc_id
                WHERE c.tenant_id = %s
                  AND ('public' = ANY(c.acl_roles) OR 'admin' = ANY(%s::text[]) OR c.acl_roles && %s::text[])
                  AND ('public' = ANY(d.acl_roles) OR 'admin' = ANY(%s::text[]) OR d.acl_roles && %s::text[])
                  AND (%s::text IS NULL OR d.category = %s::text)
                  {filter_clause}
            ),
            fts AS (
                SELECT chunk_id,
                       ROW_NUMBER() OVER (ORDER BY ts_rank_cd(fts_tsv, to_tsquery('simple', %s)) DESC) AS r
                FROM authorized
                WHERE %s <> '' AND fts_tsv @@ to_tsquery('simple', %s)
                LIMIT %s
            ),
            dense AS (
                SELECT chunk_id,
                       ROW_NUMBER() OVER (ORDER BY embedding <=> %s::vector ASC) AS r
                FROM authorized
                WHERE %s::vector IS NOT NULL AND embedding IS NOT NULL
                LIMIT %s
            ),
            rrf AS (
                SELECT coalesce(f.chunk_id, d.chunk_id) AS chunk_id,
                       coalesce(1.0 / (%s + f.r), 0.0) + coalesce(1.0 / (%s + d.r), 0.0) AS score
                FROM fts f
                FULL OUTER JOIN dense d ON f.chunk_id = d.chunk_id
            )
            SELECT a.tenant_id, a.chunk_id, a.doc_id, a.title, a.section_path, a.content,
                   a.index_text, a.start_line, a.end_line, a.page_no, a.acl_roles, a.updated_at,
                   a.content_hash, a.taint_level, a.metadata, r.score
            FROM rrf r
            JOIN authorized a ON a.chunk_id = r.chunk_id
            ORDER BY r.score DESC
            LIMIT %s
        """
        params: list[Any] = [
            ctx.tenant_id,
            roles,
            roles,
            roles,
            roles,
            category,
            category,
            *filter_params,
            pg_ts_expr or "meowrag_empty_noop",
            pg_ts_expr,
            pg_ts_expr or "meowrag_empty_noop",
            top_k * 3,
            vec_lit,
            vec_lit,
            top_k * 3,
            self._rrf_k,
            self._rrf_k,
            top_k * 2,
        ]
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await self._bind_rls(cur, ctx)
            if self._hnsw_ef_search is not None:
                await cur.execute("SELECT set_config('hnsw.ef_search', %s, true)", (str(self._hnsw_ef_search),))
            if self._hnsw_iterative_scan is not None:
                await cur.execute(
                    "SELECT set_config('hnsw.iterative_scan', %s, true)",
                    (self._hnsw_iterative_scan,),
                )
            await cur.execute(sql, tuple(params))
            rows = await cur.fetchall()
            if not rows:
                return []
            now = datetime.now(UTC)
            max_score = max((float(r[15]) for r in rows), default=1.0) or 1.0
            out: list[RetrievedEvidence] = []
            for r in rows:
                meta = dict(r[14] or {})
                meta["raw_rrf_score"] = round(float(r[15]), 6)
                parent_id = meta.get("parent_chunk_id") if isinstance(meta, dict) else None
                updated_at = r[11]
                if updated_at.tzinfo is None:
                    updated_at = updated_at.replace(tzinfo=UTC)
                age_days = max(0.0, (now - updated_at).total_seconds() / 86400.0)
                recency = 0.85 + 0.15 * math.exp(-math.log(2) * age_days / self._recency_half_life_days)
                score = (float(r[15]) / max_score) * recency
                content_str = str(r[5])
                if exact_codes and any(code in content_str for code in exact_codes):
                    score = min(1.0, score + 0.15)
                out.append(
                    RetrievedEvidence(
                        chunk=Chunk(
                            tenant_id=r[0],
                            chunk_id=r[1],
                            doc_id=r[2],
                            parent_chunk_id=str(parent_id) if parent_id else None,
                            title=r[3],
                            section_path=r[4],
                            content=content_str,
                            index_text=str(r[6] or ""),
                            start_line=r[7],
                            end_line=r[8],
                            page_no=r[9],
                            acl_roles=frozenset(r[10]),
                            updated_at=updated_at,
                            content_hash=r[12],
                            taint_level=TaintLevel(r[13]),
                            metadata=meta,
                        ),
                        score=round(score, 6),
                        source_engine="pg_hybrid_rrf",
                    )
                )
            out.sort(key=lambda e: e.score, reverse=True)
            return out[:top_k]

    @staticmethod
    def _row_to_doc(row: tuple[Any, ...]) -> Document:
        return Document(
            tenant_id=row[0],
            doc_id=row[1],
            title=row[2],
            category=row[3],
            content=row[4],
            acl_roles=frozenset(row[5]),
            version=row[6],
            updated_at=row[7],
            content_hash=row[8],
            status=ContentStatus(row[9]),
            taint_level=TaintLevel(row[10]),
            metadata=row[11] or {},
        )
