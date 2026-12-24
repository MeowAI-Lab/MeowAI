"""Wave A-03 & A-04: Non-Blocking Zero-Docker SQLite WAL + FTS5 DocumentStore, VectorIndex & EventStore.

Upgrades over naive SQLite storage:
- Uses `threading.Lock` + `asyncio.to_thread` on every DB operation so SQLite I/O NEVER blocks the async event loop.
- Maintains a transactional CJK-bigram SQLite FTS5 virtual table (`chunks_fts`) so lexical search uses
  SQL-level FTS5 BM25 + `LIMIT` pre-filtering instead of loading every chunk of a tenant into Python.
- Bounds dense fallback scans (`max_dense_scan`) while enforcing strict tenant/ACL Pre-Filtering and ACID writes.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import sqlite3
import threading
from array import array
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from meowcore.schema_version import ensure_sqlite_schema_version
from meowcore.text_search import build_cjk_search_tokens, build_fts5_match_expr

from meowrag.domain.context import RequestContext
from meowrag.domain.models import (
    Chunk,
    ContentStatus,
    Document,
    GrepMatch,
    OutlineItem,
    RetrievedEvidence,
    RunEvent,
    TaintLevel,
)
from meowrag.storage.memory_store import _cosine_similarity, utf8_truncate_lines

_SQLITE_DDL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS documents (
    tenant_id    TEXT NOT NULL,
    doc_id       TEXT NOT NULL,
    title        TEXT NOT NULL,
    category     TEXT NOT NULL,
    content      TEXT NOT NULL,
    acl_roles    TEXT NOT NULL,
    version      INTEGER NOT NULL,
    updated_at   TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    status       TEXT NOT NULL,
    taint_level  TEXT NOT NULL,
    metadata     TEXT NOT NULL,
    PRIMARY KEY (tenant_id, doc_id)
);

CREATE TABLE IF NOT EXISTS chunks (
    tenant_id     TEXT NOT NULL,
    chunk_id      TEXT NOT NULL,
    doc_id        TEXT NOT NULL,
    title         TEXT NOT NULL,
    section_path  TEXT NOT NULL,
    content       TEXT NOT NULL,
    index_text    TEXT NOT NULL DEFAULT '',
    search_tokens TEXT NOT NULL DEFAULT '',
    start_line    INTEGER NOT NULL,
    end_line      INTEGER NOT NULL,
    page_no       INTEGER,
    acl_roles     TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    content_hash  TEXT NOT NULL,
    embedding     TEXT,
    taint_level   TEXT NOT NULL,
    metadata      TEXT NOT NULL,
    PRIMARY KEY (tenant_id, chunk_id),
    FOREIGN KEY (tenant_id, doc_id) REFERENCES documents (tenant_id, doc_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sqlite_chunks_tenant_doc ON chunks (tenant_id, doc_id);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    tenant_id UNINDEXED,
    chunk_id UNINDEXED,
    doc_id UNINDEXED,
    search_tokens
);

CREATE TABLE IF NOT EXISTS run_events (
    run_id     TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    payload    TEXT NOT NULL,
    timestamp  TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE IF NOT EXISTS store_metadata (
    meta_key   TEXT PRIMARY KEY,
    meta_value TEXT NOT NULL
);
"""


class SQLiteKnowledgeStore:
    """Non-blocking zero-Docker SQLite WAL + FTS5 DocumentStore, VectorIndex & EventStore."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        rrf_k: int = 60,
        recency_half_life_days: float = 365.0,
        max_dense_scan: int = 500,
        dense_scan_mode: Literal["recent_bounded", "full_authorized"] = "recent_bounded",
        binary_embeddings: bool = True,
    ) -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._rrf_k = rrf_k
        self._recency_half_life_days = recency_half_life_days
        self._max_dense_scan = max(50, max_dense_scan)
        self._dense_scan_mode = dense_scan_mode
        self._binary_embeddings = binary_embeddings
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SQLITE_DDL)
            cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(chunks)").fetchall()
            }
            if "index_text" not in cols:
                self._conn.execute("ALTER TABLE chunks ADD COLUMN index_text TEXT NOT NULL DEFAULT ''")
            if "search_tokens" not in cols:
                self._conn.execute("ALTER TABLE chunks ADD COLUMN search_tokens TEXT NOT NULL DEFAULT ''")
            # Backfill FTS5 if legacy DB had rows before chunks_fts existed
            fts_count = int(self._conn.execute("SELECT COUNT(*) FROM chunks_fts").fetchone()[0])
            chunk_count = int(self._conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0])
            if chunk_count > 0 and fts_count == 0:
                rows = self._conn.execute(
                    "SELECT tenant_id, chunk_id, doc_id, title, section_path, content, index_text FROM chunks"
                ).fetchall()
                for r in rows:
                    searchable = str(r["index_text"] or f"{r['title']} {r['section_path']} {r['content']}")
                    toks = build_cjk_search_tokens(searchable)
                    self._conn.execute(
                        "UPDATE chunks SET search_tokens = ? WHERE tenant_id = ? AND chunk_id = ?",
                        (toks, r["tenant_id"], r["chunk_id"]),
                    )
                    self._conn.execute(
                        "INSERT INTO chunks_fts (tenant_id, chunk_id, doc_id, search_tokens) VALUES (?, ?, ?, ?)",
                        (r["tenant_id"], r["chunk_id"], r["doc_id"], toks),
                    )
            self._conn.commit()
            self.schema_info = ensure_sqlite_schema_version(
                self._conn,
                component="meowrag_sqlite",
                expected_version=2,
                description="Documents, chunks with CJK FTS5 search_tokens, and run_events",
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_doc(row: sqlite3.Row) -> Document:
        return Document(
            tenant_id=row["tenant_id"],
            doc_id=row["doc_id"],
            title=row["title"],
            category=row["category"],
            content=row["content"],
            acl_roles=frozenset(json.loads(row["acl_roles"])),
            version=int(row["version"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            content_hash=row["content_hash"],
            status=ContentStatus(row["status"]),
            taint_level=TaintLevel(row["taint_level"]),
            metadata=json.loads(row["metadata"]),
        )

    @staticmethod
    def _encode_embedding(vec: list[float] | None, *, binary: bool) -> bytes | str | None:
        if vec is None:
            return None
        if binary:
            arr = array("f", vec)
            return arr.tobytes()
        return json.dumps(vec)

    @staticmethod
    def _decode_embedding(raw: Any) -> list[float] | None:
        if raw is None:
            return None
        if isinstance(raw, (bytes, bytearray, memoryview)):
            arr = array("f")
            arr.frombytes(bytes(raw))
            return [float(x) for x in arr]
        if isinstance(raw, str):
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [float(x) for x in parsed]
        return None

    @staticmethod
    def _row_to_chunk(row: sqlite3.Row) -> Chunk:
        raw_emb = row["embedding"]
        row_cols = set(row.keys())
        idx_text = str(row["index_text"]) if "index_text" in row_cols else ""
        meta = json.loads(row["metadata"])
        parent_id = meta.get("parent_chunk_id") if isinstance(meta, dict) else None
        return Chunk(
            tenant_id=row["tenant_id"],
            chunk_id=row["chunk_id"],
            doc_id=row["doc_id"],
            parent_chunk_id=str(parent_id) if parent_id else None,
            title=row["title"],
            section_path=row["section_path"],
            content=row["content"],
            index_text=idx_text,
            start_line=int(row["start_line"]),
            end_line=int(row["end_line"]),
            page_no=int(row["page_no"]) if row["page_no"] is not None else None,
            acl_roles=frozenset(json.loads(row["acl_roles"])),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            content_hash=row["content_hash"],
            embedding=SQLiteKnowledgeStore._decode_embedding(raw_emb),
            taint_level=TaintLevel(row["taint_level"]),
            metadata=meta,
        )

    def _upsert_document_sync(self, doc: Document, chunks: list[Chunk]) -> None:
        with self._lock:
            cur = self._conn.cursor()
            try:
                cur.execute("BEGIN IMMEDIATE")
                cur.execute(
                    """
                    INSERT INTO documents (
                        tenant_id, doc_id, title, category, content, acl_roles,
                        version, updated_at, content_hash, status, taint_level, metadata
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, doc_id) DO UPDATE SET
                        title = excluded.title,
                        category = excluded.category,
                        content = excluded.content,
                        acl_roles = excluded.acl_roles,
                        version = excluded.version,
                        updated_at = excluded.updated_at,
                        content_hash = excluded.content_hash,
                        status = excluded.status,
                        taint_level = excluded.taint_level,
                        metadata = excluded.metadata
                    """,
                    (
                        doc.tenant_id,
                        doc.doc_id,
                        doc.title,
                        doc.category,
                        doc.content,
                        json.dumps(sorted(doc.acl_roles)),
                        doc.version,
                        doc.updated_at.isoformat(),
                        doc.content_hash,
                        doc.status.value,
                        doc.taint_level.value,
                        json.dumps(doc.metadata, ensure_ascii=False),
                    ),
                )
                cur.execute(
                    "DELETE FROM chunks_fts WHERE tenant_id = ? AND doc_id = ?",
                    (doc.tenant_id, doc.doc_id),
                )
                cur.execute(
                    "DELETE FROM chunks WHERE tenant_id = ? AND doc_id = ?",
                    (doc.tenant_id, doc.doc_id),
                )
                for ch in chunks:
                    toks = build_cjk_search_tokens(
                        ch.index_text or f"{ch.title} {ch.section_path} {ch.content}"
                    )
                    ch_meta = dict(ch.metadata)
                    if ch.parent_chunk_id:
                        ch_meta["parent_chunk_id"] = ch.parent_chunk_id
                    cur.execute(
                        """
                        INSERT INTO chunks (
                            tenant_id, chunk_id, doc_id, title, section_path, content, index_text, search_tokens,
                            start_line, end_line, page_no, acl_roles, updated_at,
                            content_hash, embedding, taint_level, metadata
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ch.tenant_id,
                            ch.chunk_id,
                            ch.doc_id,
                            ch.title,
                            ch.section_path,
                            ch.content,
                            ch.index_text,
                            toks,
                            ch.start_line,
                            ch.end_line,
                            ch.page_no,
                            json.dumps(sorted(ch.acl_roles)),
                            ch.updated_at.isoformat(),
                            ch.content_hash,
                            self._encode_embedding(ch.embedding, binary=self._binary_embeddings),
                            ch.taint_level.value,
                            json.dumps(ch_meta, ensure_ascii=False),
                        ),
                    )
                    cur.execute(
                        "INSERT INTO chunks_fts (tenant_id, chunk_id, doc_id, search_tokens) VALUES (?, ?, ?, ?)",
                        (ch.tenant_id, ch.chunk_id, ch.doc_id, toks),
                    )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    async def upsert_document(self, doc: Document, chunks: list[Chunk]) -> None:
        for ch in chunks:
            if ch.tenant_id != doc.tenant_id or ch.doc_id != doc.doc_id:
                raise ValueError("Chunk tenant_id/doc_id must match parent Document.")
            if ch.embedding is not None and not all(math.isfinite(v) for v in ch.embedding):
                raise ValueError(f"Non-finite embedding detected in chunk {ch.chunk_id}.")
        await asyncio.to_thread(self._upsert_document_sync, doc, chunks)

    def _upsert_chunks_sync(self, chunks: list[Chunk]) -> None:
        with self._lock:
            cur = self._conn.cursor()
            try:
                cur.execute("BEGIN IMMEDIATE")
                for ch in chunks:
                    existing_owner = cur.execute(
                        "SELECT doc_id FROM chunks WHERE tenant_id = ? AND chunk_id = ?",
                        (ch.tenant_id, ch.chunk_id),
                    ).fetchone()
                    if existing_owner is not None and str(existing_owner["doc_id"]) != ch.doc_id:
                        raise ValueError(
                            f"Cross-document chunk_id collision rejected for chunk_id={ch.chunk_id!r}."
                        )
                    toks = build_cjk_search_tokens(
                        ch.index_text or f"{ch.title} {ch.section_path} {ch.content}"
                    )
                    ch_meta = dict(ch.metadata)
                    if ch.parent_chunk_id:
                        ch_meta["parent_chunk_id"] = ch.parent_chunk_id
                    cur.execute(
                        """
                        INSERT INTO chunks (
                            tenant_id, chunk_id, doc_id, title, section_path, content, index_text, search_tokens,
                            start_line, end_line, page_no, acl_roles, updated_at,
                            content_hash, embedding, taint_level, metadata
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (tenant_id, chunk_id) DO UPDATE SET
                            title = excluded.title,
                            section_path = excluded.section_path,
                            content = excluded.content,
                            index_text = excluded.index_text,
                            search_tokens = excluded.search_tokens,
                            start_line = excluded.start_line,
                            end_line = excluded.end_line,
                            page_no = excluded.page_no,
                            acl_roles = excluded.acl_roles,
                            content_hash = excluded.content_hash,
                            embedding = excluded.embedding,
                            taint_level = excluded.taint_level,
                            metadata = excluded.metadata,
                            updated_at = excluded.updated_at
                        """,
                        (
                            ch.tenant_id,
                            ch.chunk_id,
                            ch.doc_id,
                            ch.title,
                            ch.section_path,
                            ch.content,
                            ch.index_text,
                            toks,
                            ch.start_line,
                            ch.end_line,
                            ch.page_no,
                            json.dumps(sorted(ch.acl_roles)),
                            ch.updated_at.isoformat(),
                            ch.content_hash,
                            self._encode_embedding(ch.embedding, binary=self._binary_embeddings),
                            ch.taint_level.value,
                            json.dumps(ch_meta, ensure_ascii=False),
                        ),
                    )
                    cur.execute(
                        "DELETE FROM chunks_fts WHERE tenant_id = ? AND chunk_id = ?",
                        (ch.tenant_id, ch.chunk_id),
                    )
                    cur.execute(
                        "INSERT INTO chunks_fts (tenant_id, chunk_id, doc_id, search_tokens) VALUES (?, ?, ?, ?)",
                        (ch.tenant_id, ch.chunk_id, ch.doc_id, toks),
                    )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    async def upsert_chunks(self, chunks: list[Chunk]) -> None:
        if not chunks:
            return
        for ch in chunks:
            if ch.embedding is not None and not all(math.isfinite(v) for v in ch.embedding):
                raise ValueError(f"Non-finite embedding detected in chunk {ch.chunk_id}.")
        await asyncio.to_thread(self._upsert_chunks_sync, chunks)

    def _get_document_sync(self, tenant_id: str, doc_id: str) -> Document | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM documents WHERE tenant_id = ? AND doc_id = ?",
                (tenant_id, doc_id),
            ).fetchone()
        return self._row_to_doc(row) if row is not None else None

    async def get_document_unfiltered(self, tenant_id: str, doc_id: str) -> Document | None:
        """Internal unfiltered lookup for pre-write ACL verification."""
        return await asyncio.to_thread(self._get_document_sync, tenant_id, doc_id)

    async def get_document(self, ctx: RequestContext, doc_id: str) -> Document | None:
        doc = await asyncio.to_thread(self._get_document_sync, ctx.tenant_id, doc_id)
        if doc is None or not ctx.can_access_roles(doc.acl_roles):
            return None
        return doc

    def _get_document_chunks_sync(self, tenant_id: str, doc_id: str) -> list[Chunk]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM chunks WHERE tenant_id = ? AND doc_id = ? ORDER BY start_line ASC, chunk_id ASC",
                (tenant_id, doc_id),
            ).fetchall()
        return [self._row_to_chunk(r) for r in rows]

    async def get_document_chunks(self, ctx: RequestContext, doc_id: str) -> list[Chunk]:
        """Return persisted chunks (with embeddings) for incremental embedding reuse across restarts."""
        doc = await self.get_document(ctx, doc_id)
        if doc is None:
            return []
        return await asyncio.to_thread(self._get_document_chunks_sync, ctx.tenant_id, doc_id)

    def _get_meta_kv_sync(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT meta_value FROM store_metadata WHERE meta_key = ?",
                (key,),
            ).fetchone()
        return str(row["meta_value"]) if row is not None else None

    def _set_meta_kv_sync(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO store_metadata (meta_key, meta_value) VALUES (?, ?) "
                "ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
                (key, value),
            )
            self._conn.commit()

    async def get_meta_kv(self, key: str) -> str | None:
        return await asyncio.to_thread(self._get_meta_kv_sync, key)

    async def set_meta_kv(self, key: str, value: str) -> None:
        await asyncio.to_thread(self._set_meta_kv_sync, key, value)

    def _delete_document_sync(self, tenant_id: str, doc_id: str) -> bool:
        with self._lock:
            self._conn.execute(
                "DELETE FROM chunks_fts WHERE tenant_id = ? AND doc_id = ?",
                (tenant_id, doc_id),
            )
            cur = self._conn.execute(
                "DELETE FROM documents WHERE tenant_id = ? AND doc_id = ?",
                (tenant_id, doc_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    async def delete_document(self, ctx: RequestContext, doc_id: str) -> bool:
        doc = await self.get_document(ctx, doc_id)
        if doc is None:
            return False
        return await asyncio.to_thread(self._delete_document_sync, ctx.tenant_id, doc_id)

    def _delete_document_chunks_sync(self, tenant_id: str, doc_id: str) -> int:
        with self._lock:
            self._conn.execute(
                "DELETE FROM chunks_fts WHERE tenant_id = ? AND doc_id = ?",
                (tenant_id, doc_id),
            )
            cur = self._conn.execute(
                "DELETE FROM chunks WHERE tenant_id = ? AND doc_id = ?",
                (tenant_id, doc_id),
            )
            self._conn.commit()
            return int(cur.rowcount)

    async def delete_document_chunks(self, ctx: RequestContext, doc_id: str) -> int:
        doc = await self.get_document(ctx, doc_id)
        if doc is None:
            return 0
        return await asyncio.to_thread(self._delete_document_chunks_sync, ctx.tenant_id, doc_id)

    def _list_documents_sync(
        self,
        tenant_id: str,
        category: str | None,
        prefix: str | None,
    ) -> list[Document]:
        clauses = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]
        if category is not None:
            clauses.append("category = ?")
            params.append(category)
        if prefix is not None:
            clauses.append("(doc_id LIKE ? OR title LIKE ?)")
            like = f"{prefix}%"
            params.extend([like, like])

        sql = f"SELECT * FROM documents WHERE {' AND '.join(clauses)} ORDER BY doc_id"
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_doc(r) for r in rows]

    async def list_documents(
        self,
        ctx: RequestContext,
        *,
        category: str | None = None,
        prefix: str | None = None,
    ) -> list[Document]:
        docs = await asyncio.to_thread(self._list_documents_sync, ctx.tenant_id, category, prefix)
        return [d for d in docs if ctx.can_access_roles(d.acl_roles)]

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

    @staticmethod
    def _sql_acl_clause(col: str, roles: list[str]) -> tuple[str, list[Any]]:
        """Build SQLite JSON ACL pre-filter predicate evaluated strictly BEFORE SQL LIMIT."""
        if "admin" in roles:
            return "1 = 1", []
        if roles:
            placeholders = ", ".join("?" for _ in roles)
            clause = (
                f"(json_valid({col}) AND json_type({col}) = 'array' "
                f"AND EXISTS (SELECT 1 FROM json_each({col}) WHERE value = 'public' OR value IN ({placeholders})))"
            )
            return clause, list(roles)
        clause = (
            f"(json_valid({col}) AND json_type({col}) = 'array' "
            f"AND EXISTS (SELECT 1 FROM json_each({col}) WHERE value = 'public'))"
        )
        return clause, []

    def _search_hybrid_sync(
        self,
        ctx: RequestContext,
        query: str,
        query_embedding: list[float] | None,
        top_k: int,
        category: str | None,
        metadata_filter: Any | None = None,
    ) -> list[RetrievedEvidence]:
        from meowrag.retrieval.query_intelligence import FilterGroup, compile_filter_ast_sql

        fts_expr = build_fts5_match_expr(query)
        fts_limit = max(top_k * 8, 64)
        lexical: list[tuple[Chunk, float]] = []
        seen_chunks: dict[str, Chunk] = {}
        caller_roles = sorted(ctx.acl_roles)
        c_acl_sql, c_acl_params = self._sql_acl_clause("c.acl_roles", caller_roles)
        d_acl_sql, d_acl_params = self._sql_acl_clause("d.acl_roles", caller_roles)

        filter_sql = ""
        filter_params: list[Any] = []
        if isinstance(metadata_filter, FilterGroup):
            filter_sql, filter_params = compile_filter_ast_sql(metadata_filter, dialect="sqlite")

        with self._lock:
            # 1. SQL-level FTS5 BM25 + ACL + Metadata Pre-Filtered Candidate Retrieval BEFORE LIMIT
            if fts_expr:
                fts_sql = (
                    "SELECT c.*, d.acl_roles AS doc_acl_roles, bm25(chunks_fts) AS bm25_rank "
                    "FROM chunks_fts f "
                    "JOIN chunks c ON c.tenant_id = f.tenant_id AND c.chunk_id = f.chunk_id "
                    "JOIN documents d ON d.tenant_id = c.tenant_id AND d.doc_id = c.doc_id "
                    f"WHERE chunks_fts MATCH ? AND f.tenant_id = ? AND {c_acl_sql} AND {d_acl_sql}"
                )
                fts_params: list[Any] = [fts_expr, ctx.tenant_id, *c_acl_params, *d_acl_params]
                if category is not None:
                    fts_sql += " AND d.category = ?"
                    fts_params.append(category)
                if filter_sql:
                    fts_sql += f" AND ({filter_sql})"
                    fts_params.extend(filter_params)
                fts_sql += " ORDER BY bm25_rank ASC LIMIT ?"
                fts_params.append(fts_limit)
                fts_rows = self._conn.execute(fts_sql, tuple(fts_params)).fetchall()
                exact_codes = re.findall(r"[A-Z]{2,}(?:-[A-Z0-9]+)+", query)
                for r in fts_rows:
                    doc_roles = frozenset(json.loads(r["doc_acl_roles"]))
                    ch = self._row_to_chunk(r)
                    if not (ctx.can_access_roles(doc_roles) and ctx.can_access_roles(ch.acl_roles)):
                        continue
                    seen_chunks[ch.chunk_id] = ch
                    # SQLite bm25() is more negative for stronger matches; invert to positive score
                    lex_score = 1.0 / (1.0 + max(0.0, float(r["bm25_rank"]) + 10.0))
                    if exact_codes and any(code in ch.content for code in exact_codes):
                        lex_score += 0.5
                    lexical.append((ch, lex_score))

            # 2. Dense Vector Candidate Fetch with SQL ACL + Metadata Pre-Filtering BEFORE LIMIT
            dense_candidates: list[Chunk] = list(seen_chunks.values())
            if query_embedding is not None:
                dense_sql = (
                    "SELECT c.*, d.acl_roles AS doc_acl_roles FROM chunks c "
                    "JOIN documents d ON d.tenant_id = c.tenant_id AND d.doc_id = c.doc_id "
                    f"WHERE c.tenant_id = ? AND c.embedding IS NOT NULL AND {c_acl_sql} AND {d_acl_sql}"
                )
                dense_params: list[Any] = [ctx.tenant_id, *c_acl_params, *d_acl_params]
                if category is not None:
                    dense_sql += " AND d.category = ?"
                    dense_params.append(category)
                if filter_sql:
                    dense_sql += f" AND ({filter_sql})"
                    dense_params.extend(filter_params)
                if self._dense_scan_mode == "recent_bounded":
                    dense_sql += " ORDER BY c.updated_at DESC LIMIT ?"
                    dense_params.append(self._max_dense_scan)
                for r in self._conn.execute(dense_sql, tuple(dense_params)).fetchall():
                    cid = str(r["chunk_id"])
                    if cid in seen_chunks:
                        continue
                    doc_roles = frozenset(json.loads(r["doc_acl_roles"]))
                    ch = self._row_to_chunk(r)
                    if ctx.can_access_roles(doc_roles) and ctx.can_access_roles(ch.acl_roles):
                        seen_chunks[cid] = ch
                        dense_candidates.append(ch)

        dense: list[tuple[Chunk, float]] = []
        if query_embedding is not None:
            for ch in dense_candidates:
                if ch.embedding is not None:
                    sim = _cosine_similarity(query_embedding, ch.embedding)
                    if sim > 0:
                        dense.append((ch, sim))

        lexical.sort(key=lambda pair: pair[1], reverse=True)
        dense.sort(key=lambda pair: pair[1], reverse=True)

        rrf: dict[str, float] = defaultdict(float)
        by_id: dict[str, Chunk] = {}
        raw_lex_map: dict[str, float] = {}
        raw_dense_map: dict[str, float] = {}
        for rank, (ch, lex_s) in enumerate(lexical[: max(top_k * 3, 20)], start=1):
            rrf[ch.chunk_id] += 1.0 / (self._rrf_k + rank)
            by_id[ch.chunk_id] = ch
            raw_lex_map[ch.chunk_id] = lex_s
        for rank, (ch, dense_s) in enumerate(dense[: max(top_k * 3, 20)], start=1):
            rrf[ch.chunk_id] += 1.0 / (self._rrf_k + rank)
            by_id[ch.chunk_id] = ch
            raw_dense_map[ch.chunk_id] = dense_s

        if not rrf:
            return []

        now = datetime.now(UTC)
        max_rrf = max(rrf.values()) or 1.0
        out: list[RetrievedEvidence] = []
        for cid, raw in rrf.items():
            ch = by_id[cid]
            age_days = max(0.0, (now - ch.updated_at).total_seconds() / 86400.0)
            recency = 0.85 + 0.15 * math.exp(-math.log(2) * age_days / self._recency_half_life_days)
            meta = dict(ch.metadata)
            if cid in raw_dense_map:
                meta["raw_dense_cosine"] = round(raw_dense_map[cid], 6)
            if cid in raw_lex_map:
                meta["raw_lexical_score"] = round(raw_lex_map[cid], 6)
            out.append(
                RetrievedEvidence(
                    chunk=ch.model_copy(update={"metadata": meta}),
                    score=round((raw / max_rrf) * recency, 6),
                    source_engine="sqlite_fts5_hybrid_rrf",
                )
            )
        out.sort(key=lambda e: e.score, reverse=True)
        return out[:top_k]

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
        return await asyncio.to_thread(
            self._search_hybrid_sync,
            ctx,
            query,
            query_embedding,
            top_k,
            category,
            metadata_filter,
        )

    def _append_sync(self, run_id: str, event_type: str, payload: dict[str, Any]) -> RunEvent:
        now = datetime.now(UTC)
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM run_events WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            seq = int(row["max_seq"]) + 1
            self._conn.execute(
                "INSERT INTO run_events (run_id, seq, event_type, payload, timestamp) VALUES (?, ?, ?, ?, ?)",
                (run_id, seq, event_type, json.dumps(payload, ensure_ascii=False), now.isoformat()),
            )
            self._conn.commit()
        return RunEvent(seq=seq, run_id=run_id, event_type=event_type, payload=payload, timestamp=now)

    async def append(self, run_id: str, event_type: str, payload: dict[str, Any]) -> RunEvent:
        return await asyncio.to_thread(self._append_sync, run_id, event_type, payload)

    def _replay_since_sync(self, run_id: str, last_seq: int) -> list[RunEvent]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM run_events WHERE run_id = ? AND seq > ? ORDER BY seq ASC",
                (run_id, last_seq),
            ).fetchall()
        return [
            RunEvent(
                seq=int(r["seq"]),
                run_id=r["run_id"],
                event_type=r["event_type"],
                payload=json.loads(r["payload"]),
                timestamp=datetime.fromisoformat(r["timestamp"]),
            )
            for r in rows
        ]

    async def replay_since(self, run_id: str, last_seq: int = 0) -> list[RunEvent]:
        return await asyncio.to_thread(self._replay_since_sync, run_id, last_seq)
