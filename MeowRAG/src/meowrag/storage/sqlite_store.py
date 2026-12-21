"""Zero-Docker persistent SQLite3 DocumentStore, VectorIndex & EventStore.

Provides a restart-safe local persistence tier using Python stdlib `sqlite3`
while enforcing the exact same tenant/ACL Pre-Filtering, `embed_before_replace`
ACID semantics, UTF-8 cursor pagination, and RRF hybrid search as PostgreSQL.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import sqlite3
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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
from meowrag.gateway.mock_provider import _tokenize_cjk_and_words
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
    tenant_id    TEXT NOT NULL,
    chunk_id     TEXT NOT NULL,
    doc_id       TEXT NOT NULL,
    title        TEXT NOT NULL,
    section_path TEXT NOT NULL,
    content      TEXT NOT NULL,
    index_text   TEXT NOT NULL DEFAULT '',
    start_line   INTEGER NOT NULL,
    end_line     INTEGER NOT NULL,
    page_no      INTEGER,
    acl_roles    TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    embedding    TEXT,
    taint_level  TEXT NOT NULL,
    metadata     TEXT NOT NULL,
    PRIMARY KEY (tenant_id, chunk_id),
    FOREIGN KEY (tenant_id, doc_id) REFERENCES documents (tenant_id, doc_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sqlite_chunks_tenant_doc ON chunks (tenant_id, doc_id);

CREATE TABLE IF NOT EXISTS run_events (
    run_id     TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    payload    TEXT NOT NULL,
    timestamp  TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);
"""


class SQLiteKnowledgeStore:
    """Zero-Docker persistent SQLite implementation of DocumentStore, VectorIndex & EventStore."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        rrf_k: int = 60,
        recency_half_life_days: float = 365.0,
    ) -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._rrf_k = rrf_k
        self._recency_half_life_days = recency_half_life_days
        self._lock = asyncio.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SQLITE_DDL)
        cols = {
            str(r["name"])
            for r in self._conn.execute("PRAGMA table_info(chunks)").fetchall()
        }
        if "index_text" not in cols:
            self._conn.execute("ALTER TABLE chunks ADD COLUMN index_text TEXT NOT NULL DEFAULT ''")
        self._conn.commit()

    def close(self) -> None:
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
    def _row_to_chunk(row: sqlite3.Row) -> Chunk:
        raw_emb = row["embedding"]
        row_cols = set(row.keys())
        idx_text = str(row["index_text"]) if "index_text" in row_cols else ""
        return Chunk(
            tenant_id=row["tenant_id"],
            chunk_id=row["chunk_id"],
            doc_id=row["doc_id"],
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
            embedding=json.loads(raw_emb) if raw_emb is not None else None,
            taint_level=TaintLevel(row["taint_level"]),
            metadata=json.loads(row["metadata"]),
        )

    async def upsert_document(self, doc: Document, chunks: list[Chunk]) -> None:
        for ch in chunks:
            if ch.tenant_id != doc.tenant_id or ch.doc_id != doc.doc_id:
                raise ValueError("Chunk tenant_id/doc_id must match parent Document.")
            if ch.embedding is not None and not all(math.isfinite(v) for v in ch.embedding):
                raise ValueError(f"Non-finite embedding detected in chunk {ch.chunk_id}.")

        async with self._lock:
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
                    "DELETE FROM chunks WHERE tenant_id = ? AND doc_id = ?",
                    (doc.tenant_id, doc.doc_id),
                )
                for ch in chunks:
                    cur.execute(
                        """
                        INSERT INTO chunks (
                            tenant_id, chunk_id, doc_id, title, section_path, content, index_text,
                            start_line, end_line, page_no, acl_roles, updated_at,
                            content_hash, embedding, taint_level, metadata
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ch.tenant_id,
                            ch.chunk_id,
                            ch.doc_id,
                            ch.title,
                            ch.section_path,
                            ch.content,
                            ch.index_text,
                            ch.start_line,
                            ch.end_line,
                            ch.page_no,
                            json.dumps(sorted(ch.acl_roles)),
                            ch.updated_at.isoformat(),
                            ch.content_hash,
                            json.dumps(ch.embedding) if ch.embedding is not None else None,
                            ch.taint_level.value,
                            json.dumps(ch.metadata, ensure_ascii=False),
                        ),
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

        async with self._lock:
            cur = self._conn.cursor()
            try:
                cur.execute("BEGIN IMMEDIATE")
                for ch in chunks:
                    cur.execute(
                        """
                        INSERT INTO chunks (
                            tenant_id, chunk_id, doc_id, title, section_path, content, index_text,
                            start_line, end_line, page_no, acl_roles, updated_at,
                            content_hash, embedding, taint_level, metadata
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (tenant_id, chunk_id) DO UPDATE SET
                            content = excluded.content,
                            index_text = excluded.index_text,
                            content_hash = excluded.content_hash,
                            embedding = excluded.embedding,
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
                            ch.start_line,
                            ch.end_line,
                            ch.page_no,
                            json.dumps(sorted(ch.acl_roles)),
                            ch.updated_at.isoformat(),
                            ch.content_hash,
                            json.dumps(ch.embedding) if ch.embedding is not None else None,
                            ch.taint_level.value,
                            json.dumps(ch.metadata, ensure_ascii=False),
                        ),
                    )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    async def get_document(self, ctx: RequestContext, doc_id: str) -> Document | None:
        async with self._lock:
            row = self._conn.execute(
                "SELECT * FROM documents WHERE tenant_id = ? AND doc_id = ?",
                (ctx.tenant_id, doc_id),
            ).fetchone()
        if row is None:
            return None
        doc = self._row_to_doc(row)
        if not ctx.can_access_roles(doc.acl_roles):
            return None
        return doc

    async def delete_document(self, ctx: RequestContext, doc_id: str) -> bool:
        doc = await self.get_document(ctx, doc_id)
        if doc is None:
            return False
        async with self._lock:
            cur = self._conn.execute(
                "DELETE FROM documents WHERE tenant_id = ? AND doc_id = ?",
                (ctx.tenant_id, doc_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    async def delete_document_chunks(self, ctx: RequestContext, doc_id: str) -> int:
        doc = await self.get_document(ctx, doc_id)
        if doc is None:
            return 0
        async with self._lock:
            cur = self._conn.execute(
                "DELETE FROM chunks WHERE tenant_id = ? AND doc_id = ?",
                (ctx.tenant_id, doc_id),
            )
            self._conn.commit()
            return int(cur.rowcount)

    async def list_documents(
        self,
        ctx: RequestContext,
        *,
        category: str | None = None,
        prefix: str | None = None,
    ) -> list[Document]:
        clauses = ["tenant_id = ?"]
        params: list[Any] = [ctx.tenant_id]
        if category is not None:
            clauses.append("category = ?")
            params.append(category)
        if prefix is not None:
            clauses.append("(doc_id LIKE ? OR title LIKE ?)")
            like = f"{prefix}%"
            params.extend([like, like])

        sql = f"SELECT * FROM documents WHERE {' AND '.join(clauses)} ORDER BY doc_id"
        async with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        docs = [self._row_to_doc(r) for r in rows]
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
        if len(pattern) > 256:
            raise ValueError("Regex pattern exceeds maximum allowed length (256 chars).")
        compiled = re.compile(pattern, re.IGNORECASE)
        docs = await self.list_documents(ctx)
        doc_filter = set(doc_ids) if doc_ids else None
        matches: list[GrepMatch] = []
        scanned_bytes = 0
        for doc in docs:
            if doc_filter is not None and doc.doc_id not in doc_filter:
                continue
            for line_no, line in enumerate(doc.content.splitlines(), start=1):
                scanned_bytes += len(line.encode("utf-8"))
                if scanned_bytes > 1_048_576:
                    return matches
                if compiled.search(line):
                    matches.append(
                        GrepMatch(doc_id=doc.doc_id, title=doc.title, line_no=line_no, line_text=line.strip())
                    )
                    if len(matches) >= limit:
                        return matches
        return matches

    async def search_hybrid(
        self,
        ctx: RequestContext,
        query: str,
        query_embedding: list[float] | None,
        *,
        top_k: int = 10,
        category: str | None = None,
    ) -> list[RetrievedEvidence]:
        # 1. SQL-level tenant & category Pre-Filtering + ACL check before ANY ranking
        sql = (
            "SELECT c.*, d.acl_roles AS doc_acl_roles FROM chunks c "
            "JOIN documents d ON d.tenant_id = c.tenant_id AND d.doc_id = c.doc_id "
            "WHERE c.tenant_id = ?"
        )
        params: list[Any] = [ctx.tenant_id]
        if category is not None:
            sql += " AND d.category = ?"
            params.append(category)

        async with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()

        authorized: list[Chunk] = []
        for r in rows:
            doc_roles = frozenset(json.loads(r["doc_acl_roles"]))
            ch = self._row_to_chunk(r)
            if ctx.can_access_roles(doc_roles) and ctx.can_access_roles(ch.acl_roles):
                authorized.append(ch)

        if not authorized:
            return []

        # 2. Lexical + Dense + RRF
        q_set = set(_tokenize_cjk_and_words(query))
        exact_codes = re.findall(r"[A-Z]{2,}(?:-[A-Z0-9]+)+", query)
        lexical: list[tuple[Chunk, float]] = []
        dense: list[tuple[Chunk, float]] = []

        for ch in authorized:
            searchable = ch.index_text or f"{ch.title} {ch.section_path} {ch.content}"
            c_tokens = _tokenize_cjk_and_words(searchable)
            lex = (sum(1 for t in q_set if t in c_tokens) / len(q_set)) if (c_tokens and q_set) else 0.0
            if exact_codes and any(code in ch.content for code in exact_codes):
                lex += 0.5
            if lex > 0:
                lexical.append((ch, lex))
            if query_embedding is not None and ch.embedding is not None:
                sim = _cosine_similarity(query_embedding, ch.embedding)
                if sim > 0:
                    dense.append((ch, sim))

        lexical.sort(key=lambda pair: pair[1], reverse=True)
        dense.sort(key=lambda pair: pair[1], reverse=True)

        rrf: dict[str, float] = defaultdict(float)
        by_id: dict[str, Chunk] = {}
        for rank, (ch, _) in enumerate(lexical[: max(top_k * 3, 20)], start=1):
            rrf[ch.chunk_id] += 1.0 / (self._rrf_k + rank)
            by_id[ch.chunk_id] = ch
        for rank, (ch, _) in enumerate(dense[: max(top_k * 3, 20)], start=1):
            rrf[ch.chunk_id] += 1.0 / (self._rrf_k + rank)
            by_id[ch.chunk_id] = ch

        if not rrf:
            return []

        now = datetime.now(UTC)
        max_rrf = max(rrf.values()) or 1.0
        out: list[RetrievedEvidence] = []
        for cid, raw in rrf.items():
            ch = by_id[cid]
            age_days = max(0.0, (now - ch.updated_at).total_seconds() / 86400.0)
            recency = 0.85 + 0.15 * math.exp(-math.log(2) * age_days / self._recency_half_life_days)
            out.append(
                RetrievedEvidence(
                    chunk=ch,
                    score=round((raw / max_rrf) * recency, 6),
                    source_engine="sqlite_hybrid_rrf",
                )
            )
        out.sort(key=lambda e: e.score, reverse=True)
        return out[:top_k]

    async def append(self, run_id: str, event_type: str, payload: dict[str, Any]) -> RunEvent:
        now = datetime.now(UTC)
        async with self._lock:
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

    async def replay_since(self, run_id: str, last_seq: int = 0) -> list[RunEvent]:
        async with self._lock:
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
