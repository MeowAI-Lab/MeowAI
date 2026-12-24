"""Zero-Docker in-memory storage, index-level pre-filtered hybrid search, spill & event stores.

Used for sub-second local development and zero-cost offline CI regression while
enforcing the exact same tenant/ACL Pre-Filtering and UTF-8 byte boundary
invariants as the PostgreSQL + Redis + MinIO production backend.
"""

from __future__ import annotations

import math
import re
import time
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from meowrag.domain.context import RequestContext
from meowrag.domain.models import (
    Chunk,
    Document,
    GrepMatch,
    OutlineItem,
    RetrievedEvidence,
    RunEvent,
)


def utf8_truncate_lines(lines: list[str], *, start_line_no: int, max_bytes: int) -> tuple[str, int | None]:
    """Format 1-based numbered lines without splitting multi-byte UTF-8 characters.

    Returns (formatted_text, next_start_line_or_none).
    """
    out: list[str] = []
    used_bytes = 0
    for offset, line in enumerate(lines):
        line_no = start_line_no + offset
        formatted = f"{line_no}: {line}"
        encoded_len = len((formatted + "\n").encode("utf-8"))
        if out and used_bytes + encoded_len > max_bytes:
            return "\n".join(out), line_no
        if not out and encoded_len > max_bytes:
            # Binary search exact UTF-8 safe prefix when a single line exceeds max_bytes.
            lo, hi = 0, len(formatted)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if len(formatted[:mid].encode("utf-8")) <= max_bytes:
                    lo = mid
                else:
                    hi = mid - 1
            out.append(formatted[:lo])
            return "\n".join(out), (line_no + 1 if offset + 1 < len(lines) else None)
        out.append(formatted)
        used_bytes += encoded_len
    return "\n".join(out), None


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class InMemoryKnowledgeStore:
    """Combined zero-Docker DocumentStore + VectorIndex with strict index-level Pre-Filtering."""

    def __init__(self, *, rrf_k: int = 60, recency_half_life_days: float = 365.0) -> None:
        self._rrf_k = rrf_k
        self._recency_half_life_days = recency_half_life_days
        # Keyed by (tenant_id, doc_id) to prevent any cross-tenant key collision
        self._docs: dict[tuple[str, str], Document] = {}
        self._chunks: dict[tuple[str, str], list[Chunk]] = {}
        self._meta_kv: dict[str, str] = {}

    async def upsert_document(self, doc: Document, chunks: list[Chunk]) -> None:
        for ch in chunks:
            if ch.tenant_id != doc.tenant_id or ch.doc_id != doc.doc_id:
                raise ValueError("Chunk tenant_id/doc_id must match parent Document.")
            if ch.embedding is not None and not all(math.isfinite(v) for v in ch.embedding):
                raise ValueError(f"Non-finite embedding detected in chunk {ch.chunk_id}.")
        # embed_before_replace semantics: validate everything before mutating indexes
        key = (doc.tenant_id, doc.doc_id)
        self._docs[key] = doc
        self._chunks[key] = list(chunks)

    async def upsert_chunks(self, chunks: list[Chunk]) -> None:
        # Check cross-doc chunk_id collisions and merge by chunk_id instead of wiping sibling chunks!
        existing_owner: dict[tuple[str, str], str] = {}
        for (tid, did), ch_list in self._chunks.items():
            for existing_ch in ch_list:
                existing_owner[(tid, existing_ch.chunk_id)] = did

        grouped: dict[tuple[str, str], list[Chunk]] = defaultdict(list)
        for ch in chunks:
            if ch.embedding is not None and not all(math.isfinite(v) for v in ch.embedding):
                raise ValueError(f"Non-finite embedding detected in chunk {ch.chunk_id}.")
            owner_doc = existing_owner.get((ch.tenant_id, ch.chunk_id))
            if owner_doc is not None and owner_doc != ch.doc_id:
                raise ValueError(
                    f"Cross-document chunk_id collision rejected for chunk_id={ch.chunk_id!r}."
                )
            grouped[(ch.tenant_id, ch.doc_id)].append(ch)
        for key, items in grouped.items():
            merged: dict[str, Chunk] = {c.chunk_id: c for c in self._chunks.get(key, [])}
            for ch in items:
                merged[ch.chunk_id] = ch
            self._chunks[key] = list(merged.values())

    async def get_document_unfiltered(self, tenant_id: str, doc_id: str) -> Document | None:
        """Internal unfiltered lookup for pre-write ACL verification."""
        return self._docs.get((tenant_id, doc_id))

    async def delete_document(self, ctx: RequestContext, doc_id: str) -> bool:
        key = (ctx.tenant_id, doc_id)
        doc = self._docs.get(key)
        if doc is None or not ctx.can_access_roles(doc.acl_roles):
            return False
        del self._docs[key]
        self._chunks.pop(key, None)
        return True

    async def delete_document_chunks(self, ctx: RequestContext, doc_id: str) -> int:
        key = (ctx.tenant_id, doc_id)
        doc = self._docs.get(key)
        if doc is None or not ctx.can_access_roles(doc.acl_roles):
            return 0
        removed = self._chunks.pop(key, [])
        return len(removed)

    async def get_document(self, ctx: RequestContext, doc_id: str) -> Document | None:
        doc = self._docs.get((ctx.tenant_id, doc_id))
        if doc is None or not ctx.can_access_roles(doc.acl_roles):
            return None
        return doc

    async def get_document_chunks(self, ctx: RequestContext, doc_id: str) -> list[Chunk]:
        """Return persisted chunks (with embeddings) for an authorized document."""
        doc = await self.get_document(ctx, doc_id)
        if doc is None:
            return []
        return list(self._chunks.get((ctx.tenant_id, doc_id), []))

    async def get_meta_kv(self, key: str) -> str | None:
        return self._meta_kv.get(key)

    async def set_meta_kv(self, key: str, value: str) -> None:
        self._meta_kv[key] = value

    async def list_documents(
        self,
        ctx: RequestContext,
        *,
        category: str | None = None,
        prefix: str | None = None,
    ) -> list[Document]:
        results: list[Document] = []
        for (tenant_id, _), doc in self._docs.items():
            if tenant_id != ctx.tenant_id:
                continue
            if not ctx.can_access_roles(doc.acl_roles):
                continue
            if category is not None and doc.category != category:
                continue
            if prefix is not None and not (doc.doc_id.startswith(prefix) or doc.title.startswith(prefix)):
                continue
            results.append(doc)
        results.sort(key=lambda d: d.doc_id)
        return results

    async def get_outline(self, ctx: RequestContext, doc_id: str) -> list[OutlineItem]:
        doc = await self.get_document(ctx, doc_id)
        if doc is None:
            return []
        lines = doc.content.splitlines()
        raw_headings: list[tuple[int, str, int]] = []
        in_fence = False
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            match = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
            if match:
                raw_headings.append((len(match.group(1)), match.group(2), idx))

        outline: list[OutlineItem] = []
        for i, (level, heading, start_line) in enumerate(raw_headings):
            end_line = raw_headings[i + 1][2] - 1 if i + 1 < len(raw_headings) else max(start_line, len(lines))
            outline.append(OutlineItem(level=level, heading=heading, start_line=start_line, end_line=end_line))
        return outline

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
        slice_lines = lines[safe_start - 1 : safe_end]
        formatted, next_line = utf8_truncate_lines(slice_lines, start_line_no=safe_start, max_bytes=max_bytes)
        cursor = f"{doc_id}:{next_line}" if next_line is not None else None
        return formatted, cursor

    async def grep_documents(
        self,
        ctx: RequestContext,
        pattern: str,
        *,
        doc_ids: list[str] | None = None,
        limit: int = 20,
    ) -> list[GrepMatch]:
        """Bounded regex search over tenant/ACL-authorized documents only.

        Uses literal fallback / bounded scan budget (1 MiB) to mitigate ReDoS
        even in zero-dependency local mode; production uses google-re2.
        """
        import asyncio

        from meowrag.retrieval.explorer import validate_safe_regex

        validate_safe_regex(pattern)
        compiled = re.compile(pattern, re.IGNORECASE)
        safe_limit = max(1, min(int(limit), 100))
        max_scan_bytes = 1_048_576  # 1 MiB scan budget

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
                    if scanned_bytes > max_scan_bytes:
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
        """Hybrid BM25 + Dense Vector search with MANDATORY index-level Pre-Filtering."""
        from meowrag.retrieval.query_intelligence import FilterGroup, evaluate_filter_ast

        active_filter = metadata_filter if isinstance(metadata_filter, FilterGroup) else None

        # 1. Index-level Pre-Filtering (strictly BEFORE any scoring/ranking)
        authorized_chunks: list[Chunk] = []
        for (tenant_id, doc_id), chunk_list in self._chunks.items():
            if tenant_id != ctx.tenant_id:
                continue
            doc = self._docs.get((tenant_id, doc_id))
            if doc is None or not ctx.can_access_roles(doc.acl_roles):
                continue
            if category is not None and doc.category != category:
                continue
            for ch in chunk_list:
                if not ctx.can_access_roles(ch.acl_roles):
                    continue
                if active_filter is not None:
                    merged_meta = dict(ch.metadata)
                    merged_meta.setdefault("category", doc.category)
                    probe_ev = RetrievedEvidence(
                        chunk=ch.model_copy(update={"metadata": merged_meta}),
                        score=0.0,
                        source_engine="prefilter",
                    )
                    if not evaluate_filter_ast(probe_ev, active_filter):
                        continue
                authorized_chunks.append(ch)

        if not authorized_chunks:
            return []

        # 2. Standalone Okapi BM25 lexical ranking (IDF + dl/avgdl normalization + exact-code boost)
        from meowrag.retrieval.bm25 import OkapiBM25Index

        bm25 = OkapiBM25Index()
        bm25_hits = bm25.search(
            ctx,
            query,
            top_k=max(top_k * 3, 20),
            authorized_chunks=authorized_chunks,
        )
        lexical_scores: list[tuple[Chunk, float]] = [
            (ev.chunk, float(ev.chunk.metadata.get("raw_lexical_score", ev.score)))
            for ev in bm25_hits
        ]

        # 3. Dense Vector ranking
        dense_scores: list[tuple[Chunk, float]] = []
        if query_embedding is not None:
            for ch in authorized_chunks:
                if ch.embedding is not None:
                    sim = _cosine_similarity(query_embedding, ch.embedding)
                    if sim > 0:
                        dense_scores.append((ch, sim))
            dense_scores.sort(key=lambda pair: pair[1], reverse=True)

        # 4. RRF Fusion (k=60) + Recency Decay BEFORE Top-K cut
        rrf_scores: dict[str, float] = defaultdict(float)
        chunk_by_id: dict[str, Chunk] = {}
        raw_lex_map: dict[str, float] = {}
        raw_dense_map: dict[str, float] = {}
        for rank, (ch, lex_s) in enumerate(lexical_scores[: max(top_k * 3, 20)], start=1):
            rrf_scores[ch.chunk_id] += 1.0 / (self._rrf_k + rank)
            chunk_by_id[ch.chunk_id] = ch
            raw_lex_map[ch.chunk_id] = lex_s
        for rank, (ch, dense_s) in enumerate(dense_scores[: max(top_k * 3, 20)], start=1):
            rrf_scores[ch.chunk_id] += 1.0 / (self._rrf_k + rank)
            chunk_by_id[ch.chunk_id] = ch
            raw_dense_map[ch.chunk_id] = dense_s

        if not rrf_scores:
            return []

        now = datetime.now(UTC)
        max_rrf = max(rrf_scores.values()) or 1.0
        fused: list[RetrievedEvidence] = []
        for cid, raw_rrf in rrf_scores.items():
            ch = chunk_by_id[cid]
            age_days = max(0.0, (now - ch.updated_at).total_seconds() / 86400.0)
            recency_factor = 0.85 + 0.15 * math.exp(-math.log(2) * age_days / self._recency_half_life_days)
            normalized_score = (raw_rrf / max_rrf) * recency_factor
            meta = dict(ch.metadata)
            if cid in raw_dense_map:
                meta["raw_dense_cosine"] = round(raw_dense_map[cid], 6)
            if cid in raw_lex_map:
                meta["raw_lexical_score"] = round(raw_lex_map[cid], 6)
            fused.append(
                RetrievedEvidence(
                    chunk=ch.model_copy(update={"metadata": meta}),
                    score=round(normalized_score, 6),
                    source_engine="hybrid_rrf",
                )
            )

        fused.sort(key=lambda e: e.score, reverse=True)
        return fused[:top_k]


class InMemoryBlobSpillStore:
    """TTL-aware in-memory spill store for >30KB tool outputs."""

    def __init__(self) -> None:
        self._items: dict[str, tuple[str, float]] = {}

    async def put_spill(self, key: str, content: str, *, ttl_seconds: int = 604800) -> str:
        uri = f"spill://memory/{key}"
        self._items[uri] = (content, time.monotonic() + ttl_seconds)
        return uri

    async def get_spill(self, spill_uri: str) -> str | None:
        entry = self._items.get(spill_uri)
        if entry is None:
            return None
        content, expires_at = entry
        if time.monotonic() > expires_at:
            del self._items[spill_uri]
            return None
        return content


class InMemoryEventStore:
    """Monotonic per-run event store backing SSE Last-Event-ID replay."""

    def __init__(self) -> None:
        self._events: dict[str, list[RunEvent]] = defaultdict(list)

    async def append(self, run_id: str, event_type: str, payload: dict[str, Any]) -> RunEvent:
        seq = len(self._events[run_id]) + 1
        event = RunEvent(seq=seq, run_id=run_id, event_type=event_type, payload=payload)
        self._events[run_id].append(event)
        return event

    async def replay_since(self, run_id: str, last_seq: int = 0) -> list[RunEvent]:
        return [e for e in self._events.get(run_id, []) if e.seq > last_seq]
