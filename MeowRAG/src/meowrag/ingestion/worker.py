"""Tenant-Isolated Fair Task Queue, Lease Fencing, Incremental CDC & DLQ Worker.

Prevents:
- Noisy-neighbor tenant starvation (Weighted Fair Round-Robin `TenantIsolatedTaskQueue`).
- Split-brain double writes during GC pauses (monotonic fencing lease token).
- Unnecessary re-embedding (SHA-256 `content_hash` incremental skip).
- Lost jobs on crash (explicit ack / retry / Dead Letter Queue).
"""

from __future__ import annotations

import contextlib
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal
from uuid import uuid4

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, ContentStatus, Document, TaintLevel, compute_sha256
from meowrag.domain.protocols import (
    DocumentParserProtocol,
    DocumentStore,
    EmbeddingProvider,
    GraphOrTreeRetrieverProtocol,
    MediaAssetStore,
    VectorIndex,
)
from meowrag.ingestion.chunking import chunk_markdown_document
from meowrag.ingestion.embedding_guard import validate_finite_vectors
from meowrag.ingestion.enricher import ChunkEnricherProtocol
from meowrag.ingestion.hierarchical_chunker import chunk_parent_child, chunk_sentence_window
from meowrag.ingestion.semantic_chunker import CoherenceSegmentMerger, SemanticChunker
from meowrag.security.injection import detect_prompt_injection, strip_invisible_controls

DLQAlertHook = Callable[["IngestionJob"], Awaitable[None] | None]


@dataclass(slots=True)
class IngestionJob:
    tenant_id: str
    doc_id: str
    title: str
    filename: str
    raw_bytes: bytes
    category: str = "general"
    acl_roles: frozenset[str] = field(default_factory=lambda: frozenset({"public"}))
    taint_level: TaintLevel = TaintLevel.TRUSTED
    job_id: str = field(default_factory=lambda: f"job_{uuid4().hex[:10]}")
    attempts: int = 0
    max_attempts: int = 3
    fencing_token: int = 0
    last_error: str | None = None
    raw_blob_uri: str | None = None


class TenantIsolatedTaskQueue:
    """Fair round-robin per-tenant ingestion queue with Lease fencing tokens & DLQ."""

    def __init__(self, *, max_dlq: int = 500) -> None:
        self._tenant_queues: dict[str, deque[IngestionJob]] = {}
        self._tenant_ring: deque[str] = deque()
        self._inflight: dict[str, IngestionJob] = {}
        self._dlq: deque[IngestionJob] = deque(maxlen=max(10, int(max_dlq)))
        self._fencing_counter = 0

    @property
    def dlq(self) -> list[IngestionJob]:
        return list(self._dlq)

    def pending_count(self) -> int:
        return sum(len(q) for q in self._tenant_queues.values())

    def enqueue(self, job: IngestionJob) -> str:
        q = self._tenant_queues.get(job.tenant_id)
        if q is None:
            q = deque()
            self._tenant_queues[job.tenant_id] = q
            self._tenant_ring.append(job.tenant_id)
        q.append(job)
        return job.job_id

    def lease_next(self) -> IngestionJob | None:
        """Pop one job using fair round-robin across tenants and issue a monotonic fencing token."""
        checked = 0
        total_tenants = len(self._tenant_ring)
        while checked < total_tenants:
            tenant_id = self._tenant_ring.popleft()
            q = self._tenant_queues[tenant_id]
            if q:
                job = q.popleft()
                if q:
                    self._tenant_ring.append(tenant_id)
                else:
                    del self._tenant_queues[tenant_id]
                self._fencing_counter += 1
                job.fencing_token = self._fencing_counter
                job.attempts += 1
                self._inflight[job.job_id] = job
                return job
            del self._tenant_queues[tenant_id]
            checked += 1
        return None

    def lease_job(self, job_id: str) -> IngestionJob | None:
        """Pop a specific queued job by ID (prevents upload endpoint from consuming another tenant's job)."""
        for tenant_id in list(self._tenant_ring):
            q = self._tenant_queues.get(tenant_id)
            if not q:
                continue
            for idx, candidate in enumerate(q):
                if candidate.job_id == job_id:
                    del q[idx]
                    if not q:
                        del self._tenant_queues[tenant_id]
                        self._tenant_ring.remove(tenant_id)
                    self._fencing_counter += 1
                    candidate.fencing_token = self._fencing_counter
                    candidate.attempts += 1
                    self._inflight[candidate.job_id] = candidate
                    return candidate
        return None

    def ack(self, job_id: str) -> None:
        self._inflight.pop(job_id, None)

    def nack(self, job_id: str, error: str) -> str:
        """Re-queue with retry budget or route to bounded Dead Letter Queue (DLQ) without retaining raw_bytes."""
        job = self._inflight.pop(job_id, None)
        if job is None:
            return "missing"
        job.last_error = error
        if job.attempts >= job.max_attempts:
            job.raw_bytes = b""
            self._dlq.append(job)
            return "dlq"
        self.enqueue(job)
        return "requeued"

    def pop_dlq_job(self, job_id: str) -> IngestionJob | None:
        """Remove and return a specific failed job from DLQ for controlled replay."""
        for idx, job in enumerate(self._dlq):
            if job.job_id == job_id:
                del self._dlq[idx]
                return job
        return None


class IngestionWorker:
    """Async incremental ingestion worker with lease fencing & embed_before_replace."""

    def __init__(
        self,
        *,
        queue: TenantIsolatedTaskQueue,
        parser: DocumentParserProtocol,
        embedding: EmbeddingProvider,
        doc_store: DocumentStore,
        vector_index: VectorIndex,
        max_cached_chunk_embeddings: int = 50_000,
        chunk_strategy: Literal["recursive", "parent_child", "sentence_window", "semantic"] = "recursive",
        chunk_max_tokens: int | None = None,
        chunk_overlap_tokens: int = 0,
        split_on_page_boundary: bool = True,
        enricher: ChunkEnricherProtocol | None = None,
        segment_merger: CoherenceSegmentMerger | None = None,
        aux_indexers: Sequence[GraphOrTreeRetrieverProtocol] | None = None,
        dlq_blob_store: MediaAssetStore | None = None,
        on_dlq_alert: DLQAlertHook | None = None,
    ) -> None:
        self._queue = queue
        self._parser = parser
        self._embedding = embedding
        self._doc_store = doc_store
        self._vector_index = vector_index
        self._chunk_strategy = chunk_strategy
        self._chunk_max_tokens = chunk_max_tokens
        self._chunk_overlap_tokens = max(0, int(chunk_overlap_tokens))
        self._split_on_page_boundary = split_on_page_boundary
        self._enricher = enricher
        self._segment_merger = segment_merger
        self._aux_indexers: list[GraphOrTreeRetrieverProtocol] = list(aux_indexers or ())
        self._dlq_blob_store = dlq_blob_store
        self._on_dlq_alert = on_dlq_alert
        # Track highest applied fencing token per (tenant_id, doc_id) to block stale split-brain writes (bounded LRU)
        self._applied_fencing: OrderedDict[tuple[str, str], int] = OrderedDict()
        self._max_applied_fencing = 50_000
        # B-03: Bounded LRU chunk-level embedding cache keyed by (tenant_id, model_id, sha256(index_text))
        self._max_cached_chunk_embeddings = max(128, int(max_cached_chunk_embeddings))
        self._chunk_embedding_cache: OrderedDict[tuple[str, str, str], list[float]] = OrderedDict()

    async def _build_chunks(self, doc: Document) -> list[Chunk]:
        if self._chunk_strategy == "parent_child":
            parent_toks = max(256, self._chunk_max_tokens or 768)
            child_toks = max(64, min(160, parent_toks // 3))
            chunks = chunk_parent_child(
                doc,
                parent_max_tokens=parent_toks,
                child_max_tokens=child_toks,
                child_overlap_tokens=self._chunk_overlap_tokens or 24,
                split_on_page_boundary=self._split_on_page_boundary,
            )
        elif self._chunk_strategy == "sentence_window":
            chunks = chunk_sentence_window(doc, window_sentences=2)
        elif self._chunk_strategy == "semantic":
            sem = SemanticChunker(
                self._embedding,
                max_tokens=self._chunk_max_tokens or 512,
            )
            chunks = await sem.chunk_document(doc)
        else:
            chunks = chunk_markdown_document(
                doc,
                max_tokens=self._chunk_max_tokens,
                overlap_tokens=self._chunk_overlap_tokens,
                split_on_page_boundary=self._split_on_page_boundary,
            )

        if self._segment_merger is not None and chunks:
            chunks = await self._segment_merger.merge_chunks(chunks)
        if self._enricher is not None and chunks:
            chunks = await self._enricher.enrich(doc, chunks)
        return chunks

    def _cache_get_vector(self, cache_key: tuple[str, str, str]) -> list[float] | None:
        vec = self._chunk_embedding_cache.get(cache_key)
        if vec is None or len(vec) != self._embedding.dimension:
            return None
        self._chunk_embedding_cache.move_to_end(cache_key)
        return list(vec)

    def _cache_put_vector(self, cache_key: tuple[str, str, str], vec: list[float]) -> None:
        self._chunk_embedding_cache[cache_key] = list(vec)
        self._chunk_embedding_cache.move_to_end(cache_key)
        while len(self._chunk_embedding_cache) > self._max_cached_chunk_embeddings:
            self._chunk_embedding_cache.popitem(last=False)

    async def process_one(self) -> dict[str, Any] | None:
        job = self._queue.lease_next()
        if job is None:
            return None
        return await self._process_leased_job(job)

    def list_dlq(self) -> list[dict[str, Any]]:
        """List DLQ jobs with safe metadata (never exposing raw_bytes)."""
        return [
            {
                "job_id": j.job_id,
                "tenant_id": j.tenant_id,
                "doc_id": j.doc_id,
                "title": j.title,
                "filename": j.filename,
                "attempts": j.attempts,
                "max_attempts": j.max_attempts,
                "last_error": j.last_error,
                "replayable": bool(j.raw_blob_uri),
                "raw_blob_uri": j.raw_blob_uri,
            }
            for j in self._queue.dlq
        ]

    async def replay_dlq_job(self, job_id: str) -> dict[str, Any] | None:
        """Restore a DLQ job's payload from `dlq_blob_store` and re-execute ingestion."""
        job = self._queue.pop_dlq_job(job_id)
        if job is None:
            return None
        if not job.raw_bytes:
            if not job.raw_blob_uri or self._dlq_blob_store is None:
                self._queue._dlq.append(job)
                raise ValueError(
                    f"DLQ job {job_id!r} cannot be replayed because no persisted raw_blob_uri is available."
                )
            asset_id = f"dlq_{job.job_id}.bin"
            restored = await self._dlq_blob_store.get_asset(job.tenant_id, asset_id)
            if restored is None:
                self._queue._dlq.append(job)
                raise ValueError(f"DLQ payload asset {asset_id!r} missing from dlq_blob_store.")
            job.raw_bytes = restored[0]
        job.attempts = 0
        job.last_error = None
        self._queue.enqueue(job)
        res = await self.process_job(job.job_id)
        if res and res.get("action") == "indexed" and self._dlq_blob_store is not None and job.raw_blob_uri:
            with contextlib.suppress(Exception):
                await self._dlq_blob_store.delete_asset(job.tenant_id, f"dlq_{job.job_id}.bin")
        return res

    async def process_job(self, job_id: str) -> dict[str, Any] | None:
        """Process one specific job_id directly (isolated from other tenants' queued work)."""
        job = self._queue.lease_job(job_id)
        if job is None:
            return None
        return await self._process_leased_job(job)

    async def _process_leased_job(self, job: IngestionJob) -> dict[str, Any]:
        doc_key = (job.tenant_id, job.doc_id)
        try:
            raw_text, parse_meta = await self._parser.parse_bytes(
                job.raw_bytes,
                filename=job.filename,
                strip_metadata=True,
            )
            text = strip_invisible_controls(raw_text)
            if not text.strip():
                raise ValueError(f"Parsed document {job.doc_id!r} produced empty text.")

            parse_meta = dict(parse_meta)
            parse_meta["invisible_controls_stripped"] = text != raw_text
            effective_taint = job.taint_level
            inj_hit = detect_prompt_injection(text)
            if inj_hit is not None:
                effective_taint = TaintLevel.UNTRUSTED
                parse_meta["indirect_injection_detected"] = True
                parse_meta["injection_match"] = inj_hit[:64]
            else:
                parse_meta.setdefault("indirect_injection_detected", False)

            content_hash = compute_sha256(text)
            ctx = RequestContext(
                tenant_id=job.tenant_id,
                user_id="system_ingestion_worker",
                acl_roles=job.acl_roles | {"public"},
            )

            # A-15: Skip ONLY when content AND title/category/acl_roles/taint_level are ALL unchanged!
            existing = await self._doc_store.get_document(ctx, job.doc_id)
            if (
                existing is not None
                and existing.content_hash == content_hash
                and existing.title == job.title
                and existing.category == job.category
                and existing.acl_roles == job.acl_roles
                and existing.taint_level == effective_taint
            ):
                self._queue.ack(job.job_id)
                return {
                    "job_id": job.job_id,
                    "doc_id": job.doc_id,
                    "action": "skipped_unchanged",
                    "taint_level": effective_taint.value,
                    "chunks": 0,
                }

            # Fencing check BEFORE write (blocks stale delayed worker)
            if job.fencing_token < self._applied_fencing.get(doc_key, 0):
                self._queue.ack(job.job_id)
                return {
                    "job_id": job.job_id,
                    "doc_id": job.doc_id,
                    "action": "dropped_stale_fence",
                    "chunks": 0,
                }

            status = ContentStatus(parse_meta.get("status", ContentStatus.READY.value))
            next_version = (existing.version + 1) if existing is not None else 1
            doc = Document(
                doc_id=job.doc_id,
                tenant_id=job.tenant_id,
                title=job.title,
                category=job.category,
                content=text,
                acl_roles=job.acl_roles,
                version=next_version,
                content_hash=content_hash,
                status=status,
                taint_level=effective_taint,
                metadata={"parse_meta": parse_meta},
            )
            chunks = await self._build_chunks(doc)

            # B-03 / B-04: Pre-warm persistent chunk embeddings from doc_store so restarts still skip unchanged chunks!
            if existing is not None:
                get_chunks_fn = getattr(self._doc_store, "get_document_chunks", None)
                if callable(get_chunks_fn):
                    prior_chunks_res = get_chunks_fn(ctx, job.doc_id)
                    prior_chunks = (
                        await prior_chunks_res
                        if hasattr(prior_chunks_res, "__await__")
                        else prior_chunks_res
                    )
                    for old_ch in prior_chunks or []:
                        old_vec = getattr(old_ch, "embedding", None)
                        if isinstance(old_vec, list) and len(old_vec) == self._embedding.dimension:
                            old_text = str(getattr(old_ch, "index_text", "") or getattr(old_ch, "content", ""))
                            if old_text:
                                old_key = (job.tenant_id, self._embedding.model_id, compute_sha256(old_text))
                                self._cache_put_vector(old_key, old_vec)

            # B-03 embed_before_replace + chunk-level incremental embedding reuse by sha256(index_text)
            vectors_by_idx: list[list[float] | None] = [None] * len(chunks)
            missing_indices: list[int] = []
            missing_texts: list[str] = []
            missing_keys: list[tuple[str, str, str]] = []
            pending_key_to_pos: dict[tuple[str, str, str], int] = {}
            reused_count = 0

            for idx, chunk in enumerate(chunks):
                embed_text = chunk.index_text or chunk.content
                c_key = (job.tenant_id, self._embedding.model_id, compute_sha256(embed_text))
                cached = self._cache_get_vector(c_key)
                if cached is not None:
                    vectors_by_idx[idx] = cached
                    reused_count += 1
                    continue
                if c_key not in pending_key_to_pos:
                    pending_key_to_pos[c_key] = len(missing_texts)
                    missing_texts.append(embed_text)
                    missing_keys.append(c_key)
                missing_indices.append(idx)

            newly_embedded_count = len(missing_texts)
            if missing_texts:
                fresh_vectors = await self._embedding.embed(missing_texts, role="document")
                await validate_finite_vectors(fresh_vectors, expected_dim=self._embedding.dimension)
                for c_key, vec in zip(missing_keys, fresh_vectors, strict=True):
                    self._cache_put_vector(c_key, vec)
                for idx in missing_indices:
                    embed_text = chunks[idx].index_text or chunks[idx].content
                    c_key = (job.tenant_id, self._embedding.model_id, compute_sha256(embed_text))
                    pos = pending_key_to_pos[c_key]
                    vectors_by_idx[idx] = list(fresh_vectors[pos])

            embedded_chunks = [
                c.model_copy(update={"embedding": vec})
                for c, vec in zip(chunks, vectors_by_idx, strict=True)
            ]

            await self._doc_store.upsert_document(doc, embedded_chunks)
            await self._vector_index.upsert_chunks(embedded_chunks)
            for aux in self._aux_indexers:
                try:
                    await aux.index_document(ctx, doc, embedded_chunks)
                except Exception:
                    continue
            self._applied_fencing[doc_key] = job.fencing_token
            self._applied_fencing.move_to_end(doc_key)
            while len(self._applied_fencing) > self._max_applied_fencing:
                self._applied_fencing.popitem(last=False)
            self._queue.ack(job.job_id)
            return {
                "job_id": job.job_id,
                "doc_id": job.doc_id,
                "action": "indexed",
                "version": next_version,
                "status": status.value,
                "taint_level": effective_taint.value,
                "chunks": len(embedded_chunks),
                "reused_chunk_embeddings": reused_count,
                "embedded_chunks": newly_embedded_count,
            }
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            # If this failure exhausts retry budget, spill raw_bytes to dlq_blob_store BEFORE nack clears memory
            will_dlq = job.attempts >= job.max_attempts
            if will_dlq and job.raw_bytes and self._dlq_blob_store is not None:
                try:
                    asset_uri, _ = await self._dlq_blob_store.put_asset(
                        job.tenant_id,
                        f"dlq_{job.job_id}.bin",
                        job.raw_bytes,
                        mime_type="application/octet-stream",
                        metadata={"doc_id": job.doc_id, "filename": job.filename},
                    )
                    job.raw_blob_uri = asset_uri
                except Exception:
                    pass
            outcome = self._queue.nack(job.job_id, err_msg)
            if outcome == "dlq" and self._on_dlq_alert is not None:
                try:
                    alert_res = self._on_dlq_alert(job)
                    if alert_res is not None:
                        await alert_res
                except Exception:
                    pass
            return {
                "job_id": job.job_id,
                "doc_id": job.doc_id,
                "action": outcome,
                "error": str(exc),
                "replayable": bool(job.raw_blob_uri),
            }
