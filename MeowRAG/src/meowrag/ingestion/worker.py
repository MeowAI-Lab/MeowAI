"""Tenant-Isolated Fair Task Queue, Lease Fencing, Incremental CDC & DLQ Worker.

Prevents:
- Noisy-neighbor tenant starvation (Weighted Fair Round-Robin `TenantIsolatedTaskQueue`).
- Split-brain double writes during GC pauses (monotonic fencing lease token).
- Unnecessary re-embedding (SHA-256 `content_hash` incremental skip).
- Lost jobs on crash (explicit ack / retry / Dead Letter Queue).
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from meowrag.domain.context import RequestContext
from meowrag.domain.models import ContentStatus, Document, TaintLevel, compute_sha256
from meowrag.domain.protocols import (
    DocumentParserProtocol,
    DocumentStore,
    EmbeddingProvider,
    VectorIndex,
)
from meowrag.ingestion.chunking import chunk_markdown_document
from meowrag.ingestion.embedding_guard import validate_finite_vectors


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
    ) -> None:
        self._queue = queue
        self._parser = parser
        self._embedding = embedding
        self._doc_store = doc_store
        self._vector_index = vector_index
        # Track highest applied fencing token per (tenant_id, doc_id) to block stale split-brain writes (bounded LRU)
        self._applied_fencing: OrderedDict[tuple[str, str], int] = OrderedDict()
        self._max_applied_fencing = 50_000
        # B-03: Bounded LRU chunk-level embedding cache keyed by (tenant_id, model_id, sha256(index_text))
        self._max_cached_chunk_embeddings = max(128, int(max_cached_chunk_embeddings))
        self._chunk_embedding_cache: OrderedDict[tuple[str, str, str], list[float]] = OrderedDict()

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

    async def process_job(self, job_id: str) -> dict[str, Any] | None:
        """Process one specific job_id directly (isolated from other tenants' queued work)."""
        job = self._queue.lease_job(job_id)
        if job is None:
            return None
        return await self._process_leased_job(job)

    async def _process_leased_job(self, job: IngestionJob) -> dict[str, Any]:
        doc_key = (job.tenant_id, job.doc_id)
        try:
            text, parse_meta = await self._parser.parse_bytes(
                job.raw_bytes,
                filename=job.filename,
                strip_metadata=True,
            )
            if not text.strip():
                raise ValueError(f"Parsed document {job.doc_id!r} produced empty text.")

            content_hash = compute_sha256(text)
            ctx = RequestContext(
                tenant_id=job.tenant_id,
                user_id="system_ingestion_worker",
                acl_roles=job.acl_roles | {"public"},
            )

            # A-15: Skip ONLY when content AND title/category/acl_roles are ALL unchanged!
            existing = await self._doc_store.get_document(ctx, job.doc_id)
            if (
                existing is not None
                and existing.content_hash == content_hash
                and existing.title == job.title
                and existing.category == job.category
                and existing.acl_roles == job.acl_roles
            ):
                self._queue.ack(job.job_id)
                return {
                    "job_id": job.job_id,
                    "doc_id": job.doc_id,
                    "action": "skipped_unchanged",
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
                taint_level=job.taint_level,
                metadata={"parse_meta": parse_meta},
            )
            chunks = chunk_markdown_document(doc)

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
                "chunks": len(embedded_chunks),
                "reused_chunk_embeddings": reused_count,
                "embedded_chunks": newly_embedded_count,
            }
        except Exception as exc:
            outcome = self._queue.nack(job.job_id, f"{type(exc).__name__}: {exc}")
            return {
                "job_id": job.job_id,
                "doc_id": job.doc_id,
                "action": outcome,
                "error": str(exc),
            }
