"""Stage 3D: Blue-Green Full Corpus Reindexing & Embedding Model Migration Tool.

Whenever an enterprise upgrades its Embedding model (switching vector coordinate spaces) or
changes chunking strategy, online queries MUST keep reading the old index while a fresh
target index is built, verified with a new 8-probe `VectorSpaceFingerprint`, and atomically
swapped in.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document
from meowrag.domain.protocols import DocumentStore, EmbeddingProvider, VectorIndex
from meowrag.ingestion.chunking import chunk_markdown_document
from meowrag.ingestion.embedding_guard import (
    VectorSpaceProvenanceGate,
    validate_embedding_provider,
    validate_finite_vectors,
)
from meowrag.ingestion.hierarchical_chunker import chunk_parent_child, chunk_sentence_window
from meowrag.ingestion.semantic_chunker import SemanticChunker


@dataclass(frozen=True, slots=True)
class ReindexReport:
    tenant_id: str
    embedding_model_id: str
    embedding_dimension: int
    chunk_strategy: str
    dry_run: bool
    docs_total: int
    docs_reindexed: int
    docs_skipped: int
    docs_failed: int
    chunks_written: int
    elapsed_seconds: float
    provenance_updated: bool
    failed_doc_ids: tuple[str, ...] = field(default_factory=tuple)


async def _chunk_for_strategy(
    doc: Document,
    *,
    strategy: Literal["recursive", "parent_child", "sentence_window", "semantic"],
    embedding: EmbeddingProvider,
    max_tokens: int | None = None,
    overlap_tokens: int = 0,
) -> list[Chunk]:
    if strategy == "parent_child":
        parent_toks = max(256, max_tokens or 768)
        return chunk_parent_child(
            doc,
            parent_max_tokens=parent_toks,
            child_max_tokens=max(64, min(160, parent_toks // 3)),
            child_overlap_tokens=overlap_tokens or 24,
        )
    if strategy == "sentence_window":
        return chunk_sentence_window(doc, window_sentences=2)
    if strategy == "semantic":
        return await SemanticChunker(embedding, max_tokens=max_tokens or 512).chunk_document(doc)
    return chunk_markdown_document(doc, max_tokens=max_tokens, overlap_tokens=overlap_tokens)


async def reindex_corpus(
    *,
    ctx: RequestContext,
    source_doc_store: DocumentStore,
    target_doc_store: DocumentStore,
    target_vector_index: VectorIndex,
    new_embedding: EmbeddingProvider,
    chunk_strategy: Literal["recursive", "parent_child", "sentence_window", "semantic"] = "recursive",
    chunk_max_tokens: int | None = None,
    chunk_overlap_tokens: int = 0,
    batch_size: int = 16,
    skip_doc_ids: Sequence[str] = (),
    dry_run: bool = False,
) -> ReindexReport:
    """Stream documents from `source_doc_store` into a fresh target index under `new_embedding`."""
    started = time.monotonic()
    await validate_embedding_provider(new_embedding)

    docs = await source_doc_store.list_documents(ctx)
    skip_set = set(skip_doc_ids)
    docs_reindexed = 0
    docs_skipped = 0
    docs_failed = 0
    chunks_written = 0
    failed_ids: list[str] = []

    step = max(1, int(batch_size))
    for offset in range(0, len(docs), step):
        batch = docs[offset : offset + step]
        for doc in batch:
            if doc.doc_id in skip_set:
                docs_skipped += 1
                continue
            try:
                chunks = await _chunk_for_strategy(
                    doc,
                    strategy=chunk_strategy,
                    embedding=new_embedding,
                    max_tokens=chunk_max_tokens,
                    overlap_tokens=chunk_overlap_tokens,
                )
                if not dry_run:
                    if chunks:
                        texts = [c.index_text or c.content for c in chunks]
                        vecs = await new_embedding.embed(texts, role="document")
                        await validate_finite_vectors(vecs, expected_dim=new_embedding.dimension)
                        embedded = [
                            c.model_copy(update={"embedding": v})
                            for c, v in zip(chunks, vecs, strict=True)
                        ]
                    else:
                        embedded = []
                    await target_doc_store.upsert_document(doc, embedded)
                    if id(target_vector_index) != id(target_doc_store):
                        await target_vector_index.upsert_chunks(embedded)
                docs_reindexed += 1
                chunks_written += len(chunks)
            except Exception:
                docs_failed += 1
                failed_ids.append(doc.doc_id)

    provenance_updated = False
    if not dry_run and docs_failed == 0:
        set_kv = getattr(target_doc_store, "set_meta_kv", None)
        if callable(set_kv):
            gate = VectorSpaceProvenanceGate()
            fp = await gate.capture_fingerprint(new_embedding)
            res = set_kv("vector_space_provenance_v1", fp.to_json())
            if hasattr(res, "__await__"):
                await res
            provenance_updated = True

    return ReindexReport(
        tenant_id=ctx.tenant_id,
        embedding_model_id=new_embedding.model_id,
        embedding_dimension=new_embedding.dimension,
        chunk_strategy=chunk_strategy,
        dry_run=dry_run,
        docs_total=len(docs),
        docs_reindexed=docs_reindexed,
        docs_skipped=docs_skipped,
        docs_failed=docs_failed,
        chunks_written=chunks_written,
        elapsed_seconds=round(time.monotonic() - started, 4),
        provenance_updated=provenance_updated,
        failed_doc_ids=tuple(failed_ids),
    )
