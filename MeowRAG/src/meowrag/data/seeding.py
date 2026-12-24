"""Generic document ingestion/seeding helper for MeowRAG (zero bundled domain corpus)."""

from __future__ import annotations

from collections.abc import Sequence

from meowrag.domain.models import Document
from meowrag.domain.protocols import DocumentStore, EmbeddingProvider, VectorIndex
from meowrag.ingestion.chunking import chunk_markdown_document, validate_embedding_provider

DEFAULT_TENANT_ID = "tenant_default"


async def seed_documents(
    *,
    doc_store: DocumentStore,
    vector_index: VectorIndex,
    embedding: EmbeddingProvider,
    documents: Sequence[Document],
) -> int:
    """Validate embedding provider, then chunk, embed, and index injected enterprise documents."""
    await validate_embedding_provider(embedding)
    total_chunks = 0
    for doc in documents:
        chunks = chunk_markdown_document(doc)
        vectors = await embedding.embed([c.index_text or c.content for c in chunks], role="document")
        embedded_chunks = [
            c.model_copy(update={"embedding": vec})
            for c, vec in zip(chunks, vectors, strict=True)
        ]
        await doc_store.upsert_document(doc, embedded_chunks)
        await vector_index.upsert_chunks(embedded_chunks)
        total_chunks += len(embedded_chunks)
    return total_chunks
