"""Core & Optional Plugin Protocols (Anti-Lock-in Contracts).

All production adapters (PostgreSQL/Redis/MinIO/LiteLLM/Docling/GraphRAG/Wiki/SQL)
and zero-Docker local substitutes implement these exact Protocols and are verified
by shared suites under tests/conformance/.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, Literal, Protocol, runtime_checkable

from meowrag.domain.context import RequestContext
from meowrag.domain.models import (
    Chunk,
    Document,
    GrepMatch,
    LLMRequest,
    LLMResponse,
    OutlineItem,
    ParsedPage,
    RetrievedEvidence,
    RunEvent,
)

# ---------------------------------------------------------------------------
# Core Service Protocols
# ---------------------------------------------------------------------------


@runtime_checkable
class ModelProvider(Protocol):
    """Unified async LLM provider (SDK implementations MUST enforce max_retries=0)."""

    model_id: str

    async def generate(self, request: LLMRequest) -> LLMResponse: ...


@runtime_checkable
class EmbeddingProvider(Protocol):
    """Asymmetric embedding provider enforcing explicit document vs query roles."""

    model_id: str
    dimension: int

    async def embed(
        self,
        texts: list[str],
        *,
        role: Literal["document", "query"],
    ) -> list[list[float]]: ...


@runtime_checkable
class RerankerProvider(Protocol):
    """Cross-encoder or rule reranker slot."""

    model_id: str

    async def rerank(
        self,
        query: str,
        items: list[RetrievedEvidence],
        *,
        top_k: int,
    ) -> list[RetrievedEvidence]: ...


@runtime_checkable
class DocumentStore(Protocol):
    """Authoritative document store with mandatory RequestContext Pre-Filtering."""

    async def upsert_document(self, doc: Document, chunks: list[Chunk]) -> None: ...

    async def delete_document(self, ctx: RequestContext, doc_id: str) -> bool: ...

    async def get_document(self, ctx: RequestContext, doc_id: str) -> Document | None: ...

    async def list_documents(
        self,
        ctx: RequestContext,
        *,
        category: str | None = None,
        prefix: str | None = None,
    ) -> list[Document]: ...

    async def get_outline(self, ctx: RequestContext, doc_id: str) -> list[OutlineItem]: ...

    async def read_section(
        self,
        ctx: RequestContext,
        doc_id: str,
        *,
        start_line: int = 1,
        end_line: int | None = None,
        max_bytes: int = 30720,
    ) -> tuple[str, str | None]:
        """Return (numbered_text, next_cursor) bounded at UTF-8 line boundaries."""
        ...

    async def grep_documents(
        self,
        ctx: RequestContext,
        pattern: str,
        *,
        doc_ids: list[str] | None = None,
        limit: int = 20,
    ) -> list[GrepMatch]: ...


@runtime_checkable
class VectorIndex(Protocol):
    """Hybrid search index enforcing index-level tenant/ACL Pre-Filtering."""

    async def upsert_chunks(self, chunks: list[Chunk]) -> None: ...

    async def delete_document_chunks(self, ctx: RequestContext, doc_id: str) -> int: ...

    async def search_hybrid(
        self,
        ctx: RequestContext,
        query: str,
        query_embedding: list[float] | None,
        *,
        top_k: int = 10,
        category: str | None = None,
        metadata_filter: Any | None = None,
    ) -> list[RetrievedEvidence]: ...


@runtime_checkable
class BlobSpillStore(Protocol):
    """TTL object storage for raw docs and >30KB tool output spill artifacts."""

    async def put_spill(self, key: str, content: str, *, ttl_seconds: int = 604800) -> str: ...

    async def get_spill(self, spill_uri: str) -> str | None: ...


@runtime_checkable
class MediaAssetStore(Protocol):
    """Tenant-scoped binary media/image asset store (local disk substitute or MinIO/S3)."""

    async def put_asset(
        self,
        tenant_id: str,
        asset_id: str,
        data: bytes,
        *,
        mime_type: str = "image/png",
        metadata: dict[str, Any] | None = None,
    ) -> tuple[str, str | None]:
        """Store binary bytes and return `(asset_uri, optional_signed_or_public_image_url)`."""
        ...

    async def get_asset(self, tenant_id: str, asset_id: str) -> tuple[bytes, str] | None:
        """Return `(raw_bytes, mime_type)` if present under `tenant_id`, else None."""
        ...

    async def delete_asset(self, tenant_id: str, asset_id: str) -> bool: ...


@runtime_checkable
class MultimodalEmbeddingProvider(Protocol):
    """Optional Route-2 cross-modal embedding slot (CLIP / SigLIP / GME) for text-to-image & image-to-image."""

    model_id: str
    dimension: int

    async def embed_text(self, texts: list[str]) -> list[list[float]]: ...

    async def embed_image(self, images: list[bytes]) -> list[list[float]]: ...


@runtime_checkable
class EventStore(Protocol):
    """Monotonic run event log backing SSE Last-Event-ID replay."""

    async def append(self, run_id: str, event_type: str, payload: dict[str, Any]) -> RunEvent: ...

    async def replay_since(self, run_id: str, last_seq: int = 0) -> list[RunEvent]: ...


# ---------------------------------------------------------------------------
# 4 Optional Enhancement Module Protocols (Phase 0 Skeletons -> Phase 1-5 Impls)
# ---------------------------------------------------------------------------


@runtime_checkable
class WikiCompilerProtocol(Protocol):
    """Optional Module 1 (Track A): Knowledge-as-Code LLM Wiki compiler & linter."""

    async def compile_document(self, ctx: RequestContext, doc: Document) -> dict[str, Any]: ...

    async def lint(self, ctx: RequestContext) -> dict[str, Any]: ...

    async def build_docmap(self, ctx: RequestContext) -> dict[str, Any]: ...


@runtime_checkable
class GraphOrTreeRetrieverProtocol(Protocol):
    """Optional Module 2: GraphRAG / LightRAG / PageIndex auxiliary recall engine."""

    engine_name: str

    async def index_document(self, ctx: RequestContext, doc: Document, chunks: list[Chunk]) -> None: ...

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
    ) -> list[RetrievedEvidence]: ...


@runtime_checkable
class DocumentParserProtocol(Protocol):
    """Optional Module 3: Heavy PDF/table/OCR parser (PyMuPDF probe + Docling/MinerU)."""

    parser_name: str

    async def parse_bytes(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        strip_metadata: bool = True,
    ) -> tuple[str, dict[str, Any]]: ...


@runtime_checkable
class StreamingDocumentParserProtocol(Protocol):
    """OOM-safe streaming page parser yielding one `ParsedPage` at a time and freeing page memory."""

    parser_name: str

    def iter_parse_pages(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        strip_metadata: bool = True,
    ) -> AsyncIterator[ParsedPage]: ...


@runtime_checkable
class StructuredSQLTrackProtocol(Protocol):
    """Optional Module 4 (Track 0): Read-only deterministic SQL guard & executor."""

    async def validate_sql(self, sql: str) -> None: ...

    async def execute_readonly(
        self,
        ctx: RequestContext,
        sql: str,
        params: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]: ...


@runtime_checkable
class OntologyClientProtocol(Protocol):
    """Loose-coupled client contract for standalone MeowOntology (:8050)."""

    engine_name: str

    async def index_document(self, ctx: RequestContext, doc: Document, chunks: list[Chunk]) -> None: ...

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
    ) -> list[RetrievedEvidence]: ...

    async def fetch_schema_hints(self, ctx: RequestContext) -> dict[str, Any]: ...

    async def validate_action(
        self,
        ctx: RequestContext,
        *,
        action_name: str,
        target_object_id: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...
