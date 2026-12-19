"""Core & Optional Plugin Protocols (Anti-Lock-in Contracts).

All production adapters (PostgreSQL/Redis/MinIO/LiteLLM/Docling/GraphRAG/Wiki/SQL)
and zero-Docker local substitutes implement these exact Protocols and are verified
by shared suites under tests/conformance/.
"""

from __future__ import annotations

from typing import Any, Literal, Protocol, runtime_checkable

from meowrag.domain.context import RequestContext
from meowrag.domain.models import (
    Chunk,
    Document,
    GrepMatch,
    LLMRequest,
    LLMResponse,
    OutlineItem,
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
    ) -> list[RetrievedEvidence]: ...


@runtime_checkable
class BlobSpillStore(Protocol):
    """TTL object storage for raw docs and >30KB tool output spill artifacts."""

    async def put_spill(self, key: str, content: str, *, ttl_seconds: int = 604800) -> str: ...

    async def get_spill(self, spill_uri: str) -> str | None: ...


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
class StructuredSQLTrackProtocol(Protocol):
    """Optional Module 4 (Track 0): Read-only deterministic SQL guard & executor."""

    async def validate_sql(self, sql: str) -> None: ...

    async def execute_readonly(
        self,
        ctx: RequestContext,
        sql: str,
        params: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]: ...
