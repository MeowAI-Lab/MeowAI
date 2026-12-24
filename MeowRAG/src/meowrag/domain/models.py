"""Core Pydantic v2 domain models (zero external framework imports)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ContentStatus(StrEnum):
    QUEUED = "QUEUED"
    PARSING = "PARSING"
    EMBEDDING = "EMBEDDING"
    READY = "READY"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class PermissionLevel(StrEnum):
    L0_PUBLIC = "L0_PUBLIC"
    L1_READONLY = "L1_READONLY"
    L2_APPROVAL = "L2_APPROVAL"
    L3_FORBIDDEN = "L3_FORBIDDEN"


class TaintLevel(StrEnum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


def compute_sha256(text: str) -> str:
    return sha256(text.encode("utf-8")).hexdigest()


class Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    doc_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    category: str = Field(default="general")
    content: str = Field(min_length=1)
    acl_roles: frozenset[str] = Field(default_factory=lambda: frozenset({"public"}))
    version: int = Field(default=1, ge=1)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    content_hash: str = Field(default="")
    status: ContentStatus = Field(default=ContentStatus.READY)
    taint_level: TaintLevel = Field(default=TaintLevel.TRUSTED)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        if not self.content_hash:
            self.content_hash = compute_sha256(self.content)


class Chunk(BaseModel):
    model_config = ConfigDict(extra="forbid")

    chunk_id: str = Field(min_length=1)
    doc_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    parent_chunk_id: str | None = Field(default=None)
    title: str = Field(default="")
    section_path: str = Field(default="")
    content: str = Field(min_length=1)
    index_text: str = Field(default="")
    start_line: int = Field(default=1, ge=1)
    end_line: int = Field(default=1, ge=1)
    page_no: int | None = Field(default=None, ge=1)
    acl_roles: frozenset[str] = Field(default_factory=lambda: frozenset({"public"}))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    content_hash: str = Field(default="")
    embedding: list[float] | None = Field(default=None)
    taint_level: TaintLevel = Field(default=TaintLevel.TRUSTED)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        if not self.content_hash:
            self.content_hash = compute_sha256(self.content)


class RetrievedEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    chunk: Chunk
    score: float
    source_engine: str = Field(default="hybrid")
    artifact_hash: str = Field(default="")

    def model_post_init(self, __context: Any) -> None:
        if not self.artifact_hash:
            raw = f"{self.chunk.tenant_id}:{self.chunk.doc_id}:{self.chunk.chunk_id}:{self.chunk.content_hash}"
            self.artifact_hash = compute_sha256(raw)[:16]


class ImageAssetRef(BaseModel):
    """Structured reference to an authorized image asset (rendered safely by UI; never raw LLM markdown URLs)."""

    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1)
    asset_uri: str = Field(min_length=1)
    image_url: str | None = Field(default=None)
    mime_type: str = Field(default="image/png")
    page_no: int | None = Field(default=None, ge=1)
    caption: str = Field(default="")
    tier: Literal["hot_curated", "long_tail"] = Field(default="long_tail")


class Citation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    doc_id: str = Field(min_length=1)
    chunk_id: str = Field(min_length=1)
    verbatim_quote: str = Field(min_length=2)
    page_no: int | None = Field(default=None, ge=1)
    line_range: str | None = Field(default=None)
    image_assets: list[ImageAssetRef] = Field(default_factory=list)


class ToolDefinition(BaseModel):
    """Static immutable tool descriptor (kept byte-stable for Prompt Cache)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1)
    input_schema: dict[str, Any]
    permission_level: PermissionLevel = Field(default=PermissionLevel.L1_READONLY)
    read_only: bool = Field(default=True)
    destructive: bool = Field(default=False)
    idempotent: bool = Field(default=True)


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    content: str
    is_error: bool = Field(default=False)
    truncated: bool = Field(default=False)
    spill_uri: str | None = Field(default=None)
    next_cursor: str | None = Field(default=None)
    taint_level: TaintLevel = Field(default=TaintLevel.TRUSTED)
    evidence_items: list[RetrievedEvidence] = Field(default_factory=list)


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["system", "user", "assistant", "tool"]
    content: str = Field(default="")
    tool_calls: list[ToolCall] = Field(default_factory=list)
    tool_call_id: str | None = Field(default=None)
    tool_name: str | None = Field(default=None)
    # Preserved verbatim across turns / provider compatibility layer (Ch 2/9)
    thinking_blocks: list[dict[str, Any]] = Field(default_factory=list)
    compaction_checkpoint: bool = Field(default=False)
    pinned: bool = Field(default=False)
    metadata: dict[str, Any] = Field(default_factory=dict)


class TokenUsage(BaseModel):
    """Unified token usage accounting.

    CRITICAL BILLING INVARIANT (Ch 17/22):
    `output_tokens` ALREADY includes `reasoning_tokens`. NEVER add them together!
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cache_read_input_tokens: int = Field(default=0, ge=0)
    cache_creation_input_tokens: int = Field(default=0, ge=0)
    reasoning_tokens: int = Field(default=0, ge=0)

    @property
    def total_context_tokens(self) -> int:
        """True occupied context window size (MUST include cache_read_input_tokens)."""
        return self.input_tokens + self.cache_read_input_tokens

    @property
    def billable_output_tokens(self) -> int:
        """Output tokens for billing (reasoning_tokens is already inside output_tokens)."""
        return self.output_tokens


class LLMRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_id: str = Field(min_length=1)
    messages: list[Message]
    # Static full tools array (byte-stable across turns for Prompt Cache)
    tools: list[ToolDefinition] = Field(default_factory=list)
    # Narrow active tool subset via allowed_tools without mutating `tools`
    allowed_tools: list[str] | None = Field(default=None)
    tool_choice: Literal["auto", "none", "required"] = Field(default="auto")
    max_output_tokens: int = Field(default=1024, ge=1)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    prompt_cache_key: str | None = Field(default=None)
    effort: Literal["low", "medium", "high"] | None = Field(default=None)


class LLMResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(default="")
    tool_calls: list[ToolCall] = Field(default_factory=list)
    stop_reason: str = Field(default="end_turn")
    status: Literal["completed", "incomplete", "refusal", "error"] = Field(default="completed")
    usage: TokenUsage = Field(default_factory=TokenUsage)
    model_id: str = Field(default="")
    thinking_blocks: list[dict[str, Any]] = Field(default_factory=list)
    citations: list[Citation] = Field(default_factory=list)

    @property
    def has_tool_use(self) -> bool:
        """Primary loop-continuation predicate (NEVER rely solely on stop_reason == 'tool_use')."""
        return len(self.tool_calls) > 0


class OutlineItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: int = Field(ge=1, le=6)
    heading: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)


class ParsedPage(BaseModel):
    """Single streamed page yielded by `StreamingDocumentParserProtocol.iter_parse_pages`."""

    model_config = ConfigDict(extra="forbid")

    page_no: int = Field(ge=1)
    text: str = Field(default="")
    route: str = Field(default="digital")
    failed: bool = Field(default=False)
    image_area_ratio: float = Field(default=0.0, ge=0.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class GrepMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    doc_id: str
    title: str
    line_no: int = Field(ge=1)
    line_text: str


class RunEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seq: int = Field(ge=1)
    run_id: str
    event_type: str
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class QueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=1, max_length=8000)
    mode: Literal["auto", "fast", "deep"] = Field(default="auto")
    top_k: int = Field(default=6, ge=1, le=20)
    category_filter: str | None = Field(default=None)
    metadata_filter: dict[str, Any] | None = Field(default=None)

    @field_validator("metadata_filter")
    @classmethod
    def _validate_metadata_filter(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        from meowrag.retrieval.query_intelligence import FilterGroup, _validate_filter_bounds

        parsed = FilterGroup.model_validate(value)
        _validate_filter_bounds(parsed)
        return value


class QueryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    answer: str
    citations: list[Citation] = Field(default_factory=list)
    refused: bool = Field(default=False)
    refusal_reason: str | None = Field(default=None)
    route: str = Field(default="agentic_rag")
    turns_used: int = Field(default=0, ge=0)
    cost_usd_exact: str = Field(default="0")
    evidence_count: int = Field(default=0, ge=0)
    events: list[RunEvent] = Field(default_factory=list)
    retrieval_ledger: dict[str, Any] = Field(default_factory=dict)
