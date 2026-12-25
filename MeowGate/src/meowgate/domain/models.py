"""Zero-framework Pydantic v2 domain models for MeowGate System-1 services and sidecars."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ProviderName(StrEnum):
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"
    LOCAL = "local"
    DECISIONS = "decisions"
    SCRIPTED = "scripted"


class ServiceTier(StrEnum):
    BATCH = "batch"        # ~50% off, 24h async SLA
    FLEX = "flex"          # ~50% off, variable sync latency
    STANDARD = "standard"  # 1x baseline interactive
    PRIORITY = "priority"  # premium low-latency SLA


class ModelSlot(StrEnum):
    LLM_FAST = "llm_fast"
    LLM_STRONG = "llm_strong"
    SYSTEM1_DECISION = "system1_decision"
    EMBEDDING = "embedding"
    RERANK = "rerank"
    VLM = "vlm"


class StopReason(StrEnum):
    COMPLETED = "completed"
    LENGTH = "length"
    REFUSAL = "refusal"
    TOOL_USE = "tool_use"
    CONTENT_FILTER = "content_filter"
    ERROR = "error"


class RouteTarget(StrEnum):
    DIRECT_ANSWER = "direct_answer"  # Handled inside MeowGate (0 loop!)
    MEOWWIKI = "meowwiki"            # Standalone curated Enterprise LLM Wiki (:8020)
    MEOWRAG = "meowrag"              # Single-shot / Agentic hybrid RAG retrieval (:8000)
    MEOWFLOW = "meowflow"            # Deterministic stateful workflow + HITL (:8010)
    MEOWHARNESS = "meowharness"      # Open-ended autonomous debugging/coding loop (:8090)
    HUMAN_REVIEW = "human_review"    # Low-confidence / high-risk / compliance block


class RiskTier(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FailMode(StrEnum):
    CLOSED = "closed"  # Security / compliance / write-approval gates
    OPEN = "open"      # Recall / denoise helper judges


class DecisionQuestionType(StrEnum):
    NOUL = "noul"      # Probabilistic boolean [0, 1]
    CHOICE = "choice"  # Closed-set categorical choice
    SCORE = "score"    # Bounded ordinal score


class Principal(BaseModel):
    """Server-verified caller identity (NEVER accept tenant_id from untrusted request bodies)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str
    user_id: str
    roles: tuple[str, ...] = ("user",)
    scopes: tuple[str, ...] = ("read",)


class NormalizedUsage(BaseModel):
    """Mutually-exclusive token accounting preventing reasoning double-counting (2x) or underbilling."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    input_uncached_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0  # Subset of output_tokens when reported by provider
    discarded_retry_input_tokens: int = 0
    discarded_retry_output_tokens: int = 0

    @property
    def full_input_tokens(self) -> int:
        return self.input_uncached_tokens + self.cache_read_tokens + self.cache_write_tokens

    @property
    def cache_hit_ratio(self) -> float:
        total = self.full_input_tokens
        return (self.cache_read_tokens / total) if total > 0 else 0.0

    @classmethod
    def from_provider_usage(
        cls,
        *,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
        reasoning_tokens: int = 0,
        reasoning_included_in_output: bool = True,
    ) -> NormalizedUsage:
        if reasoning_included_in_output:
            if reasoning_tokens > output_tokens:
                raise ValueError("reasoning_tokens cannot exceed output_tokens when inclusive")
            total_out = output_tokens
        else:
            total_out = output_tokens + reasoning_tokens
        uncached = max(0, input_tokens - cache_read_tokens - cache_write_tokens)
        return cls(
            input_uncached_tokens=uncached,
            cache_read_tokens=cache_read_tokens,
            cache_write_tokens=cache_write_tokens,
            output_tokens=total_out,
            reasoning_tokens=reasoning_tokens,
        )


class RawModelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    response_id: str
    provider: ProviderName
    model: str
    text: str = ""
    tool_arguments: Any = None  # Accepts OpenAI str OR Anthropic dict; normalized downstream
    stop_reason: StopReason = StopReason.COMPLETED
    usage: NormalizedUsage = Field(default_factory=NormalizedUsage)
    first_token_logprobs: dict[str, float] = Field(default_factory=dict)
    iterations: int = 1
    metadata: dict[str, Any] = Field(default_factory=dict)


class DecisionVerdict(BaseModel):
    """Canonical System-1 verdict with evidence BEFORE decision fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence: str
    reason: str
    question_type: DecisionQuestionType
    label: str
    raw_probability: float
    calibrated_probability: float
    margin_top2: float = 1.0
    probabilities: dict[str, float] = Field(default_factory=dict)
    abstained: bool = False
    model_used: str = ""


class RouteDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: RouteTarget
    stage_resolved: str
    category: str
    calibrated_confidence: float
    margin_top2: float
    reason: str
    model_tier: str = "none"
    effort: Literal["none", "minimal", "low", "medium", "high"] = "none"
    direct_payload: dict[str, Any] | None = None
    requires_clarification: bool = False
    escalation: EscalationPayload | None = None


class EscalationPayload(BaseModel):
    """3-element structured escalation packet: verified facts + blocker + 2 concrete options."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    verified_facts: tuple[str, ...]
    blocker: str
    options: tuple[str, str]
    anonymized: bool = True


class ExtractionOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["extracted", "needs_review", "refused", "failed"]
    data: dict[str, Any] | None = None
    extraction_tier: str = "deterministic"
    repairs_used: int = 0
    violations: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    metadata_stripped: bool = True
    cost_usd: str = "0"


class GuardrailVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Literal["allow", "ask", "deny"]
    risk_tier: RiskTier
    fail_mode: FailMode
    rule_id: str
    reason: str
    redacted_text: str | None = None
    triggered_categories: tuple[str, ...] = ()
    args_sha256: str | None = None
    blind_to_tool_output: bool = True


class JudgeCriterionVerdict(BaseModel):
    """Binary atomic criterion: verbatim evidence quote BEFORE passed boolean."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    criterion_id: str
    verbatim_evidence: str
    reason: str
    passed: bool
    weight: float = 1.0


class JudgeVerdict(BaseModel):
    """Host-recomputed calibrated Judge verdict (never trusting LLM arithmetic)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    passed: bool
    score: float  # Strictly clamped in [0.0, 1.0], computed by host code
    path_used: Literal["deterministic", "cache_first", "isolated_low_effort", "pairwise_flipped"]
    criteria: tuple[JudgeCriterionVerdict, ...] = ()
    gotchas: tuple[str, ...] = ()
    prompt_injection_detected: bool = False
    contested: bool = False
    stop_block_cap_reached: bool = False
    reward_valid: bool = True


class BatchJobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL_FAILURE = "partial_failure"
    CANCELLED = "cancelled"
    FAILED = "failed"


class BatchItemRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    item_id: str
    payload: dict[str, Any]
    priority: int = 2  # 0=P0 urgent, 1=P1 medium, 2=P2 routine batch
    idempotency_key: str | None = None


class BatchItemResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    item_id: str
    ok: bool
    from_journal: bool = False
    data: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None
    dlq: bool = False


class BatchJobRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    batch_id: str
    provider: ProviderName
    service_tier: ServiceTier
    status: BatchJobStatus
    total_items: int
    completed_items: int
    failed_items: int
    created_at_utc: datetime
    estimated_discount_pct: int = 50
    metadata: dict[str, Any] = Field(default_factory=dict)
