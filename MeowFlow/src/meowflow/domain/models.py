"""Zero-framework-lock-in canonical domain models for MeowFlow."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from meowflow.domain.errors import ToolResultEnvelope


def reject_bool_as_int(value: Any, field_name: str = "value") -> int:
    """Reject Python bool values masquerading as int (isinstance(True, int) is True)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Field '{field_name}' must be an int, not {type(value).__name__}")
    return value


class IntegrityLabel(StrEnum):
    """FIDES information-flow integrity lattice: TRUSTED > UNTRUSTED."""

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class ConfidentialityLabel(StrEnum):
    """FIDES confidentiality lattice: PUBLIC < INTERNAL < CONFIDENTIAL."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"


_CONF_RANK: dict[ConfidentialityLabel, int] = {
    ConfidentialityLabel.PUBLIC: 0,
    ConfidentialityLabel.INTERNAL: 1,
    ConfidentialityLabel.CONFIDENTIAL: 2,
}


class TaintLabels(BaseModel):
    """FIDES dual-axis information-flow taint label attached to messages and tool results."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    integrity: IntegrityLabel = IntegrityLabel.TRUSTED
    confidentiality: ConfidentialityLabel = ConfidentialityLabel.PUBLIC
    source: str = "system"

    def join(self, other: TaintLabels) -> TaintLabels:
        """Lattice join: takes lower integrity and higher confidentiality."""
        integrity = (
            IntegrityLabel.UNTRUSTED
            if (
                self.integrity == IntegrityLabel.UNTRUSTED
                or other.integrity == IntegrityLabel.UNTRUSTED
            )
            else IntegrityLabel.TRUSTED
        )
        confidentiality = (
            self.confidentiality
            if _CONF_RANK[self.confidentiality] >= _CONF_RANK[other.confidentiality]
            else other.confidentiality
        )
        source = self.source if self.source == other.source else f"{self.source}+{other.source}"
        return TaintLabels(
            integrity=integrity,
            confidentiality=confidentiality,
            source=source,
        )


class PermissionTier(StrEnum):
    """4-tier action governance model (L0 parallel read -> L3 unconditionally blocked)."""

    L0_READ = "L0_READ"
    L1_REVERSIBLE_WRITE = "L1_REVERSIBLE_WRITE"
    L2_HIGH_RISK_WRITE = "L2_HIGH_RISK_WRITE"
    L3_FORBIDDEN = "L3_FORBIDDEN"


class StopReason(StrEnum):
    """Canonical model/loop termination taxonomy (includes HTTP-200 refusal & pause_turn)."""

    COMPLETED = "completed"
    TOOL_USE = "tool_use"
    MAX_TOKENS = "max_tokens"
    REFUSAL = "refusal"
    PAUSE_TURN = "pause_turn"
    REQUIRES_ACTION = "requires_action"
    ABORTED = "aborted"
    BUDGET_EXCEEDED = "budget_exceeded"
    LOOP_DETECTED = "loop_detected"


class ApprovalDecisionType(StrEnum):
    """4 HITL approval decisions (Approve / Edit / Reject / Respond)."""

    APPROVE = "approve"
    EDIT = "edit"
    REJECT = "reject"
    RESPOND = "respond"


class ApprovalResolution(BaseModel):
    """Normalized human approval resolution payload."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ticket_id: str
    decision: ApprovalDecisionType
    approver_id: str
    edited_arguments: dict[str, Any] | None = None
    response_text: str | None = None
    reason: str = ""
    assignment_version: int = 1


class Principal(BaseModel):
    """JWT-derived authenticated identity with monotonic subagent delegation narrowing."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str = Field(min_length=1)
    user_id: str = Field(min_length=1)
    roles: tuple[str, ...] = ("viewer",)
    scopes: tuple[str, ...] = ("read",)
    human_sponsor: str | None = None
    delegation_depth: int = Field(default=0, ge=0)
    trust_score: int = Field(default=800, ge=0, le=1000)

    def narrow_for_subagent(
        self,
        *,
        allowed_roles: tuple[str, ...] | None = None,
        allowed_scopes: tuple[str, ...] | None = None,
        max_depth: int = 2,
    ) -> Principal:
        """Monotonically narrow permissions for a child agent (never escalate over parent)."""
        next_depth = self.delegation_depth + 1
        if next_depth > max_depth:
            raise ValueError(
                f"Subagent delegation depth {next_depth} exceeds hard cap {max_depth}"
            )
        roles = (
            tuple(r for r in self.roles if r in set(allowed_roles))
            if allowed_roles is not None
            else self.roles
        )
        scopes = (
            tuple(s for s in self.scopes if s in set(allowed_scopes))
            if allowed_scopes is not None
            else self.scopes
        )
        return Principal(
            tenant_id=self.tenant_id,
            user_id=self.user_id,
            roles=roles,
            scopes=scopes,
            human_sponsor=self.human_sponsor or self.user_id,
            delegation_depth=next_depth,
            trust_score=self.trust_score,
        )


class ReasoningBlock(BaseModel):
    """Provider reasoning/thinking block preserved verbatim across multi-turn tool calls."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str = "generic"
    text: str = ""
    signature: str | None = None
    encrypted_content: str | None = None
    redacted: bool = False


class ToolCall(BaseModel):
    """Structured tool invocation requested by an LLM."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    call_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    provider_raw_args: str | None = None


class ToolResult(BaseModel):
    """Paired 1:1 tool execution output returned to the LLM."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    call_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    envelope: ToolResultEnvelope
    is_error: bool = False
    taint: TaintLabels = Field(
        default_factory=lambda: TaintLabels(
            integrity=IntegrityLabel.UNTRUSTED,
            confidentiality=ConfidentialityLabel.INTERNAL,
            source="tool",
        )
    )


class Message(BaseModel):
    """Canonical provider-agnostic message with taint labels and pin protection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    message_id: str = Field(min_length=1)
    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: str = ""
    reasoning_blocks: tuple[ReasoningBlock, ...] = ()
    tool_calls: tuple[ToolCall, ...] = ()
    tool_result: ToolResult | None = None
    taint: TaintLabels = Field(default_factory=TaintLabels)
    pinned: bool = False

    @model_validator(mode="after")
    def _validate_tool_message_pairing(self) -> Message:
        if self.role == "tool" and self.tool_result is None:
            raise ValueError("Tool role message must carry a paired tool_result")
        if self.role != "tool" and self.tool_result is not None:
            raise ValueError("Only tool role messages may carry tool_result")
        return self


class UsageMetrics(BaseModel):
    """Exact token usage accounting enforcing reasoning <= output and full cache watermark."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    reasoning_tokens: int = Field(default=0, ge=0)
    cache_read_tokens: int = Field(default=0, ge=0)
    cache_write_tokens: int = Field(default=0, ge=0)
    iterations: int = Field(default=1, ge=1)

    @field_validator(
        "input_tokens",
        "output_tokens",
        "reasoning_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "iterations",
        mode="before",
    )
    @classmethod
    def _reject_bools(cls, value: Any) -> int:
        return reject_bool_as_int(value, "usage_token_field")

    @model_validator(mode="after")
    def _validate_reasoning_subset(self) -> UsageMetrics:
        # Critical billing invariant: OpenAI/Anthropic output_tokens already includes reasoning_tokens.
        if self.reasoning_tokens > self.output_tokens:
            raise ValueError(
                f"reasoning_tokens ({self.reasoning_tokens}) cannot exceed "
                f"output_tokens ({self.output_tokens}); never double-count reasoning tokens"
            )
        return self

    @property
    def full_context_tokens(self) -> int:
        """Full input watermark including prompt-cache tokens so compaction never misses."""
        return self.input_tokens + self.cache_read_tokens + self.cache_write_tokens

    @property
    def total_tokens(self) -> int:
        """Total tokens without double-counting reasoning_tokens."""
        return self.full_context_tokens + self.output_tokens


class ModelResponse(BaseModel):
    """Canonical LLM response returned by any LLMProviderProtocol implementation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    response_id: str
    model: str
    provider: str
    message: Message
    stop_reason: StopReason
    usage: UsageMetrics = Field(default_factory=UsageMetrics)
    raw_finish_reason: str | None = None


def has_tool_use(response_or_message: ModelResponse | Message) -> bool:
    """Sole continuation truth for tool loops (never rely only on stop_reason == TOOL_USE)."""
    msg = (
        response_or_message.message
        if isinstance(response_or_message, ModelResponse)
        else response_or_message
    )
    return len(msg.tool_calls) > 0


class RunEvent(BaseModel):
    """Monotonic structured event for SSE/AG-UI streaming, replay, and audit trails."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int = Field(ge=1)
    run_id: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    timestamp_utc: datetime
    payload: dict[str, Any] = Field(default_factory=dict)
