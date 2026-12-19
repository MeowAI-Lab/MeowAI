"""Structured error taxonomy, self-healing tool envelope, and exception-chain credential scrubbing."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, model_validator


class ErrorClass(StrEnum):
    """3+1 error triage taxonomy guiding retry, self-healing, and fail-closed aborts."""

    TRANSIENT_INFRA = "transient_infra"
    TOOL_OR_PARAM = "tool_or_param"
    TERMINAL_BUSINESS = "terminal_business"
    FATAL_SECURITY = "fatal_security"


class ToolResultEnvelope(BaseModel):
    """Unified ACI tool return contract ensuring every error carries a self-healing hint."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success", "partial", "error"]
    ok: bool
    data: Any = None
    error_code: str | None = None
    hint: str | None = None
    truncated: bool = False
    has_more: bool = False
    next_cursor: str | None = None
    idempotency_key: str | None = None

    @model_validator(mode="after")
    def _validate_envelope_invariants(self) -> ToolResultEnvelope:
        if self.status == "error":
            if self.ok:
                raise ValueError("Error ToolResultEnvelope must set ok=False")
            if not self.error_code:
                raise ValueError("Error ToolResultEnvelope must specify error_code")
            if not self.hint or not self.hint.strip():
                raise ValueError("Error ToolResultEnvelope must provide a self-healing hint")
        elif not self.ok:
            raise ValueError("Non-error ToolResultEnvelope must set ok=True")
        return self

    @classmethod
    def success(
        cls,
        data: Any = None,
        *,
        truncated: bool = False,
        has_more: bool = False,
        next_cursor: str | None = None,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        return cls(
            status="partial" if (truncated or has_more) else "success",
            ok=True,
            data=data,
            truncated=truncated,
            has_more=has_more,
            next_cursor=next_cursor,
            idempotency_key=idempotency_key,
        )

    @classmethod
    def failure(
        cls,
        *,
        error_code: str,
        hint: str,
        data: Any = None,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        return cls(
            status="error",
            ok=False,
            data=data,
            error_code=error_code,
            hint=hint,
            idempotency_key=idempotency_key,
        )


class MeowFlowError(Exception):
    """Base domain exception with structured classification and self-healing hint."""

    def __init__(
        self,
        message: str,
        *,
        error_class: ErrorClass = ErrorClass.TERMINAL_BUSINESS,
        error_code: str = "MEOWFLOW_ERROR",
        hint: str = "Inspect the error payload and escalate or adjust inputs.",
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.error_class = error_class
        self.error_code = error_code
        self.hint = hint
        self.retryable = retryable


class TransientInfraError(MeowFlowError):
    """Retryable infrastructure error (429/529/5xx/timeout) never appended to messages."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "TRANSIENT_INFRA",
        hint: str = "Retry with exponential backoff + full jitter.",
        retry_after_seconds: float | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.TRANSIENT_INFRA,
            error_code=error_code,
            hint=hint,
            retryable=True,
        )
        self.retry_after_seconds = retry_after_seconds
        self.status_code = status_code


class TerminalBusinessError(MeowFlowError):
    """Non-retryable domain/business failure (e.g., OOS, insufficient balance, policy conflict)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "TERMINAL_BUSINESS",
        hint: str = "Do not retry blindly; inform user or trigger Saga compensation.",
    ) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.TERMINAL_BUSINESS,
            error_code=error_code,
            hint=hint,
            retryable=False,
        )


class BudgetExceededError(MeowFlowError):
    """Fail-closed exact USD / token / step / wall-clock budget exhaustion."""

    def __init__(self, message: str, *, error_code: str = "BUDGET_EXCEEDED") -> None:
        super().__init__(
            message,
            error_class=ErrorClass.FATAL_SECURITY,
            error_code=error_code,
            hint="Stop execution immediately and surface partial grounded status.",
            retryable=False,
        )


class UnpricedModelError(MeowFlowError):
    """Fail-closed guard raised when an unconfigured model lacks an exact pricing entry."""

    def __init__(self, model_name: str) -> None:
        super().__init__(
            f"Model '{model_name}' is not registered in ModelPricingRegistry",
            error_class=ErrorClass.FATAL_SECURITY,
            error_code="UNPRICED_MODEL",
            hint="Register exact Fraction pricing for this model before invoking.",
            retryable=False,
        )


class PolicyDeniedError(MeowFlowError):
    """Deterministic OPA/Rule/AST/Taint denial."""

    def __init__(
        self,
        message: str,
        *,
        rule_id: str = "POLICY_DENY",
        hint: str = "Choose a permitted read-only action or request explicit human authorization.",
    ) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.FATAL_SECURITY,
            error_code=rule_id,
            hint=hint,
            retryable=False,
        )


class ApprovalRequiredError(MeowFlowError):
    """Structured pause signal indicating human approval is required before mutating state."""

    def __init__(
        self,
        message: str,
        *,
        ticket_id: str,
        action_digest: str,
    ) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.TERMINAL_BUSINESS,
            error_code="APPROVAL_REQUIRED",
            hint="Await signed human approval ticket and resume via zero-side-effect gate.",
            retryable=False,
        )
        self.ticket_id = ticket_id
        self.action_digest = action_digest


class ApprovalIndeterminateError(MeowFlowError):
    """Raised when side-effect state is uncertain across crash/timeout; forbids blind replay."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.FATAL_SECURITY,
            error_code="APPROVAL_INDETERMINATE",
            hint="Reconcile authoritative backend state manually before continuing.",
            retryable=False,
        )


class WorkflowBlockedError(MeowFlowError):
    """Prevents advancing or forking a workflow thread whose side-effect lineage is uncertain."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.FATAL_SECURITY,
            error_code="WORKFLOW_BLOCKED",
            hint="Resolve blocked lineage via operator reconciliation before resuming.",
            retryable=False,
        )


class NonDeterminismError(MeowFlowError):
    """Raised when replay detects non-deterministic divergence in a durable graph node."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.FATAL_SECURITY,
            error_code="NON_DETERMINISM",
            hint="Use ClockPort/IdGenPort/RngPort and versioned workflow patches.",
            retryable=False,
        )


class ReceiptVerificationError(MeowFlowError):
    """Raised when dual-authority cryptographic receipt verification fails."""

    def __init__(self, message: str, *, error_code: str = "RECEIPT_INVALID") -> None:
        super().__init__(
            message,
            error_class=ErrorClass.FATAL_SECURITY,
            error_code=error_code,
            hint="Reject execution; verify against out-of-band Pinned Key Registry.",
            retryable=False,
        )


class CircuitOpenError(MeowFlowError):
    """Raised when a tool or downstream circuit breaker is open."""

    def __init__(self, target: str, cooldown_seconds: float) -> None:
        super().__init__(
            f"Circuit breaker OPEN for '{target}' (cooldown {cooldown_seconds:.0f}s)",
            error_class=ErrorClass.TOOL_OR_PARAM,
            error_code="CIRCUIT_OPEN",
            hint=f"Use an alternate read-only path or fallback while '{target}' cools down.",
            retryable=False,
        )


class LoopDetectedError(MeowFlowError):
    """Raised when identical tool-call signatures or stalls breach hard circuit-break thresholds."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.TERMINAL_BUSINESS,
            error_code="LOOP_DETECTED",
            hint="Change strategy, request clarification, or summarize current findings.",
            retryable=False,
        )


_DEFAULT_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:sk-[a-z0-9_-]{12,}|ghp_[a-z0-9]{20,}|xox[baprs]-[a-z0-9-]{10,})"),
    re.compile(r"(?i)(?:bearer\s+)[a-z0-9._~+/-]{12,}=*"),
    re.compile(r"(?i)(?:api[_-]?key|token|secret|password)\s*[=:]\s*[^\s,;\"']+"),
    re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}"),
)


def scrub_text_secrets(
    text: str,
    extra_secrets: tuple[str, ...] = (),
) -> str:
    """Redact credentials, JWTs, bearer headers, and explicit secret values from text."""
    sanitized = text
    for literal in extra_secrets:
        if literal and len(literal) >= 4:
            sanitized = sanitized.replace(literal, "[REDACTED]")
    for pattern in _DEFAULT_SECRET_PATTERNS:
        sanitized = pattern.sub("[REDACTED]", sanitized)
    return sanitized


def scrub_exception_chain(
    exc: BaseException,
    *,
    extra_secrets: tuple[str, ...] = (),
    fallback_type: type[MeowFlowError] = MeowFlowError,
) -> MeowFlowError:
    """Create a credential-safe exception and explicitly detach __context__ and __cause__.

    Addresses the Python pitfall where `raise NewErr(...) from None` leaves sensitive
    payloads intact inside `NewErr.__context__`.
    """
    clean_message = scrub_text_secrets(str(exc), extra_secrets=extra_secrets)
    if isinstance(exc, MeowFlowError):
        sanitized = MeowFlowError(
            clean_message,
            error_class=exc.error_class,
            error_code=exc.error_code,
            hint=scrub_text_secrets(exc.hint, extra_secrets=extra_secrets),
            retryable=exc.retryable,
        )
    else:
        sanitized = fallback_type(clean_message)
    sanitized.__cause__ = None
    sanitized.__context__ = None
    sanitized.__suppress_context__ = True
    return sanitized
