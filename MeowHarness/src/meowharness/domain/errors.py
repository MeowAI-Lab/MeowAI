"""Self-healing ACI error envelope, domain exception taxonomy, and __context__ credential scrubbing."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, model_validator


class ErrorClass(StrEnum):
    TRANSIENT_INFRA = "transient_infra"
    TOOL_OR_PARAM = "tool_or_param"
    TERMINAL_BUSINESS = "terminal_business"
    FATAL_SECURITY = "fatal_security"


class ToolResultEnvelope(BaseModel):
    """Unified ACI tool return contract guaranteeing a self-healing hint on every error."""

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
    def _validate(self) -> ToolResultEnvelope:
        if self.status == "error":
            if self.ok:
                raise ValueError("Error envelope must have ok=False")
            if not self.error_code or not self.hint or not self.hint.strip():
                raise ValueError("Error envelope must include non-empty error_code and self-healing hint")
        elif not self.ok:
            raise ValueError("Non-error envelope must have ok=True")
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


class MeowHarnessError(Exception):
    def __init__(
        self,
        message: str,
        *,
        error_class: ErrorClass = ErrorClass.TERMINAL_BUSINESS,
        error_code: str = "MEOWHARNESS_ERROR",
        hint: str = "Inspect structured diagnostics and adjust strategy.",
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.error_class = error_class
        self.error_code = error_code
        self.hint = hint
        self.retryable = retryable


class TransientInfraError(MeowHarnessError):
    def __init__(
        self,
        message: str,
        *,
        error_code: str = "TRANSIENT_INFRA",
        status_code: int | None = None,
        retry_after_seconds: float | None = None,
    ) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.TRANSIENT_INFRA,
            error_code=error_code,
            hint="Retry with exponential backoff + full jitter.",
            retryable=True,
        )
        self.status_code = status_code
        self.retry_after_seconds = retry_after_seconds


class TerminalBusinessError(MeowHarnessError):
    def __init__(
        self,
        message: str,
        *,
        error_code: str = "TERMINAL_BUSINESS",
        hint: str = "Do not blindly retry; resolve domain precondition or escalate.",
    ) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.TERMINAL_BUSINESS,
            error_code=error_code,
            hint=hint,
            retryable=False,
        )


class BudgetExceededError(MeowHarnessError):
    def __init__(self, message: str, *, error_code: str = "BUDGET_EXCEEDED") -> None:
        super().__init__(
            message,
            error_class=ErrorClass.FATAL_SECURITY,
            error_code=error_code,
            hint="Stop immediately and report grounded partial state.",
            retryable=False,
        )


class UnpricedModelError(MeowHarnessError):
    def __init__(self, model_name: str) -> None:
        super().__init__(
            f"Unregistered model '{model_name}' in ModelPricingRegistry (fail-closed).",
            error_class=ErrorClass.FATAL_SECURITY,
            error_code="UNPRICED_MODEL",
            hint="Register exact Fraction pricing before calling this model.",
            retryable=False,
        )


class PolicyDeniedError(MeowHarnessError):
    def __init__(
        self,
        message: str,
        *,
        rule_id: str = "POLICY_DENY",
        hint: str = "Use a permitted read-only tool or request explicit approval.",
    ) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.FATAL_SECURITY,
            error_code=rule_id,
            hint=hint,
            retryable=False,
        )


class ApprovalRequiredError(MeowHarnessError):
    def __init__(self, message: str, *, ticket_id: str, action_digest: str) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.TERMINAL_BUSINESS,
            error_code="APPROVAL_REQUIRED",
            hint="Await signed human approval receipt before retrying.",
            retryable=False,
        )
        self.ticket_id = ticket_id
        self.action_digest = action_digest


class ReceiptVerificationError(MeowHarnessError):
    def __init__(self, message: str, *, error_code: str = "RECEIPT_INVALID") -> None:
        super().__init__(
            message,
            error_class=ErrorClass.FATAL_SECURITY,
            error_code=error_code,
            hint="Verify against out-of-band PinnedKeyRegistry.",
            retryable=False,
        )


class HookBlockedError(MeowHarnessError):
    """Raised when a deterministic Hook exits with code 2 (hard block feeding stderr back)."""

    def __init__(self, hook_id: str, stderr_feedback: str) -> None:
        super().__init__(
            f"Hook '{hook_id}' blocked execution (exit 2): {stderr_feedback}",
            error_class=ErrorClass.TOOL_OR_PARAM,
            error_code="HOOK_EXIT_2_BLOCK",
            hint=stderr_feedback or "Fix the hook violation before retrying.",
            retryable=False,
        )
        self.hook_id = hook_id
        self.stderr_feedback = stderr_feedback


class LoopDetectedError(MeowHarnessError):
    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            error_class=ErrorClass.TERMINAL_BUSINESS,
            error_code="LOOP_DETECTED",
            hint="Change strategy or request human guidance.",
            retryable=False,
        )


class CircuitOpenError(MeowHarnessError):
    def __init__(self, target: str, cooldown_seconds: float) -> None:
        super().__init__(
            f"Circuit breaker OPEN for '{target}' ({cooldown_seconds:.0f}s remaining)",
            error_class=ErrorClass.TOOL_OR_PARAM,
            error_code="CIRCUIT_OPEN",
            hint=f"Avoid calling '{target}' until cooldown expires.",
            retryable=False,
        )


_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:sk-[a-z0-9_-]{12,}|ghp_[a-z0-9]{20,}|xox[baprs]-[a-z0-9-]{10,})"),
    re.compile(r"(?i)(?:bearer\s+)[a-z0-9._~+/-]{12,}=*"),
    re.compile(r"(?i)(?:api[_-]?key|token|secret|password)\s*[=:]\s*[^\s,;\"']+"),
    re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}"),
)


def scrub_text_secrets(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    sanitized = text
    for literal in extra_secrets:
        if literal and len(literal) >= 4:
            sanitized = sanitized.replace(literal, "[REDACTED]")
    for pattern in _SECRET_PATTERNS:
        sanitized = pattern.sub("[REDACTED]", sanitized)
    return sanitized


def scrub_exception_chain(
    exc: BaseException,
    *,
    extra_secrets: tuple[str, ...] = (),
) -> MeowHarnessError:
    """Scrub secrets and explicitly detach BOTH __cause__ and __context__ (fixes `from None` leak)."""
    clean_msg = scrub_text_secrets(str(exc), extra_secrets=extra_secrets)
    if isinstance(exc, MeowHarnessError):
        out = MeowHarnessError(
            clean_msg,
            error_class=exc.error_class,
            error_code=exc.error_code,
            hint=scrub_text_secrets(exc.hint, extra_secrets=extra_secrets),
            retryable=exc.retryable,
        )
    else:
        out = MeowHarnessError(clean_msg)
    out.__cause__ = None
    out.__context__ = None
    out.__suppress_context__ = True
    return out
