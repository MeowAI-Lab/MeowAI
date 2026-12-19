"""Structured error taxonomy & exception-chain scrubbing (clearing BOTH __cause__ and __context__)."""

from __future__ import annotations

from enum import StrEnum


class ErrorClass(StrEnum):
    TRANSIENT_INFRA = "transient_infra"
    RETRYABLE_FORMAT = "retryable_format"
    TERMINAL_BUSINESS = "terminal_business"
    FATAL_SECURITY = "fatal_security"


class MeowGateError(Exception):
    def __init__(
        self,
        message: str,
        *,
        error_code: str = "MEOWGATE_ERROR",
        error_class: ErrorClass = ErrorClass.TERMINAL_BUSINESS,
        retryable: bool = False,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.error_class = error_class
        self.retryable = retryable
        self.status_code = status_code


class TransientInfraError(MeowGateError):
    def __init__(
        self,
        message: str,
        *,
        status_code: int = 503,
        retry_after_seconds: float | None = None,
        error_code: str = "TRANSIENT_INFRA",
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            error_class=ErrorClass.TRANSIENT_INFRA,
            retryable=True,
            status_code=status_code,
        )
        self.retry_after_seconds = retry_after_seconds


class TerminalBusinessError(MeowGateError):
    def __init__(
        self,
        message: str,
        *,
        error_code: str = "TERMINAL_BUSINESS",
        status_code: int | None = 400,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            error_class=ErrorClass.TERMINAL_BUSINESS,
            retryable=False,
            status_code=status_code,
        )


class ModelRefusalError(MeowGateError):
    """HTTP 200 safety/policy refusal — NEVER retry blindly."""

    def __init__(self, message: str, *, refusal_reason: str = "safety_refusal") -> None:
        super().__init__(
            message,
            error_code="MODEL_REFUSAL",
            error_class=ErrorClass.TERMINAL_BUSINESS,
            retryable=False,
            status_code=200,
        )
        self.refusal_reason = refusal_reason


class LengthTruncatedError(MeowGateError):
    """Output truncated at max_tokens — NEVER prefix-continue structured JSON."""

    def __init__(self, message: str, *, partial_text: str = "") -> None:
        super().__init__(
            message,
            error_code="LENGTH_TRUNCATED",
            error_class=ErrorClass.RETRYABLE_FORMAT,
            retryable=True,
            status_code=200,
        )
        self.partial_text = partial_text


class SchemaValidationError(MeowGateError):
    def __init__(self, message: str, *, violations: tuple[str, ...] = ()) -> None:
        super().__init__(
            message,
            error_code="SCHEMA_VALIDATION_FAILED",
            error_class=ErrorClass.RETRYABLE_FORMAT,
            retryable=True,
            status_code=422,
        )
        self.violations = violations


class PolicyDeniedError(MeowGateError):
    def __init__(self, message: str, *, rule_id: str = "POLICY_DENY") -> None:
        super().__init__(
            message,
            error_code=rule_id,
            error_class=ErrorClass.FATAL_SECURITY,
            retryable=False,
            status_code=403,
        )
        self.rule_id = rule_id


class ApprovalRequiredError(MeowGateError):
    def __init__(self, message: str, *, ticket_id: str, action_digest: str) -> None:
        super().__init__(
            message,
            error_code="APPROVAL_REQUIRED",
            error_class=ErrorClass.TERMINAL_BUSINESS,
            retryable=False,
            status_code=202,
        )
        self.ticket_id = ticket_id
        self.action_digest = action_digest


class BudgetExceededError(MeowGateError):
    def __init__(self, message: str, *, window: str = "run") -> None:
        super().__init__(
            message,
            error_code="BUDGET_EXCEEDED",
            error_class=ErrorClass.TERMINAL_BUSINESS,
            retryable=False,
            status_code=402,
        )
        self.window = window


class UnpricedModelError(MeowGateError):
    """Fail-Closed on unknown model pricing (never fall back to $0)."""

    def __init__(self, model_id: str) -> None:
        super().__init__(
            f"Model '{model_id}' has no registered price card; failing closed.",
            error_code="UNPRICED_MODEL",
            error_class=ErrorClass.FATAL_SECURITY,
            retryable=False,
            status_code=400,
        )
        self.model_id = model_id


class CircuitOpenError(MeowGateError):
    def __init__(self, target: str) -> None:
        super().__init__(
            f"Circuit breaker OPEN for '{target}'.",
            error_code="CIRCUIT_OPEN",
            error_class=ErrorClass.TRANSIENT_INFRA,
            retryable=False,
            status_code=503,
        )
        self.target = target


def scrub_exception_chain(exc: BaseException, *, safe_message: str = "Sanitized internal error") -> MeowGateError:
    """Create a scrubbed exception clearing BOTH __cause__ and __context__ to prevent secret leaks."""
    code = exc.error_code if isinstance(exc, MeowGateError) else "SANITIZED_ERROR"
    e_cls = exc.error_class if isinstance(exc, MeowGateError) else ErrorClass.TERMINAL_BUSINESS
    sanitized = MeowGateError(safe_message, error_code=code, error_class=e_cls, retryable=False)
    sanitized.__cause__ = None
    sanitized.__context__ = None
    sanitized.__suppress_context__ = True
    return sanitized
