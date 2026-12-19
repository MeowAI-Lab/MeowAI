"""Typed, sanitized domain exceptions.

Every exception carries a safe_public_message so REST/MCP layers NEVER leak
internal tracebacks, SQL strings, or Python __context__ details.
"""

from __future__ import annotations


class MeowWikiError(Exception):
    """Base error for all MeowRAG domain and runtime failures."""

    code: str = "INTERNAL_ERROR"
    retryable: bool = False

    def __init__(
        self,
        message: str,
        *,
        safe_public_message: str | None = None,
        recoverable_hint: str | None = None,
        retryable: bool | None = None,
    ) -> None:
        super().__init__(message)
        self.safe_public_message = safe_public_message or "An internal processing error occurred."
        self.recoverable_hint = recoverable_hint
        if retryable is not None:
            self.retryable = retryable


class AuthContextError(MeowWikiError):
    code = "AUTH_CONTEXT_MISSING"

    def __init__(self, message: str = "Verified RequestContext is required.") -> None:
        super().__init__(
            message,
            safe_public_message="Authentication context is missing or invalid.",
        )


class TenantAccessDeniedError(MeowWikiError):
    code = "TENANT_ACCESS_DENIED"

    def __init__(self, message: str = "Access denied by tenant/ACL boundary.") -> None:
        super().__init__(
            message,
            safe_public_message="You do not have permission to access the requested resource.",
        )


class BudgetExceededError(MeowWikiError):
    code = "BUDGET_EXCEEDED"

    def __init__(self, message: str = "Per-run hard budget exceeded.") -> None:
        super().__init__(
            message,
            safe_public_message="Request cost budget has been exhausted.",
        )


class BudgetBlockedError(MeowWikiError):
    code = "BUDGET_BLOCKED_FAIL_CLOSED"

    def __init__(self, message: str = "Run budget permanently blocked (Fail-Closed).") -> None:
        super().__init__(
            message,
            safe_public_message="Run was halted due to an unrecoverable upstream failure; retry in a new run.",
        )


class CitationVerificationError(MeowWikiError):
    code = "CITATION_VERIFICATION_FAILED"

    def __init__(self, message: str, *, recoverable_hint: str | None = None) -> None:
        super().__init__(
            message,
            safe_public_message="Response could not be verified against authorized knowledge sources.",
            recoverable_hint=recoverable_hint,
        )


class PromptInjectionBlockedError(MeowWikiError):
    code = "PROMPT_INJECTION_BLOCKED"

    def __init__(self, message: str = "Potential prompt injection or exfiltration detected.") -> None:
        super().__init__(
            message,
            safe_public_message="Request blocked by security policy.",
        )


class ToolLoopDetectedError(MeowWikiError):
    code = "TOOL_LOOP_DETECTED"

    def __init__(self, tool_name: str) -> None:
        super().__init__(
            f"Repeated identical tool call detected for '{tool_name}'.",
            safe_public_message="Retrieval loop terminated to prevent redundant execution.",
            recoverable_hint=(
                f"Do not call '{tool_name}' again with identical arguments. "
                "Try a different query, use kb_outline/kb_fetch, or synthesize an answer."
            ),
        )


class ToolCircuitOpenError(MeowWikiError):
    code = "TOOL_CIRCUIT_OPEN"

    def __init__(self, tool_name: str, strikes: int) -> None:
        super().__init__(
            f"Tool '{tool_name}' tripped 3-strike circuit breaker after {strikes} consecutive failures.",
            safe_public_message=f"Tool '{tool_name}' is temporarily disabled for this run.",
            recoverable_hint=f"Tool '{tool_name}' is unavailable. Use another tool or explain the gap.",
        )


class EmbeddingDimensionMismatchError(MeowWikiError):
    code = "EMBEDDING_DIMENSION_MISMATCH"


class VectorSpaceProvenanceError(MeowWikiError):
    code = "VECTOR_SPACE_PROVENANCE_FAILED"


class OptimisticLockConflictError(MeowWikiError):
    code = "OPTIMISTIC_LOCK_CONFLICT"

    def __init__(self, message: str = "Resource version conflict.") -> None:
        super().__init__(
            message,
            safe_public_message="The resource was modified concurrently; please refresh and retry.",
        )


class KillSwitchActiveError(MeowWikiError):
    code = "KILL_SWITCH_ACTIVE"

    def __init__(self, message: str = "Service kill switch is active.") -> None:
        super().__init__(
            message,
            safe_public_message="Service is temporarily paused for maintenance.",
        )


class ToolSheddedError(MeowWikiError):
    code = "TOOL_SHEDDED"

    def __init__(self, tool_name: str) -> None:
        super().__init__(
            f"Tool '{tool_name}' is disabled by runtime capability shedding.",
            safe_public_message=f"Capability '{tool_name}' is temporarily disabled.",
            recoverable_hint=f"'{tool_name}' is disabled by operations policy. Fall back to read-only retrieval.",
        )
