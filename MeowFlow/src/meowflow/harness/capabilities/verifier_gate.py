"""Slot 7 (Innermost): Structured Output (`response_format`) & Deterministic Read-After-Write Verifier."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Any

from meowcore.verifier_kit import format_linter_prompt
from pydantic import BaseModel, ValidationError

from meowflow.domain.models import Message, ModelResponse
from meowflow.harness.bus import BaseCapability
from meowflow.harness.capabilities.gateway_resilience import safe_json_repair
from meowflow.harness.context import RunContext, StopGateDecision

ReadAfterWriteVerifierFn = Callable[
    [RunContext[Any], ModelResponse, Any],
    Awaitable[tuple[bool, str, str]] | tuple[bool, str, str],
]


class StructuredVerifierCapability(BaseCapability):
    """Slot 7 (Innermost): Validates Pydantic `response_format` & deterministic Read-after-write checks.

    Caps rework turns (`max_rework_turns`, default 3) and tags nudges with `verifier_rework` so
    `BoundedAgentLoop` prunes superseded failed drafts instead of bloating reflection history.
    """

    capability_id = "verifier_gate"
    runs_after = (
        "observability",
        "budget_and_loop",
        "security_guardrails",
        "context_compaction",
        "gateway_resilience",
        "policy_authz",
    )

    def __init__(
        self,
        *,
        response_model: type[BaseModel] | None = None,
        read_after_write_verifier: ReadAfterWriteVerifierFn | None = None,
        max_rework_turns: int = 3,
    ) -> None:
        self.response_model = response_model
        self.read_after_write_verifier = read_after_write_verifier
        self.max_rework_turns = max(1, min(max_rework_turns, 3))
        self._rework_count = 0

    async def on_stop_gate(
        self,
        ctx: RunContext[Any],
        messages: list[Message],
        response: ModelResponse,
    ) -> StopGateDecision:
        del messages
        target_model = self.response_model
        ctx_fmt = ctx.metadata.get("response_format")
        if target_model is None and isinstance(ctx_fmt, type) and issubclass(ctx_fmt, BaseModel):
            target_model = ctx_fmt

        parsed: Any = None
        if target_model is not None:
            try:
                raw_obj = safe_json_repair(response.message.content)
                parsed = target_model.model_validate(raw_obj)
            except (ValueError, ValidationError) as exc:
                self._rework_count += 1
                if self._rework_count > self.max_rework_turns:
                    return StopGateDecision(
                        action="limit",
                        reason=f"verifier_rework_limit_exceeded:{exc}",
                    )
                nudge = format_linter_prompt(
                    violation=f"Structured output failed {target_model.__name__} validation: {exc}",
                    fix=f"Return ONLY a valid JSON object matching {target_model.__name__} schema.",
                )
                ctx.emit_event("verifier_rework_requested", {"attempt": self._rework_count})
                return StopGateDecision(
                    action="continue",
                    nudge_message=nudge,
                    reason="verifier_rework:schema",
                )
            ctx.metadata["parsed_output"] = parsed

        if self.read_after_write_verifier is not None:
            raw_check = self.read_after_write_verifier(ctx, response, parsed)
            ok, violation, fix = (
                await raw_check if inspect.isawaitable(raw_check) else raw_check
            )
            if not ok:
                self._rework_count += 1
                if self._rework_count > self.max_rework_turns:
                    return StopGateDecision(
                        action="limit",
                        reason=f"verifier_rework_limit_exceeded:{violation}",
                    )
                nudge = format_linter_prompt(violation=violation, fix=fix)
                ctx.emit_event("verifier_rework_requested", {"attempt": self._rework_count})
                return StopGateDecision(
                    action="continue",
                    nudge_message=nudge,
                    reason="verifier_rework:read_after_write",
                )

        return StopGateDecision(action="allow", reason="verifier_passed")
