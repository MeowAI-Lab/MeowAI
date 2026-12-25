"""4 protocol-isomorphic deterministic test doubles: ScriptedLLM/Tool/Sandbox/Approver."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from meowflow.domain.errors import (
    ApprovalRequiredError,
    ReceiptVerificationError,
    ToolResultEnvelope,
)
from meowflow.domain.models import (
    ApprovalDecisionType,
    ApprovalResolution,
    Message,
    ModelResponse,
    Principal,
)
from meowflow.domain.ports import DeterministicEnv, sha256_hex
from meowflow.domain.protocols import ToolSpec


@dataclass(slots=True)
class RecordedLLMCall:
    """Full recorded invocation captured by ScriptedLLM for cache & prompt assertions."""

    model: str
    messages: tuple[Message, ...]
    tools: tuple[ToolSpec, ...]
    allowed_tools: tuple[str, ...] | None
    tool_choice: str
    max_tokens: int
    temperature: float | None
    metadata: dict[str, Any]


class ScriptedLLM:
    """Protocol-isomorphic, scripted, input-recording, fault-injectable LLM test double."""

    def __init__(
        self,
        responses: Sequence[ModelResponse | BaseException],
        *,
        provider_name: str = "scripted",
        chars_per_token: int = 4,
    ) -> None:
        self._provider_name = provider_name
        self._chars_per_token = max(1, chars_per_token)
        self._queue: deque[ModelResponse | BaseException] = deque(responses)
        self.recorded_calls: list[RecordedLLMCall] = []

    @property
    def provider_name(self) -> str:
        return self._provider_name

    async def count_input_tokens(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
    ) -> int:
        del model
        total_chars = sum(len(m.content) for m in messages) + sum(
            len(t.name) + len(t.description) for t in tools
        )
        return max(1, (total_chars + self._chars_per_token - 1) // self._chars_per_token)

    async def generate(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
        allowed_tools: Sequence[str] | None = None,
        tool_choice: str = "auto",
        max_tokens: int = 1024,
        temperature: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ModelResponse:
        self.recorded_calls.append(
            RecordedLLMCall(
                model=model,
                messages=tuple(messages),
                tools=tuple(tools),
                allowed_tools=tuple(allowed_tools) if allowed_tools is not None else None,
                tool_choice=tool_choice,
                max_tokens=max_tokens,
                temperature=temperature,
                metadata=dict(metadata or {}),
            )
        )
        if not self._queue:
            raise RuntimeError("ScriptedLLM exhausted all scripted responses")
        outcome = self._queue.popleft()
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


@dataclass(slots=True)
class RecordedToolCall:
    arguments: dict[str, Any]
    principal: Principal
    idempotency_key: str | None


class ScriptedTool:
    """Deterministic tool test double supporting queued outcomes, handlers, and idempotency."""

    def __init__(
        self,
        spec: ToolSpec,
        outcomes: Sequence[ToolResultEnvelope | BaseException] = (),
        *,
        handler: Callable[[dict[str, Any], Principal, str | None], ToolResultEnvelope]
        | None = None,
    ) -> None:
        self._spec = spec
        self._queue: deque[ToolResultEnvelope | BaseException] = deque(outcomes)
        self._handler = handler
        self.recorded_calls: list[RecordedToolCall] = []
        self._idempotent_cache: dict[str, ToolResultEnvelope] = {}

    @property
    def spec(self) -> ToolSpec:
        return self._spec

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        self.recorded_calls.append(
            RecordedToolCall(
                arguments=dict(arguments),
                principal=principal,
                idempotency_key=idempotency_key,
            )
        )
        if idempotency_key and idempotency_key in self._idempotent_cache:
            return self._idempotent_cache[idempotency_key]

        if self._queue:
            outcome = self._queue.popleft()
            if isinstance(outcome, BaseException):
                raise outcome
            result = outcome
        elif self._handler is not None:
            result = self._handler(dict(arguments), principal, idempotency_key)
        else:
            result = ToolResultEnvelope.success(
                {"tool": self._spec.name, "arguments": dict(arguments)},
                idempotency_key=idempotency_key,
            )

        if idempotency_key and result.ok:
            self._idempotent_cache[idempotency_key] = result
        return result


@dataclass(slots=True)
class RecordedSandboxCommand:
    argv: tuple[str, ...]
    cwd: str
    timeout_seconds: float


class ScriptedSandbox:
    """Deterministic OpenEnv + argv-exec sandbox double for offline tests."""

    def __init__(
        self,
        exec_outcomes: Sequence[dict[str, Any] | BaseException] = (),
        *,
        backend_name: str = "scripted_sandbox",
    ) -> None:
        self._backend_name = backend_name
        self._queue: deque[dict[str, Any] | BaseException] = deque(exec_outcomes)
        self.recorded_commands: list[RecordedSandboxCommand] = []
        self.reset_count = 0
        self.closed = False
        self._step_history: list[dict[str, Any]] = []

    @property
    def backend_name(self) -> str:
        return self._backend_name

    async def reset(self) -> dict[str, Any]:
        self.reset_count += 1
        self.closed = False
        self._step_history.clear()
        return {"status": "ready", "reset_count": self.reset_count}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        if self.closed:
            raise RuntimeError("ScriptedSandbox already closed")
        self._step_history.append(dict(action))
        return {"ok": True, "step_index": len(self._step_history), "action": dict(action)}

    async def state(self) -> dict[str, Any]:
        return {
            "backend": self._backend_name,
            "closed": self.closed,
            "steps": len(self._step_history),
            "commands": len(self.recorded_commands),
        }

    async def close(self) -> None:
        self.closed = True

    async def exec_shell(
        self,
        argv: Sequence[str],
        *,
        cwd: str = ".",
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        if self.closed:
            raise RuntimeError("ScriptedSandbox already closed")
        self.recorded_commands.append(
            RecordedSandboxCommand(
                argv=tuple(argv),
                cwd=cwd,
                timeout_seconds=timeout_seconds,
            )
        )
        if not self._queue:
            return {"exit_code": 0, "stdout": "", "stderr": ""}
        outcome = self._queue.popleft()
        if isinstance(outcome, BaseException):
            raise outcome
        return dict(outcome)

    async def export_artifact(self, path: str) -> bytes:
        return f"scripted_artifact:{path}".encode()


@dataclass(slots=True)
class _TicketRecord:
    ticket_id: str
    run_id: str
    tool_name: str
    arguments: dict[str, Any]
    action_digest: str
    principal: Principal
    resolution: ApprovalResolution | None = None
    consumed: bool = False


class ScriptedApprover:
    """Deterministic HITL approval broker verifying action_digest immutability & single use."""

    def __init__(
        self,
        *,
        env: DeterministicEnv | None = None,
        auto_decisions: dict[str, ApprovalDecisionType] | None = None,
    ) -> None:
        self._env = env or DeterministicEnv.deterministic(namespace="apv")
        self._auto_decisions = dict(auto_decisions or {})
        self._tickets: dict[str, _TicketRecord] = {}
        self.requested_ticket_ids: list[str] = []

    async def request_approval(
        self,
        *,
        run_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        action_digest: str,
        principal: Principal,
    ) -> str:
        expected_digest = sha256_hex({"tool_name": tool_name, "arguments": arguments})
        if action_digest != expected_digest:
            raise ReceiptVerificationError(
                "Submitted action_digest does not match canonical tool arguments",
                error_code="DIGEST_MISMATCH",
            )
        ticket_id = self._env.id_gen.next_id("ticket")
        self._tickets[ticket_id] = _TicketRecord(
            ticket_id=ticket_id,
            run_id=run_id,
            tool_name=tool_name,
            arguments=dict(arguments),
            action_digest=action_digest,
            principal=principal,
        )
        self.requested_ticket_ids.append(ticket_id)
        if tool_name in self._auto_decisions:
            decision = self._auto_decisions[tool_name]
            await self.resolve_approval(
                ticket_id=ticket_id,
                resolution=ApprovalResolution(
                    ticket_id=ticket_id,
                    decision=decision,
                    approver_id="scripted_approver",
                    reason="auto-scripted decision",
                ),
            )
        return ticket_id

    async def resolve_approval(
        self,
        *,
        ticket_id: str,
        resolution: ApprovalResolution,
    ) -> ApprovalResolution:
        record = self._tickets.get(ticket_id)
        if record is None:
            raise ReceiptVerificationError(
                f"Unknown approval ticket '{ticket_id}'",
                error_code="UNKNOWN_TICKET",
            )
        if resolution.decision == ApprovalDecisionType.EDIT:
            if resolution.edited_arguments is None:
                raise ReceiptVerificationError(
                    "EDIT approval decision must supply edited_arguments",
                    error_code="MISSING_EDITED_ARGS",
                )
            record.arguments = dict(resolution.edited_arguments)
            record.action_digest = sha256_hex(
                {"tool_name": record.tool_name, "arguments": record.arguments}
            )
        record.resolution = resolution
        return resolution

    def consume_for_execution(
        self,
        *,
        ticket_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> ApprovalResolution:
        """Enforce post-approval parameter immutability and single-use consumption."""
        record = self._tickets.get(ticket_id)
        if record is None or record.resolution is None:
            raise ApprovalRequiredError(
                f"Ticket '{ticket_id}' has not been approved",
                ticket_id=ticket_id,
                action_digest=sha256_hex({"tool_name": tool_name, "arguments": arguments}),
            )
        if record.consumed:
            raise ReceiptVerificationError(
                f"Approval ticket '{ticket_id}' was already consumed (replay blocked)",
                error_code="RECEIPT_REPLAY",
            )
        actual_digest = sha256_hex({"tool_name": tool_name, "arguments": arguments})
        if actual_digest != record.action_digest:
            raise ReceiptVerificationError(
                "Arguments mutated after approval (action_digest mismatch)",
                error_code="ARGS_MUTATED_AFTER_APPROVAL",
            )
        if record.resolution.decision not in (
            ApprovalDecisionType.APPROVE,
            ApprovalDecisionType.EDIT,
        ):
            raise ReceiptVerificationError(
                f"Approval ticket '{ticket_id}' was not approved (decision={record.resolution.decision})",
                error_code="APPROVAL_REJECTED",
            )
        record.consumed = True
        return record.resolution
