"""4 deterministic offline test doubles: ScriptedLLM, ScriptedTool, ScriptedSandbox & ScriptedVerifier."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from meowharness.domain.errors import ToolResultEnvelope
from meowharness.domain.models import Message, ModelResponse, Principal, VerifierStatus
from meowharness.domain.protocols import ToolSpec, VerifierResult


@dataclass(slots=True)
class RecordedLLMCall:
    model: str
    messages: tuple[Message, ...]
    tools: tuple[ToolSpec, ...]
    allowed_tools: tuple[str, ...] | None
    tool_choice: str
    max_tokens: int
    temperature: float | None
    metadata: dict[str, Any]


class ScriptedLLM:
    def __init__(
        self,
        responses: Sequence[ModelResponse | BaseException],
        *,
        provider_name: str = "scripted",
    ) -> None:
        self._provider_name = provider_name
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
        chars = sum(len(m.content) for m in messages) + sum(
            len(t.name) + len(t.description) for t in tools
        )
        return max(1, (chars + 3) // 4)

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
            raise RuntimeError("ScriptedLLM exhausted all queued responses")
        item = self._queue.popleft()
        if isinstance(item, BaseException):
            raise item
        return item


class ScriptedTool:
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
        self.calls: list[dict[str, Any]] = []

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
        self.calls.append({"arguments": dict(arguments), "idempotency_key": idempotency_key})
        if self._queue:
            item = self._queue.popleft()
            if isinstance(item, BaseException):
                raise item
            return item
        if self._handler is not None:
            return self._handler(dict(arguments), principal, idempotency_key)
        return ToolResultEnvelope.success({"tool": self._spec.name, "arguments": dict(arguments)})


class ScriptedSandbox:
    def __init__(self, outputs: Sequence[dict[str, Any]] = ()) -> None:
        self._queue: deque[dict[str, Any]] = deque(outputs)
        self.commands: list[tuple[str, ...]] = []
        self.closed = False

    @property
    def backend_name(self) -> str:
        return "scripted_sandbox"

    async def reset(self) -> dict[str, Any]:
        self.closed = False
        return {"status": "ready"}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        if self.closed:
            raise RuntimeError("ScriptedSandbox closed")
        return {"ok": True, "action": action}

    async def state(self) -> dict[str, Any]:
        return {"backend": self.backend_name, "closed": self.closed, "commands": len(self.commands)}

    async def close(self) -> None:
        self.closed = True

    async def exec_shell(
        self,
        argv: Sequence[str],
        *,
        cwd: str = ".",
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        del cwd, timeout_seconds
        if self.closed:
            raise RuntimeError("ScriptedSandbox closed")
        self.commands.append(tuple(argv))
        if self._queue:
            return dict(self._queue.popleft())
        return {"exit_code": 0, "stdout": "", "stderr": ""}


class ScriptedVerifier:
    def __init__(self, results: Sequence[VerifierResult]) -> None:
        self._queue: deque[VerifierResult] = deque(results)
        self.invocations = 0

    async def verify(
        self,
        *,
        workspace_mutated: bool,
        messages: Sequence[Message],
        context: dict[str, Any],
    ) -> VerifierResult:
        del workspace_mutated, messages, context
        self.invocations += 1
        if not self._queue:
            return VerifierResult(status=VerifierStatus.ACHIEVED, passed=True, summary="All checks passed")
        return self._queue.popleft()
