"""Per-run immutable options, RunScope isolation, typed RunContext[DepsT], and request envelopes."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.models import (
    Message,
    ModelResponse,
    Principal,
    RunEvent,
    StopReason,
    ToolCall,
    UsageMetrics,
)
from meowflow.domain.ports import DeterministicEnv
from meowflow.domain.protocols import ToolSpec

DepsT = TypeVar("DepsT")


class ResolvedRunOptions(BaseModel):
    """Frozen per-run options preventing concurrent shared-instance mutation races."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model: str = "frontier-default"
    max_steps: int = Field(default=5, ge=1, le=20)
    max_tokens: int = Field(default=1024, ge=16)
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    allowed_tools: tuple[str, ...] | None = None
    parallel_tool_calls: bool = False
    wrap_up_on_limit: bool = True
    stop_hook_block_cap: int = Field(default=3, ge=1, le=10)
    pause_turn_cap: int = Field(default=5, ge=1, le=10)


@dataclass(slots=True)
class RunScope:
    """Isolated container for unserializable live objects (never persisted into JSON checkpoints)."""

    abort_event: asyncio.Event = field(default_factory=asyncio.Event)
    steer_queue: asyncio.Queue[str] = field(default_factory=asyncio.Queue)
    events: list[RunEvent] = field(default_factory=list)
    aux_usage: list[UsageMetrics] = field(default_factory=list)

    def request_abort(self) -> None:
        self.abort_event.set()

    def is_aborted(self) -> bool:
        return self.abort_event.is_set()

    def enqueue_steer(self, instruction: str) -> None:
        self.steer_queue.put_nowait(instruction)

    def drain_steers(self) -> list[str]:
        items: list[str] = []
        while not self.steer_queue.empty():
            items.append(self.steer_queue.get_nowait())
        return items


@dataclass(slots=True)
class RunContext(Generic[DepsT]):
    """Typed dependency-injection context threaded through every CapabilityBus stage."""

    run_id: str
    thread_id: str
    principal: Principal
    deps: DepsT
    options: ResolvedRunOptions = field(default_factory=ResolvedRunOptions)
    env: DeterministicEnv = field(default_factory=DeterministicEnv)
    scope: RunScope = field(default_factory=RunScope)
    step: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def emit_event(self, event_type: str, payload: dict[str, Any] | None = None) -> RunEvent:
        evt = RunEvent(
            seq=len(self.scope.events) + 1,
            run_id=self.run_id,
            event_type=event_type,
            timestamp_utc=self.env.clock.now_utc(),
            payload=dict(payload or {}),
        )
        self.scope.events.append(evt)
        return evt


@dataclass(slots=True)
class ModelRequest:
    """Mutable per-step LLM request passed through the CapabilityBus onion middleware."""

    model: str
    provider: str
    messages: list[Message]
    tools: tuple[ToolSpec, ...] = ()
    allowed_tools: tuple[str, ...] | None = None
    tool_choice: str = "auto"
    max_tokens: int = 1024
    temperature: float | None = None
    response_format: type[BaseModel] | dict[str, Any] | None = None
    provider_options: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


ExecutionSurface = Literal["tool", "ptc", "subagent", "skill", "browser"]


@dataclass(slots=True)
class ToolExecutionRequest:
    """Unified invocation envelope ensuring every execution surface traverses ONE security spine."""

    call: ToolCall
    spec: ToolSpec
    idempotency_key: str | None = None
    surface: ExecutionSurface = "tool"
    metadata: dict[str, Any] = field(default_factory=dict)


class StopGateDecision(BaseModel):
    """Result returned by on_stop_gate hooks (allow exit vs nudge continuation)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Literal["allow", "continue", "limit"] = "allow"
    nudge_message: str = ""
    reason: str = ""


class AgentRunOutcome(BaseModel):
    """Structured final result of a bounded inner AgentLoop execution."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    thread_id: str
    stop_reason: StopReason
    steps_used: int
    final_message: Message | None = None
    messages: list[Message] = Field(default_factory=list)
    total_usage: UsageMetrics = Field(default_factory=UsageMetrics)
    events: list[RunEvent] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    parsed_output: Any = None
    last_response: ModelResponse | None = None
