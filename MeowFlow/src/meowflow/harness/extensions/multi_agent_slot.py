"""Extension Slot 3: KV-Preserving Fork Subagent, Task DAG (Cycle Check), Blind Review & Host Mailbox."""

from __future__ import annotations

import copy
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from meowflow.domain.errors import PolicyDeniedError
from meowflow.domain.models import Message, Principal
from meowflow.domain.ports import ClockPort, SystemClock
from meowflow.domain.protocols import ToolSpec


class TaskNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str
    title: str
    status: Literal["pending", "in_progress", "completed", "failed"] = "pending"
    blocked_by: tuple[str, ...] = ()
    owner: str | None = None


class TaskDag:
    """Persistent Task DAG enforcing transitive cycle rejection and automatic downstream unblocking."""

    def __init__(self) -> None:
        self._tasks: dict[str, TaskNode] = {}

    def _creates_cycle(self, task_id: str, deps: Sequence[str]) -> bool:
        visited: set[str] = set()
        stack = list(deps)
        while stack:
            cur = stack.pop()
            if cur == task_id:
                return True
            if cur in visited:
                continue
            visited.add(cur)
            node = self._tasks.get(cur)
            if node is not None:
                stack.extend(node.blocked_by)
        return False

    def create_task(
        self,
        *,
        task_id: str,
        title: str,
        blocked_by: Sequence[str] = (),
        owner: str | None = None,
    ) -> TaskNode:
        if task_id in self._tasks:
            raise ValueError(f"Duplicate task_id '{task_id}'")
        for dep in blocked_by:
            if dep not in self._tasks:
                raise KeyError(f"Unknown dependency task '{dep}'")
        if self._creates_cycle(task_id, blocked_by):
            raise ValueError(f"Task '{task_id}' introduces a cycle in TaskDag")
        node = TaskNode(
            task_id=task_id,
            title=title,
            blocked_by=tuple(blocked_by),
            owner=owner,
        )
        self._tasks[task_id] = node
        return node

    def add_dependency(self, *, task_id: str, blocked_by_id: str) -> TaskNode:
        if task_id not in self._tasks or blocked_by_id not in self._tasks:
            raise KeyError("Both task_id and blocked_by_id must exist")
        if self._creates_cycle(task_id, [blocked_by_id]):
            raise ValueError(f"Adding dependency {task_id} -> {blocked_by_id} creates a cycle")
        node = self._tasks[task_id]
        if blocked_by_id not in node.blocked_by:
            node.blocked_by = (*node.blocked_by, blocked_by_id)
        return node

    def complete_task(self, task_id: str) -> list[str]:
        """Mark task completed and return newly unblocked downstream task IDs."""
        node = self._tasks[task_id]
        node.status = "completed"
        unblocked: list[str] = []
        for other in self._tasks.values():
            if (
                other.status == "pending"
                and task_id in other.blocked_by
                and all(self._tasks[d].status == "completed" for d in other.blocked_by)
            ):
                unblocked.append(other.task_id)
        return sorted(unblocked)

    def ready_tasks(self) -> list[TaskNode]:
        return [
            t
            for t in self._tasks.values()
            if t.status == "pending"
            and all(self._tasks[d].status == "completed" for d in t.blocked_by)
        ]


@dataclass(frozen=True, slots=True)
class ForkedSubagentContext:
    """KV-cache-preserving fork snapshot keeping byte-identical tool schemas with recursion lock."""

    child_principal: Principal
    messages: tuple[Message, ...]
    tools: tuple[ToolSpec, ...]
    forked_recursion_locked: bool = True


class KvPreservingForkSubagent:
    """Creates child subagent contexts reusing parent KV prefix while monotonically narrowing perms."""

    @staticmethod
    def fork(
        *,
        parent_principal: Principal,
        parent_messages: Sequence[Message],
        parent_tools: Sequence[ToolSpec],
        task_instruction: str,
        allowed_roles: tuple[str, ...] | None = None,
        allowed_scopes: tuple[str, ...] | None = None,
        max_depth: int = 2,
    ) -> ForkedSubagentContext:
        if parent_principal.delegation_depth >= max_depth:
            raise PolicyDeniedError(
                f"Subagent fork depth limit ({max_depth}) reached; recursive fork blocked.",
                rule_id="SUBAGENT_DEPTH_CAP",
            )
        child_principal = parent_principal.narrow_for_subagent(
            allowed_roles=allowed_roles,
            allowed_scopes=allowed_scopes,
            max_depth=max_depth,
        )
        # Preserve byte-identical tool schema tuple to keep parent KV prefix hot!
        frozen_tools = tuple(parent_tools)
        child_messages = (
            *tuple(copy.deepcopy(m) for m in parent_messages),
            Message(
                message_id=f"fork_task_{child_principal.delegation_depth}",
                role="user",
                content=f"<subagent_brief>{task_instruction}</subagent_brief>",
            ),
        )
        return ForkedSubagentContext(
            child_principal=child_principal,
            messages=child_messages,
            tools=frozen_tools,
            forked_recursion_locked=True,
        )


@dataclass(frozen=True, slots=True)
class ReviewerPosition:
    reviewer_id: str
    verdict: Literal["UPHOLD", "REJECT", "CONCEDE", "MISSED"]
    rationale: str


@dataclass(frozen=True, slots=True)
class BlindPanelOutcome:
    status: Literal["CONSENSUS_UPHOLD", "CONSENSUS_REJECT", "CONTESTED"]
    dispute_points: tuple[str, ...]
    positions: tuple[ReviewerPosition, ...]


class BlindReviewPanel:
    """Blind Review + Anonymous Cross-Rebuttal Panel acting as dispute locator (CONTESTED -> human)."""

    @staticmethod
    def adjudicate(positions: Sequence[ReviewerPosition]) -> BlindPanelOutcome:
        if not positions:
            raise ValueError("BlindReviewPanel requires at least one reviewer position")
        verdicts = {p.verdict for p in positions}
        if verdicts == {"UPHOLD"}:
            return BlindPanelOutcome(
                status="CONSENSUS_UPHOLD",
                dispute_points=(),
                positions=tuple(positions),
            )
        if verdicts == {"REJECT"}:
            return BlindPanelOutcome(
                status="CONSENSUS_REJECT",
                dispute_points=(),
                positions=tuple(positions),
            )
        # Disagreement is surfaced honestly as CONTESTED for human arbitration — never blind majority vote!
        disputes = tuple(f"{p.reviewer_id}({p.verdict}): {p.rationale}" for p in positions)
        return BlindPanelOutcome(
            status="CONTESTED",
            dispute_points=disputes,
            positions=tuple(positions),
        )


@dataclass(slots=True)
class HostOwnedMailbox:
    """Host-exclusively-consumed mailbox (NEVER exposed as check_inbox tool to LLM) + TeamClock tail."""

    clock: ClockPort = field(default_factory=SystemClock)
    _inboxes: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def post(self, *, recipient: str, sender: str, content: str) -> None:
        self._inboxes.setdefault(recipient, []).append(
            {
                "sender": sender,
                "content": content,
                "sent_at_utc": self.clock.now_utc().isoformat(),
            }
        )

    def drain_for_host(self, recipient: str) -> list[dict[str, Any]]:
        """Host drains pending mail before starting an agent turn."""
        return self._inboxes.pop(recipient, [])

    def format_team_clock_tail(self, *, elapsed_seconds: float, deadline_seconds: float) -> str:
        """Append shared TeamClock strictly to latest user tail (0 Prompt Cache break)."""
        return f"[TeamClock elapsed={elapsed_seconds:.1f}s / deadline={deadline_seconds:.1f}s]"
