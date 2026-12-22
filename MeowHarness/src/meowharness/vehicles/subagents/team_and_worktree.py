"""Vehicle 5: Subagent Isolation (Isolated + KV-Fork), TaskDag, WorktreeManager, HostMailbox & BlindReview."""

from __future__ import annotations

import copy
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from meowharness.domain.errors import PolicyDeniedError
from meowharness.domain.models import Message, Principal
from meowharness.domain.ports import ClockPort, SystemClock
from meowharness.domain.protocols import ToolSpec


@dataclass(frozen=True, slots=True)
class SubagentLaunchContext:
    mode: Literal["isolated", "fork"]
    child_principal: Principal
    messages: tuple[Message, ...]
    tools: tuple[ToolSpec, ...]
    recursion_locked: bool = True


class SubagentIsolator:
    """Spawns isolated (disallowedTools preserving MCP) or KV-cache-preserving fork subagents."""

    @staticmethod
    def spawn_isolated(
        *,
        parent_principal: Principal,
        available_tools: Sequence[ToolSpec],
        brief: str,
        disallowed_tools: frozenset[str] = frozenset({"spawn_subagent", "remove_worktree"}),
        allowed_scopes: tuple[str, ...] = ("read",),
        max_depth: int = 2,
    ) -> SubagentLaunchContext:
        if parent_principal.delegation_depth >= max_depth:
            raise PolicyDeniedError(f"Subagent depth limit {max_depth} reached.", rule_id="SUBAGENT_DEPTH_CAP")
        child = parent_principal.narrow_for_subagent(allowed_scopes=allowed_scopes, max_depth=max_depth)
        # Prefer disallowedTools over explicit allowlist so mounted MCP tools are not accidentally stripped!
        filtered = tuple(t for t in available_tools if t.name not in disallowed_tools)
        return SubagentLaunchContext(
            mode="isolated",
            child_principal=child,
            messages=(Message(message_id="sub_brief", role="user", content=brief),),
            tools=filtered,
            recursion_locked=True,
        )

    @staticmethod
    def spawn_kv_fork(
        *,
        parent_principal: Principal,
        parent_messages: Sequence[Message],
        parent_tools: Sequence[ToolSpec],
        brief: str,
        allowed_scopes: tuple[str, ...] | None = None,
        max_depth: int = 2,
    ) -> SubagentLaunchContext:
        if parent_principal.delegation_depth >= max_depth:
            raise PolicyDeniedError(f"Fork depth limit {max_depth} reached.", rule_id="SUBAGENT_DEPTH_CAP")
        child = parent_principal.narrow_for_subagent(allowed_scopes=allowed_scopes, max_depth=max_depth)
        # Byte-identical tool schema tuple reuses parent KV cache prefix!
        return SubagentLaunchContext(
            mode="fork",
            child_principal=child,
            messages=(
                *tuple(copy.deepcopy(m) for m in parent_messages),
                Message(message_id="fork_brief", role="user", content=f"<subagent_brief>{brief}</subagent_brief>"),
            ),
            tools=tuple(parent_tools),
            recursion_locked=True,
        )


class TaskNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str
    title: str
    status: Literal["pending", "in_progress", "completed", "failed"] = "pending"
    blocked_by: tuple[str, ...] = ()


class TaskDag:
    def __init__(self) -> None:
        self._tasks: dict[str, TaskNode] = {}

    def _has_cycle(self, task_id: str, deps: Sequence[str]) -> bool:
        visited: set[str] = set()
        stack = list(deps)
        while stack:
            cur = stack.pop()
            if cur == task_id:
                return True
            if cur not in visited:
                visited.add(cur)
                if cur in self._tasks:
                    stack.extend(self._tasks[cur].blocked_by)
        return False

    def create(self, *, task_id: str, title: str, blocked_by: Sequence[str] = ()) -> TaskNode:
        if self._has_cycle(task_id, blocked_by):
            raise ValueError(f"Cycle detected adding task '{task_id}'")
        node = TaskNode(task_id=task_id, title=title, blocked_by=tuple(blocked_by))
        self._tasks[task_id] = node
        return node

    def add_dep(self, *, task_id: str, dep_id: str) -> None:
        if self._has_cycle(task_id, [dep_id]):
            raise ValueError(f"Cycle detected: {task_id} -> {dep_id}")
        node = self._tasks[task_id]
        if dep_id not in node.blocked_by:
            node.blocked_by = (*node.blocked_by, dep_id)

    def complete(self, task_id: str) -> list[str]:
        self._tasks[task_id].status = "completed"
        return sorted(
            t.task_id
            for t in self._tasks.values()
            if t.status == "pending"
            and task_id in t.blocked_by
            and all(self._tasks[d].status == "completed" for d in t.blocked_by)
        )


@dataclass(slots=True)
class WorktreeBinding:
    thread_id: str
    branch: str
    path: Path
    active: bool = True


class WorktreeManager:
    """Parallel branch isolator (explicitly NOT a security sandbox; host-only remove; Fail-Closed on broken binding)."""

    def __init__(self, base_dir: Path) -> None:
        self._base = base_dir.resolve()
        self._bindings: dict[str, WorktreeBinding] = {}

    def create_binding(self, *, thread_id: str, branch: str) -> WorktreeBinding:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", thread_id) or ".." in thread_id:
            raise PolicyDeniedError(f"Invalid thread_id '{thread_id}' (path traversal blocked).", rule_id="WORKTREE_INVALID_ID")
        wt_path = (self._base / f"wt_{thread_id}").resolve()
        if not wt_path.is_relative_to(self._base):
            raise PolicyDeniedError(f"Worktree path escapes base_dir for '{thread_id}'.", rule_id="WORKTREE_INVALID_ID")
        wt_path.mkdir(parents=True, exist_ok=True)
        binding = WorktreeBinding(thread_id=thread_id, branch=branch, path=wt_path, active=True)
        self._bindings[thread_id] = binding
        return binding

    def assert_healthy_binding(self, thread_id: str) -> WorktreeBinding:
        binding = self._bindings.get(thread_id)
        if binding is None or not binding.active or not binding.path.exists():
            raise PolicyDeniedError(
                f"Broken worktree binding for '{thread_id}' (fail-closed; refusing main-tree fallback).",
                rule_id="WORKTREE_BROKEN_BINDING",
            )
        return binding

    def remove_worktree(self, *, thread_id: str, caller_is_host: bool) -> bool:
        if not caller_is_host:
            raise PolicyDeniedError("remove_worktree is restricted to host runtime only.", rule_id="HOST_ONLY_OP")
        binding = self._bindings.pop(thread_id, None)
        if binding is None:
            return False
        binding.active = False
        return True


@dataclass(slots=True)
class HostOwnedMailbox:
    """Host-exclusively-consumed mailbox (never exposed as check_inbox tool) + TeamClock tail."""

    clock: ClockPort = field(default_factory=SystemClock)
    _queues: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def post(self, *, recipient: str, sender: str, message: str) -> None:
        self._queues.setdefault(recipient, []).append(
            {"sender": sender, "message": message, "ts": self.clock.now_utc().isoformat()}
        )

    def drain_for_host(self, recipient: str) -> list[dict[str, Any]]:
        return self._queues.pop(recipient, [])

    @staticmethod
    def team_clock_tail(elapsed_s: float, deadline_s: float) -> str:
        return f"[TeamClock elapsed={elapsed_s:.1f}s / deadline={deadline_s:.1f}s]"


@dataclass(frozen=True, slots=True)
class BlindReviewPosition:
    reviewer: str
    verdict: Literal["UPHOLD", "REJECT", "CONCEDE", "MISSED"]
    rationale: str


def adjudicate_blind_panel(positions: Sequence[BlindReviewPosition]) -> dict[str, Any]:
    verdicts = {p.verdict for p in positions}
    if verdicts == {"UPHOLD"}:
        return {"status": "CONSENSUS_UPHOLD", "disputes": []}
    if verdicts == {"REJECT"}:
        return {"status": "CONSENSUS_REJECT", "disputes": []}
    return {
        "status": "CONTESTED",
        "disputes": [f"{p.reviewer}({p.verdict}): {p.rationale}" for p in positions],
    }
