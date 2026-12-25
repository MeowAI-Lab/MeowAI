"""Vehicle 5: Subagent Isolation (Isolated + KV-Fork), TaskDag, WorktreeManager, HostMailbox & BlindReview."""

from __future__ import annotations

import asyncio
import copy
import json
import os
import re
import subprocess
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from meowcore.journal import WorkflowJournal
from pydantic import BaseModel, ConfigDict

from meowharness.domain.errors import PolicyDeniedError
from meowharness.domain.models import Message, PermissionMode, Principal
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
    is_git_worktree: bool = False


class WorktreeManager:
    """Parallel branch isolator (explicitly NOT a security sandbox; host-only remove; Fail-Closed on broken binding)."""

    def __init__(self, base_dir: Path, *, repo_root: Path | None = None) -> None:
        self._base = base_dir.resolve()
        self._repo_root = repo_root.resolve() if repo_root is not None else None
        self._bindings: dict[str, WorktreeBinding] = {}

    def create_binding(self, *, thread_id: str, branch: str) -> WorktreeBinding:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", thread_id) or ".." in thread_id:
            raise PolicyDeniedError(f"Invalid thread_id '{thread_id}' (path traversal blocked).", rule_id="WORKTREE_INVALID_ID")
        wt_path = (self._base / f"wt_{thread_id}").resolve()
        if not wt_path.is_relative_to(self._base):
            raise PolicyDeniedError(f"Worktree path escapes base_dir for '{thread_id}'.", rule_id="WORKTREE_INVALID_ID")
        used_git = False
        if self._repo_root is not None and (self._repo_root / ".git").exists():
            self._base.mkdir(parents=True, exist_ok=True)
            proc = subprocess.run(
                ["git", "-C", str(self._repo_root), "worktree", "add", "-b", branch, str(wt_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            if proc.returncode != 0:
                raise PolicyDeniedError(
                    f"git worktree add failed for '{thread_id}' (fail-closed): {proc.stderr.strip()[:200]}",
                    rule_id="WORKTREE_GIT_ADD_FAILED",
                )
            used_git = True
        else:
            wt_path.mkdir(parents=True, exist_ok=True)
        binding = WorktreeBinding(
            thread_id=thread_id,
            branch=branch,
            path=wt_path,
            active=True,
            is_git_worktree=used_git,
        )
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
        if binding.is_git_worktree and self._repo_root is not None:
            subprocess.run(
                ["git", "-C", str(self._repo_root), "worktree", "remove", "--force", str(binding.path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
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


@dataclass(frozen=True, slots=True)
class FourPartSubagentBrief:
    """Enforces 4-part structured subagent brief: objective, scope, constraints, expected_output."""

    objective: str
    scope: str
    constraints: str
    expected_output: str

    def render(self) -> str:
        for fname, val in (
            ("objective", self.objective),
            ("scope", self.scope),
            ("constraints", self.constraints),
            ("expected_output", self.expected_output),
        ):
            if not val.strip():
                raise ValueError(f"Subagent 4-part brief missing non-empty '{fname}'.")
        return (
            f"Objective: {self.objective.strip()}\n"
            f"Scope: {self.scope.strip()}\n"
            f"Constraints: {self.constraints.strip()}\n"
            f"Expected Output: {self.expected_output.strip()}"
        )


class SubagentRunner:
    """Executable depth=1 isolated subagent runner (never inherits bypassPermissions; supports background=True)."""

    def __init__(
        self,
        *,
        executor_fn: Callable[[SubagentLaunchContext, PermissionMode], Awaitable[str]],
        hooks: Any | None = None,
    ) -> None:
        self._executor_fn = executor_fn
        self._hooks = hooks
        self._bg_tasks: dict[str, asyncio.Task[str]] = {}

    async def run(
        self,
        *,
        parent_principal: Principal,
        parent_mode: PermissionMode,
        available_tools: Sequence[ToolSpec],
        brief: FourPartSubagentBrief,
        allowed_scopes: tuple[str, ...] = ("read",),
        background: bool = False,
        task_id: str = "sub_1",
    ) -> str | asyncio.Task[str]:
        # Depth=1 non-recursive cap & NEVER inherit bypassPermissions!
        ctx = SubagentIsolator.spawn_isolated(
            parent_principal=parent_principal,
            available_tools=available_tools,
            brief=brief.render(),
            disallowed_tools=frozenset({"spawn_subagent", "remove_worktree", "check_inbox"}),
            allowed_scopes=allowed_scopes,
            max_depth=1,
        )
        # Contract: child NEVER inherits bypassPermissions from parent!
        child_mode = (
            PermissionMode.DEFAULT
            if parent_mode == PermissionMode.BYPASS_PERMISSIONS
            else parent_mode
        )

        async def _exec() -> str:
            if self._hooks is not None:
                from meowharness.vehicles.governance.hooks_and_plan import HookEvent

                await self._hooks.dispatch(
                    HookEvent.SUBAGENT_START,
                    {"task_id": task_id, "mode": child_mode.value, "depth": ctx.child_principal.delegation_depth},
                )
            try:
                return await self._executor_fn(ctx, child_mode)
            finally:
                if self._hooks is not None:
                    from meowharness.vehicles.governance.hooks_and_plan import HookEvent

                    await self._hooks.dispatch(HookEvent.SUBAGENT_STOP, {"task_id": task_id})

        if background:
            t: asyncio.Task[str] = asyncio.create_task(_exec())
            self._bg_tasks[task_id] = t
            return t
        return await _exec()


class DynamicWorkflowRunner:
    """Lightweight parallel workflow runner backed by `meowcore.journal.WorkflowJournal`."""

    def __init__(self, journal_dir: Path, run_id: str = "workflow") -> None:
        self._journal = WorkflowJournal(journal_dir, filename=f"{run_id}.journal.jsonl")

    async def run_parallel(
        self,
        tasks: Sequence[tuple[str, Callable[[], Awaitable[dict[str, Any]]]]],
    ) -> dict[str, dict[str, Any]]:
        completed = self._journal.load_all()
        results: dict[str, dict[str, Any]] = {}

        async def _one(name: str, fn: Callable[[], Awaitable[dict[str, Any]]]) -> tuple[str, dict[str, Any]]:
            skey = WorkflowJournal.semantic_key("dynamic_workflow", {"task": name})
            if skey in completed:
                return name, dict(completed[skey])
            out = await fn()
            self._journal.append(skey, dict(out))
            return name, dict(out)

        pairs = await asyncio.gather(*[_one(n, f) for n, f in tasks])
        for n, out in pairs:
            results[n] = out
        return results


class DispatcherStateController:
    """Optional single-writer `state.json` control plane for multi-worker harness teams."""

    def __init__(self, state_path: Path) -> None:
        self._path = state_path.resolve()
        self._lock = asyncio.Lock()

    async def update_state(self, patch: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            current: dict[str, Any] = {}
            if self._path.exists():
                current = dict(json.loads(self._path.read_text(encoding="utf-8")))
            current.update(patch)
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_suffix(".tmp")
            tmp.write_text(json.dumps(current, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, self._path)
            return current

    def read_state(self) -> dict[str, Any]:
        if not self._path.exists():
            return {}
        return dict(json.loads(self._path.read_text(encoding="utf-8")))
