"""Vehicle 3A: 10 Lifecycle Deterministic Hooks & 6-Mode PlanMode <-> ActMode Controller."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from meowcore.tombstone_store import SqliteTombstoneRecordStore
from pydantic import BaseModel, ConfigDict

from meowharness.domain.errors import HookBlockedError, PolicyDeniedError
from meowharness.domain.models import PermissionMode, PermissionTier
from meowharness.domain.ports import sha256_hex
from meowharness.domain.protocols import ToolSpec


class HookEvent(StrEnum):
    """All 10 deterministic Claude-Code / Codex lifecycle hooks."""

    SESSION_START = "SessionStart"
    USER_PROMPT_SUBMIT = "UserPromptSubmit"
    PRE_TOOL_USE = "PreToolUse"
    POST_TOOL_USE = "PostToolUse"
    POST_TOOL_USE_FAILURE = "PostToolUseFailure"
    PERMISSION_REQUEST = "PermissionRequest"
    PRE_COMPACT = "PreCompact"
    SUBAGENT_START = "SubagentStart"
    SUBAGENT_STOP = "SubagentStop"
    STOP = "Stop"


class HookOutcome(BaseModel):
    """Dual exit-code contract: exit 0 (+hookSpecificOutput) vs exit 2 (hard block w/ stderr feedback)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    exit_code: Literal[0, 2] = 0
    stderr: str = ""
    additional_context: str = ""
    updated_input: dict[str, Any] | None = None
    defer: bool = False


HookHandlerFn = Callable[[dict[str, Any]], Awaitable[HookOutcome] | HookOutcome]


_HOOK_TAG_RE = re.compile(r"<(/?)\s*hook_context\b([^>]*)>", re.IGNORECASE)


def escape_hook_context(raw_text: str) -> str:
    """Bijectively escape <hook_context> tags (case-insensitive, with attributes) to neutralize tag spoofing."""
    escaped_amps = raw_text.replace("&", "&amp;")
    return _HOOK_TAG_RE.sub(lambda m: f"&lt;{m.group(1)}hook_context{m.group(2)}&gt;", escaped_amps)


@dataclass(slots=True)
class RegisteredHook:
    hook_id: str
    event: HookEvent
    handler: HookHandlerFn
    timeout_seconds: float = 5.0
    on_failure: Literal["block", "warn"] = "block"
    once: bool = False
    _fired: bool = False


class HookEngine:
    """Deterministic 10-event Hook runtime with exit-2 hard block, fail-closed timeout & durable tombstones."""

    def __init__(
        self,
        *,
        stop_hook_block_cap: int = 3,
        sqlite_path: str | Path | None = None,
        backing_store: SqliteTombstoneRecordStore | None = None,
    ) -> None:
        self._hooks: list[RegisteredHook] = []
        self.stop_hook_block_cap = stop_hook_block_cap
        self._post_tool_tombstones: set[str] = set()
        self._owns_store = backing_store is None and sqlite_path is not None
        self._store: SqliteTombstoneRecordStore | None = (
            backing_store
            if backing_store is not None
            else (SqliteTombstoneRecordStore(sqlite_path) if sqlite_path is not None else None)
        )
        self.stop_blocks_count: int = 0

    def close(self) -> None:
        if self._owns_store and self._store is not None:
            self._store.close()

    def register(
        self,
        *,
        hook_id: str,
        event: HookEvent,
        handler: HookHandlerFn,
        timeout_seconds: float = 5.0,
        on_failure: Literal["block", "warn"] = "block",
        once: bool = False,
    ) -> None:
        self._hooks.append(
            RegisteredHook(
                hook_id=hook_id,
                event=event,
                handler=handler,
                timeout_seconds=timeout_seconds,
                on_failure=on_failure,
                once=once,
            )
        )

    def reset_for_run(self) -> None:
        """Reset per-run counters and once-flags so prior runs never poison subsequent runs."""
        self.stop_blocks_count = 0
        for hook in self._hooks:
            hook._fired = False

    async def dispatch(
        self,
        event: HookEvent,
        payload: dict[str, Any],
        *,
        dedup_call_id: str | None = None,
    ) -> list[HookOutcome]:
        if event == HookEvent.POST_TOOL_USE and dedup_call_id:
            if dedup_call_id in self._post_tool_tombstones:
                return []
            if self._store is not None:
                already_marked = await asyncio.to_thread(
                    self._store.has_dedup_marker,
                    namespace="post_tool_use",
                    marker_id=dedup_call_id,
                ) if hasattr(self._store, "has_dedup_marker") else False
                if already_marked:
                    self._post_tool_tombstones.add(dedup_call_id)
                    return []

        outcomes: list[HookOutcome] = []
        for hook in self._hooks:
            if hook.event != event:
                continue
            if hook.once and hook._fired:
                continue
            try:
                raw = hook.handler(dict(payload))
                if asyncio.iscoroutine(raw) or isinstance(raw, Awaitable):
                    outcome = await asyncio.wait_for(raw, timeout=hook.timeout_seconds)
                else:
                    outcome = raw
            except TimeoutError as exc:
                if hook.on_failure == "block":
                    raise HookBlockedError(
                        hook.hook_id,
                        f"Hook timed out after {hook.timeout_seconds}s (fail-closed).",
                    ) from exc
                continue
            except Exception as exc:  # noqa: BLE001
                if hook.on_failure == "block":
                    raise HookBlockedError(
                        hook.hook_id,
                        f"Hook raised {type(exc).__name__}: {exc}",
                    ) from exc
                continue
            hook._fired = True
            if outcome.exit_code == 2:
                if event == HookEvent.STOP:
                    self.stop_blocks_count += 1
                raise HookBlockedError(hook.hook_id, outcome.stderr)
            outcomes.append(outcome)

        if event == HookEvent.POST_TOOL_USE and dedup_call_id:
            if self._store is not None:
                newly_marked = await asyncio.to_thread(
                    self._store.mark_dedup_once,
                    namespace="post_tool_use",
                    marker_id=dedup_call_id,
                )
                if not newly_marked:
                    self._post_tool_tombstones.add(dedup_call_id)
                    return []
            self._post_tool_tombstones.add(dedup_call_id)
        return outcomes


@dataclass(slots=True)
class ApprovedPlanRecord:
    plan_text: str
    plan_hash: str
    revision: int
    approved_by: str | None = None


class PlanModeController:
    """6-mode permission & PlanMode <-> ActMode state machine with physical write removal & plan_hash lock."""

    def __init__(
        self,
        *,
        mode: PermissionMode = PermissionMode.DEFAULT,
        initial_mode: PermissionMode | None = None,
        plan_model: str = "plan-reasoner",
        act_model: str = "act-coder",
        in_isolated_sandbox: bool = False,
    ) -> None:
        effective_mode = initial_mode if initial_mode is not None else mode
        self.in_isolated_sandbox = in_isolated_sandbox
        self._mode: PermissionMode = PermissionMode.DEFAULT
        self.mode = effective_mode
        self.plan_model = plan_model
        self.act_model = act_model
        self.current_plan: ApprovedPlanRecord | None = None
        self._revision: int = 0
        self.auto_consecutive_blocks: int = 0
        self.auto_total_blocks: int = 0
        self.history: list[str] = [self._mode.value]

    @property
    def mode(self) -> PermissionMode:
        return self._mode

    @mode.setter
    def mode(self, value: PermissionMode) -> None:
        if value == PermissionMode.BYPASS_PERMISSIONS and not self.in_isolated_sandbox:
            raise PolicyDeniedError(
                "bypassPermissions mode is ONLY permitted inside an L2/L3 isolated sandbox.",
                rule_id="BYPASS_OUTSIDE_SANDBOX_DENY",
            )
        self._mode = value

    def active_model(self) -> str:
        """Separate Plan reasoning model vs Act execution model binding."""
        return self.plan_model if self.mode == PermissionMode.PLAN else self.act_model

    def filter_tools_for_mode(self, tools: Sequence[ToolSpec]) -> tuple[ToolSpec, ...]:
        """Physically strip ALL mutating/write tools when in PlanMode!"""
        if self.mode == PermissionMode.PLAN:
            return tuple(
                t for t in tools if t.permission_tier == PermissionTier.L0_READ and not t.mutates_workspace
            )
        return tuple(tools)

    def submit_plan_draft(self, plan_text: str) -> ApprovedPlanRecord:
        self._revision += 1
        rec = ApprovedPlanRecord(
            plan_text=plan_text,
            plan_hash=sha256_hex(plan_text),
            revision=self._revision,
            approved_by=None,
        )
        self.current_plan = rec
        return rec

    def approve_plan_and_enter_act(
        self,
        *,
        expected_plan_hash: str,
        approver_id: str,
        target_mode: PermissionMode = PermissionMode.ACCEPT_EDITS,
    ) -> ApprovedPlanRecord:
        if self.current_plan is None:
            raise PolicyDeniedError("No plan draft submitted to approve.", rule_id="PLAN_MISSING")
        if self.current_plan.plan_hash != expected_plan_hash:
            raise PolicyDeniedError(
                "Plan text mutated since review (plan_hash mismatch); approval revoked.",
                rule_id="PLAN_HASH_MISMATCH",
            )
        if target_mode == PermissionMode.BYPASS_PERMISSIONS and not self.in_isolated_sandbox:
            raise PolicyDeniedError(
                "Cannot enter bypassPermissions outside an isolated sandbox.",
                rule_id="BYPASS_OUTSIDE_SANDBOX_DENY",
            )
        self.current_plan.approved_by = approver_id
        self.mode = target_mode
        self.history.append(target_mode.value)
        return self.current_plan

    def assert_plan_unchanged(self, current_plan_text: str) -> None:
        """AgendaTaskManager intent-hash check: any edit bumps revision and revokes prior approval!"""
        if self.current_plan is None or self.current_plan.approved_by is None:
            raise PolicyDeniedError("No approved plan active.", rule_id="PLAN_UNAPPROVED")
        if sha256_hex(current_plan_text) != self.current_plan.plan_hash:
            self.current_plan.approved_by = None
            self.mode = PermissionMode.PLAN
            raise PolicyDeniedError(
                "Approved plan was modified on disk; approval revoked and mode reverted to PLAN.",
                rule_id="PLAN_TAMPERED_REVOKED",
            )

    def record_auto_mode_block(self) -> bool:
        """Auto-mode circuit breaker: 3 consecutive or 20 total blocks revert safely to DEFAULT."""
        self.auto_consecutive_blocks += 1
        self.auto_total_blocks += 1
        if self.auto_consecutive_blocks >= 3 or self.auto_total_blocks >= 20:
            self.mode = PermissionMode.DEFAULT
            self.history.append("default(auto_breaker)")
            return True
        return False

    def record_auto_mode_allow(self) -> None:
        self.auto_consecutive_blocks = 0
