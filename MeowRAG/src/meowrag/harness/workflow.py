"""Deterministic WorkflowRuntime with SHA-256 WorkflowJournal (Prevents interrupt() Double-Execution).

When a multi-step workflow pauses at an L2 HITL `WorkflowInterrupt` and resumes later,
already-committed steps are replayed straight from the SHA-256 verified journal instead
of re-executing external side-effect steps (fixes classic LangGraph interrupt() double-charge).
"""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from meowrag.security.approval import canonicalize_jcs


class WorkflowInterrupt(Exception):
    """Raised by a step to suspend execution cleanly awaiting HITL approval."""

    def __init__(self, *, step_name: str, ticket_id: str, reason: str) -> None:
        super().__init__(reason)
        self.step_name = step_name
        self.ticket_id = ticket_id
        self.reason = reason


@dataclass(frozen=True, slots=True)
class JournalEntry:
    step_name: str
    input_sha256: str
    output_sha256: str
    output: Any


@dataclass
class WorkflowJournal:
    run_id: str
    entries: dict[str, JournalEntry] = field(default_factory=dict)

    def record(self, step_name: str, step_input: Any, output: Any) -> JournalEntry:
        entry = JournalEntry(
            step_name=step_name,
            input_sha256=hashlib.sha256(canonicalize_jcs(step_input)).hexdigest(),
            output_sha256=hashlib.sha256(canonicalize_jcs(output)).hexdigest(),
            output=output,
        )
        self.entries[step_name] = entry
        return entry

    def get_verified(self, step_name: str, step_input: Any) -> tuple[bool, Any]:
        entry = self.entries.get(step_name)
        if entry is None:
            return False, None
        expected_in = hashlib.sha256(canonicalize_jcs(step_input)).hexdigest()
        actual_out = hashlib.sha256(canonicalize_jcs(entry.output)).hexdigest()
        if entry.input_sha256 != expected_in or entry.output_sha256 != actual_out:
            raise ValueError(f"WorkflowJournal integrity mismatch on step {step_name!r}.")
        return True, entry.output


StepFunc = Callable[[dict[str, Any]], Awaitable[Any]]


class WorkflowRuntime:
    """Executes deterministic workflow steps with SHA-256 journaled idempotent replay."""

    def __init__(self, journal: WorkflowJournal) -> None:
        self._journal = journal

    @property
    def journal(self) -> WorkflowJournal:
        return self._journal

    async def run_step(
        self,
        step_name: str,
        fn: StepFunc,
        *,
        step_input: dict[str, Any],
    ) -> Any:
        hit, cached = self._journal.get_verified(step_name, step_input)
        if hit:
            return cached
        output = await fn(step_input)
        self._journal.record(step_name, step_input, output)
        return output
