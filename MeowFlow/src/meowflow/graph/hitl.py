"""Zero-side-effect interrupt() gate, 4 HITL resume decisions, and Time-Travel drift guard."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict

from meowflow.domain.errors import MeowFlowError, WorkflowBlockedError
from meowflow.domain.models import ApprovalDecisionType
from meowflow.domain.ports import sha256_hex


class ZeroSideEffectGateViolationError(MeowFlowError):
    """Raised if a node calls interrupt() AFTER executing a non-idempotent side effect.

    Enforces the LangGraph replay invariant: resuming an interrupt re-executes the gate
    node from line 1, so side effects MUST live in a downstream idempotent node.
    """

    def __init__(self, node_name: str, side_effect_count: int) -> None:
        super().__init__(
            f"Node '{node_name}' called interrupt() after {side_effect_count} side effect(s); "
            "place interrupt() on line 1 of a zero-side-effect gate node.",
            error_code="INTERRUPT_AFTER_SIDE_EFFECT",
            hint="Split side effects into a downstream idempotent node after the approval gate.",
            retryable=False,
        )


@dataclass(slots=True)
class InterruptSignal(Exception):
    """Control-flow signal pausing durable graph execution for human or external input."""

    payload: dict[str, Any]
    ticket_id: str
    action_digest: str


class ResumeCommand(BaseModel):
    """Structured HITL resumption command supporting Approve / Edit / Reject / Respond."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ticket_id: str
    decision: ApprovalDecisionType
    approver_id: str = "operator"
    edited_arguments: dict[str, Any] | None = None
    response_text: str | None = None
    reason: str = ""
    assignment_version: int = 1


class TimeTravelGuard:
    """Validates graph topology stability and clean side-effect lineage before time-travel/fork."""

    @staticmethod
    def compute_topology_hash(
        *,
        nodes: list[str],
        edges: list[tuple[str, str]],
        conditional_sources: list[str],
    ) -> str:
        canonical = {
            "nodes": sorted(nodes),
            "edges": sorted([list(edge) for edge in edges]),
            "conditional_sources": sorted(conditional_sources),
        }
        return sha256_hex(canonical)

    @staticmethod
    def assert_time_travel_matches_snapshot(
        *,
        current_topology_hash: str,
        snapshot_topology_hash: str,
        lineage_blocked: bool,
        thread_id: str,
    ) -> None:
        if lineage_blocked:
            raise WorkflowBlockedError(
                f"Cannot time-travel or fork thread '{thread_id}' because its side-effect lineage is blocked"
            )
        if current_topology_hash != snapshot_topology_hash:
            raise WorkflowBlockedError(
                f"Time-travel rejected for thread '{thread_id}': graph topology drifted "
                f"(snapshot={snapshot_topology_hash[:12]}, current={current_topology_hash[:12]})"
            )
