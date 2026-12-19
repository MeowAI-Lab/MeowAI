"""3-Tier Zero-Deploy Dynamic Stop-Loss Control Plane (Ch 20 Runbook).

Tier 1: Global Kill Switch — halts execution immediately.
Tier 2: Per-Tool Capability Shedding — disables L2 write or costly tools while
        keeping L1 read-only knowledge retrieval 100% operational.
Tier 3: Forced Model Fallback / Human Escalation mode.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from meowwiki.domain.errors import KillSwitchActiveError, ToolSheddedError


@dataclass
class RuntimeControlPlane:
    kill_switch_active: bool = False
    kill_switch_reason: str = ""
    shedded_tools: set[str] = field(default_factory=set)
    forced_fallback_model: str | None = None
    force_human_escalation: bool = False

    def activate_kill_switch(self, reason: str) -> None:
        self.kill_switch_active = True
        self.kill_switch_reason = reason

    def deactivate_kill_switch(self) -> None:
        self.kill_switch_active = False
        self.kill_switch_reason = ""

    def shed_tool(self, tool_name: str) -> None:
        self.shedded_tools.add(tool_name)

    def restore_tool(self, tool_name: str) -> None:
        self.shedded_tools.discard(tool_name)

    def assert_service_available(self) -> None:
        if self.kill_switch_active:
            raise KillSwitchActiveError(
                f"Global kill switch active: {self.kill_switch_reason or 'maintenance'}"
            )

    def assert_tool_available(self, tool_name: str) -> None:
        self.assert_service_available()
        if tool_name in self.shedded_tools:
            raise ToolSheddedError(tool_name)

    def filter_allowed_tools(self, candidate_tools: list[str]) -> list[str]:
        return [t for t in candidate_tools if t not in self.shedded_tools]
