"""3-Tier Zero-Deploy Dynamic Stop-Loss Control Plane (Ch 20 Runbook).

Tier 1: Global Kill Switch — halts execution immediately.
Tier 2: Per-Tool Capability Shedding — disables L2 write or costly tools while
        keeping L1 read-only knowledge retrieval 100% operational.
Tier 3: Forced Model Fallback / Human Escalation mode.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from meowcore.governance import StandardKillSwitchLevel

from meowwiki.domain.errors import KillSwitchActiveError, ToolSheddedError

_WIKI_WRITE_TOOLS: frozenset[str] = frozenset(
    {"wiki_propose_edit", "wiki_ingest_source", "wiki_retract_source", "wiki_autofix"}
)


@dataclass
class RuntimeControlPlane:
    kill_switch_active: bool = False
    kill_switch_level: str = StandardKillSwitchLevel.NORMAL.value
    kill_switch_reason: str = ""
    shedded_tools: set[str] = field(default_factory=set)
    forced_fallback_model: str | None = None
    force_human_escalation: bool = False

    def activate_kill_switch(self, reason: str) -> None:
        self.kill_switch_active = True
        self.kill_switch_level = StandardKillSwitchLevel.GLOBAL_KILL.value
        self.kill_switch_reason = reason

    def deactivate_kill_switch(self) -> None:
        self.kill_switch_active = False
        self.kill_switch_level = StandardKillSwitchLevel.NORMAL.value
        self.kill_switch_reason = ""
        self.force_human_escalation = False
        self.shedded_tools.difference_update(_WIKI_WRITE_TOOLS)

    def apply_standard_level(
        self,
        level: StandardKillSwitchLevel,
        reason: str = "",
        *,
        shed_lanes: list[str] | None = None,
    ) -> None:
        """Apply unified MeowCore KillSwitchLevel directly to this authoritative control plane."""
        if level == StandardKillSwitchLevel.NORMAL:
            self.deactivate_kill_switch()
            if shed_lanes is not None:
                self.shedded_tools.clear()
            return
        if level == StandardKillSwitchLevel.GLOBAL_KILL:
            self.activate_kill_switch(reason or "global_kill")
            return
        self.kill_switch_active = False
        self.kill_switch_level = level.value
        self.kill_switch_reason = reason or level.value
        if shed_lanes:
            for lane in shed_lanes:
                if lane.strip():
                    self.shedded_tools.add(lane.strip())
        else:
            self.shedded_tools.update(_WIKI_WRITE_TOOLS)
        self.force_human_escalation = level == StandardKillSwitchLevel.DEGRADED_READ_ONLY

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
