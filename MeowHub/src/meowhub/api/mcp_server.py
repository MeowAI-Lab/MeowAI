"""FastMCP 2.x Multi-Harness Platform Control Server (read auto-allow; write explicit approval)."""

from __future__ import annotations

from typing import Any

from meowhub.config import HubSettings
from meowhub.models import HarnessKind, KillSwitchLevel
from meowhub.runtime import MeowHubRuntime


def build_mcp_server(runtime: MeowHubRuntime | None = None) -> Any:
    from fastmcp import FastMCP

    rt = runtime or MeowHubRuntime(HubSettings())
    mcp = FastMCP("meowhub-platform-gateway")

    @mcp.tool()
    async def hub_list_sessions() -> dict[str, Any]:
        """List all hosted multi-harness sessions with sandbox isolation status and exact USD spend."""
        return {"sessions": [s.model_dump() for s in rt.list_sessions()]}

    @mcp.tool()
    async def hub_get_team_chargeback(org_id: str = "org-default") -> dict[str, Any]:
        """Retrieve 7-dimensional FinOps Chargeback report (LLM tokens + Sandbox compute TCO)."""
        return rt.finops.chargeback_report(org_id=org_id)

    @mcp.tool()
    async def hub_launch_hosted_session(
        *,
        harness_kind: str,
        team_id: str = "platform-team",
        principal_id: str = "usr_lead_eng",
        human_approved: bool = False,
    ) -> dict[str, Any]:
        """Provision a zero-credential sandbox & launch a hosted HarnessV1 session (requires approval)."""
        if not human_approved:
            return {
                "ok": False,
                "status": "approval_required",
                "message": "Write tool hub_launch_hosted_session requires human_approved=True",
            }
        rec = await rt.create_hosted_session(
            principal_id=principal_id,
            team_id=team_id,
            harness_kind=HarnessKind(harness_kind),
        )
        return {"ok": True, "session": rt.summarize_session(rec.session_id).model_dump()}

    @mcp.tool()
    async def hub_set_kill_switch(
        *,
        level: str,
        reason: str,
        human_approved: bool = False,
    ) -> dict[str, Any]:
        """Toggle 3-level platform Kill Switch (requires explicit human_approved=True)."""
        if not human_approved:
            return {
                "ok": False,
                "status": "approval_required",
                "message": "Write tool hub_set_kill_switch requires human_approved=True",
            }
        st = rt.kill_switch.set_level(KillSwitchLevel(level), reason=reason, updated_by="mcp_admin")
        return {"ok": True, "level": st.level.value, "reason": st.reason}

    return mcp
