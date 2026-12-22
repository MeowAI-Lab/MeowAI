"""FastMCP 2.x Multi-Harness Platform Control Server (read auto-allow; write explicit approval)."""

from __future__ import annotations

from typing import Any

from meowcore.http_ops import get_mcp_principal

from meowhub.config import HubSettings
from meowhub.models import HarnessKind, KillSwitchLevel
from meowhub.runtime import MeowHubRuntime


def build_mcp_server(runtime: MeowHubRuntime | None = None, *, stdio_mode: bool = False) -> Any:
    from fastmcp import FastMCP

    rt = runtime or MeowHubRuntime(HubSettings())
    mcp = FastMCP("meowhub-platform-gateway")

    def _resolve_caller() -> dict[str, Any]:
        ctx = get_mcp_principal()
        if isinstance(ctx, dict):
            return ctx
        if stdio_mode:
            return {
                "principal_id": "usr_lead_eng",
                "org_id": "org-default",
                "team_id": "platform-team",
                "roles": ["engineer"],
                "is_admin": False,
            }
        raise PermissionError("MCP_PRINCIPAL_MISSING: verified Bearer identity required")

    @mcp.tool()
    async def hub_list_sessions() -> dict[str, Any]:
        """List tenant-scoped hosted multi-harness sessions with sandbox isolation status and exact USD spend."""
        caller = _resolve_caller()
        org_id = str(caller.get("org_id", "org-default"))
        return {
            "sessions": [
                s.model_dump()
                for s in rt.list_sessions()
                if s.attribution.org_id == org_id
            ]
        }

    @mcp.tool()
    async def hub_get_team_chargeback(org_id: str | None = None) -> dict[str, Any]:
        """Retrieve 7-dimensional FinOps Chargeback report (LLM tokens + Sandbox compute TCO)."""
        caller = _resolve_caller()
        caller_org = str(caller.get("org_id", "org-default"))
        target_org = org_id or caller_org
        if target_org != caller_org:
            return {"ok": False, "error": f"CROSS_ORG_ACCESS_DENIED:{caller_org}!={target_org}"}
        return rt.finops.chargeback_report(org_id=target_org)

    @mcp.tool()
    async def hub_launch_hosted_session(
        *,
        harness_kind: str,
        team_id: str = "platform-team",
        principal_id: str | None = None,
        human_approved: bool = False,
    ) -> dict[str, Any]:
        """Provision a zero-credential sandbox & launch a hosted HarnessV1 session (requires approval)."""
        caller = _resolve_caller()
        if not human_approved:
            return {
                "ok": False,
                "status": "approval_required",
                "message": "Write tool hub_launch_hosted_session requires human_approved=True",
            }
        eff_principal = (
            principal_id
            if (caller.get("is_admin") and principal_id)
            else str(caller.get("principal_id", "usr_lead_eng"))
        )
        eff_org = str(caller.get("org_id", "org-default"))
        rec = await rt.create_hosted_session(
            principal_id=eff_principal,
            org_id=eff_org,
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
        """Toggle 3-level platform Kill Switch (requires admin role AND explicit human_approved=True)."""
        caller = _resolve_caller()
        roles = set(caller.get("roles") or [])
        if not caller.get("is_admin") and "admin" not in roles:
            return {
                "ok": False,
                "status": "forbidden",
                "error": "ADMIN_ROLE_REQUIRED",
            }
        if not human_approved:
            return {
                "ok": False,
                "status": "approval_required",
                "message": "Write tool hub_set_kill_switch requires human_approved=True",
            }
        st = rt.kill_switch.set_level(
            KillSwitchLevel(level),
            reason=reason,
            updated_by=str(caller.get("principal_id", "mcp_admin")),
        )
        return {"ok": True, "level": st.level.value, "reason": st.reason}

    return mcp
