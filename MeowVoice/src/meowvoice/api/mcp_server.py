"""FastMCP 2.x Control Plane Server for MeowVoice.

Read tools are auto-allowed; state-mutating write tools (outbound dialing, kill-switch toggle)
enforce explicit authorization flags and audit logging.
"""

from __future__ import annotations

from typing import Any

from meowcore.http_ops import get_mcp_principal

from meowvoice.config import EngineMode, VoiceSettings
from meowvoice.models import KillSwitchLevel
from meowvoice.runtime import MeowVoiceRuntime


def build_mcp_server(runtime: MeowVoiceRuntime | None = None, *, stdio_mode: bool = False) -> Any:
    """Create a FastMCP 2.x server exposing MeowVoice session, outbound, kill-switch & eval tools."""
    from fastmcp import FastMCP

    rt = runtime or MeowVoiceRuntime(VoiceSettings())
    mcp = FastMCP("meowvoice-control-plane")

    def _resolve_caller() -> dict[str, Any]:
        ctx = get_mcp_principal()
        if isinstance(ctx, dict):
            return ctx
        if stdio_mode:
            return {
                "tenant_id": "org-default",
                "user_id": "mcp_stdio_operator",
                "roles": ["operator"],
                "is_admin": False,
            }
        raise PermissionError("MCP_PRINCIPAL_MISSING: verified Bearer identity required")

    @mcp.tool()
    async def voice_list_sessions() -> dict[str, Any]:
        """List tenant-scoped active and historical realtime voice sessions with exact Fraction USD cost."""
        caller = _resolve_caller()
        tenant_id = str(caller.get("tenant_id", "org-default"))
        sessions = await rt.list_sessions()
        return {"sessions": [s.model_dump() for s in sessions if s.tenant_id == tenant_id]}

    @mcp.tool()
    async def voice_get_sla_status() -> dict[str, Any]:
        """Inspect p90 E2E voice latency, Kill Switch status, and Media Worker telemetry."""
        _resolve_caller()
        return {
            "p90_e2e_ms": rt.sla_governor.p90_e2e_ms(),
            "target_e2e_ms": rt.sla_governor.target_e2e_ms,
            "kill_switch": rt.kill_switch.state.level.value,
            "media_worker": rt.media_worker.stats,
            "otel_billable_spans": rt.telemetry.billable_span_count,
            "otel_errors": rt.telemetry.error_count,
        }

    @mcp.tool()
    async def voice_start_outbound_call(
        *,
        customer_name: str,
        phone_masked: str,
        human_approved: bool = False,
    ) -> dict[str, Any]:
        """Start a regulated outbound hybrid-funnel call (requires explicit human_approved=True)."""
        caller = _resolve_caller()
        if not human_approved:
            return {
                "ok": False,
                "status": "approval_required",
                "message": "MCP write tool voice_start_outbound_call requires explicit human_approved=True",
            }
        ctx = await rt.create_session(
            tenant_id=str(caller.get("tenant_id", "org-default")),
            direction="outbound",
            engine_mode=EngineMode.OUTBOUND_HYBRID_FUNNEL,
            initiator_id=str(caller.get("user_id", "mcp_operator")),
        )
        opening = ctx.outbound_funnel.opening_prompt()
        return {
            "ok": True,
            "session_id": ctx.session_id,
            "customer_name": customer_name,
            "phone_masked": phone_masked,
            "opening_disclosure": opening.spoken_text,
        }

    @mcp.tool()
    async def voice_set_kill_switch(
        *,
        level: str,
        reason: str,
        human_approved: bool = False,
    ) -> dict[str, Any]:
        """Toggle 3-level voice Kill Switch (requires admin role AND explicit human_approved=True)."""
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
                "message": "MCP write tool voice_set_kill_switch requires explicit human_approved=True",
            }
        lv = KillSwitchLevel(level)
        state = rt.kill_switch.set_level(
            lv,
            reason=reason,
            updated_by=str(caller.get("user_id", "mcp_admin")),
        )
        return {"ok": True, "level": state.level.value, "reason": state.reason}

    return mcp
