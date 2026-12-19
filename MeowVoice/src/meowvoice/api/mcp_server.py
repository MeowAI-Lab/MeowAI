"""FastMCP 2.x Control Plane Server for MeowVoice.

Read tools are auto-allowed; state-mutating write tools (outbound dialing, kill-switch toggle)
enforce explicit authorization flags and audit logging.
"""

from __future__ import annotations

from typing import Any

from meowvoice.config import EngineMode, VoiceSettings
from meowvoice.models import KillSwitchLevel
from meowvoice.runtime import MeowVoiceRuntime


def build_mcp_server(runtime: MeowVoiceRuntime | None = None) -> Any:
    """Create a FastMCP 2.x server exposing MeowVoice session, outbound, kill-switch & eval tools."""
    from fastmcp import FastMCP

    rt = runtime or MeowVoiceRuntime(VoiceSettings())
    mcp = FastMCP("meowvoice-control-plane")

    @mcp.tool()
    async def voice_list_sessions() -> dict[str, Any]:
        """List active and historical realtime voice sessions with exact Fraction USD cost."""
        sessions = await rt.list_sessions()
        return {"sessions": [s.model_dump() for s in sessions]}

    @mcp.tool()
    async def voice_get_sla_status() -> dict[str, Any]:
        """Inspect p90 E2E voice latency, Kill Switch status, and Media Worker telemetry."""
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
        if not human_approved:
            return {
                "ok": False,
                "status": "approval_required",
                "message": "MCP write tool voice_start_outbound_call requires explicit human_approved=True",
            }
        ctx = await rt.create_session(
            direction="outbound",
            engine_mode=EngineMode.OUTBOUND_HYBRID_FUNNEL,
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
        """Toggle 3-level voice Kill Switch (requires explicit human_approved=True)."""
        if not human_approved:
            return {
                "ok": False,
                "status": "approval_required",
                "message": "MCP write tool voice_set_kill_switch requires explicit human_approved=True",
            }
        lv = KillSwitchLevel(level)
        state = rt.kill_switch.set_level(lv, reason=reason, updated_by="mcp_operator")
        return {"ok": True, "level": state.level.value, "reason": state.reason}

    return mcp
