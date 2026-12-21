"""Standard FastMCP Server (Streamable HTTP /mcp + Stdio with zero stdout pollution)."""

from __future__ import annotations

import json
from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from meowflow.domain.models import Principal
from meowflow.transports.service import MeowFlowService


def build_mcp_server(
    service: MeowFlowService,
    *,
    default_principal: Principal | None = None,
) -> FastMCP:
    """Build a thin FastMCP server delegating 100% of logic to shared MeowFlowService."""
    principal = default_principal or Principal(
        tenant_id="tenant_default",
        user_id="mcp_client",
        roles=("sales",),
        scopes=("read", "write"),
    )
    mcp = FastMCP(
        name="meowflow",
        instructions=(
            "MeowFlow Orchestration + Harness MCP Server. Use flow_list_sessions and "
            "flow_get_run_status for read-only inspection, and flow_start_run to trigger "
            "governed durable workflows."
        ),
    )

    @mcp.tool(
        name="flow_list_sessions",
        description="List non-hidden workflow sessions scoped to the authenticated tenant.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def flow_list_sessions() -> str:
        sessions = service.list_sessions(principal=principal)
        return json.dumps([s.model_dump(mode="json") for s in sessions], ensure_ascii=False)

    @mcp.tool(
        name="flow_get_run_status",
        description="Inspect current durable run state and SSE event cursor.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def flow_get_run_status(run_id: str, after_seq: int = 0) -> str:
        rec = service.get_run(principal=principal, run_id=run_id)
        events = service.get_events_after(
            principal=principal, run_id=run_id, last_event_id=after_seq
        )
        payload: dict[str, Any] = {
            "run": rec.model_dump(mode="json"),
            "events": [e.model_dump(mode="json") for e in events],
            "next_cursor": events[-1].seq if events else after_seq,
        }
        return json.dumps(payload, ensure_ascii=False)

    @mcp.tool(
        name="flow_start_run",
        description="Start a governed MeowFlow workflow run (respects Kill Switch and tenant ACL).",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def flow_start_run(query: str, session_id: str | None = None) -> str:
        rec = await service.astart_run(principal=principal, query=query, session_id=session_id)
        return json.dumps(rec.model_dump(mode="json"), ensure_ascii=False)

    @mcp.resource("flow://status")
    async def flow_status_resource() -> str:
        return json.dumps(
            {
                "service": "MeowFlow",
                "kill_switch_level": service.control_plane.level.value,
                "agent_card": service.agent_card(),
            },
            ensure_ascii=False,
        )

    @mcp.prompt("workflow_approval_brief")
    async def workflow_approval_brief(workflow_id: str) -> str:
        return (
            f"Prepare a grounded execution and approval brief for workflow '{workflow_id}'. "
            "Verify policy rules via evidence handles before proposing L2 approval."
        )

    return mcp
