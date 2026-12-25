"""Standard FastMCP Server (Streamable HTTP /mcp + Stdio with zero stdout pollution)."""

from __future__ import annotations

import json
from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations
from meowcore.http_ops import get_mcp_principal

from meowflow.domain.errors import PolicyDeniedError
from meowflow.domain.models import PermissionTier, Principal
from meowflow.transports.service import MeowFlowService


def _resolve_mcp_principal(
    *,
    allow_stdio_default: bool,
    fallback: Principal,
) -> Principal:
    raw = get_mcp_principal()
    if raw is None:
        if allow_stdio_default:
            return fallback
        raise PolicyDeniedError(
            "Verified MCP Bearer principal missing from request context (fail-closed).",
            rule_id="MCP_PRINCIPAL_MISSING",
        )
    if isinstance(raw, Principal):
        return raw
    tenant_id = getattr(raw, "tenant_id", None)
    user_id = getattr(raw, "user_id", None)
    if not tenant_id or not user_id:
        raise PolicyDeniedError("Invalid MCP principal.", rule_id="MCP_PRINCIPAL_INVALID")
    roles = tuple(getattr(raw, "roles", ("viewer",)) or ("viewer",))
    scopes = tuple(getattr(raw, "scopes", ("read",)) or ("read",))
    return Principal(tenant_id=str(tenant_id), user_id=str(user_id), roles=roles, scopes=scopes)


def build_mcp_server(
    service: MeowFlowService,
    *,
    default_principal: Principal | None = None,
    allow_stdio_default: bool = False,
) -> FastMCP:
    """Build a thin FastMCP server delegating 100% of logic to shared MeowFlowService."""
    stdio_principal = default_principal or Principal(
        tenant_id="tenant_default",
        user_id="mcp_client",
        roles=("sales",),
        scopes=("read", "write"),
    )

    def _caller(required_scope: str) -> Principal:
        p = _resolve_mcp_principal(
            allow_stdio_default=allow_stdio_default or default_principal is not None,
            fallback=stdio_principal,
        )
        if required_scope not in p.scopes and "admin" not in p.scopes and "admin" not in p.roles:
            raise PolicyDeniedError(
                f"MCP caller lacks required scope '{required_scope}'.",
                rule_id="OAUTH_INSUFFICIENT_SCOPE",
            )
        return p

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
        sessions = service.list_sessions(principal=_caller("read"))
        return json.dumps([s.model_dump(mode="json") for s in sessions], ensure_ascii=False)

    @mcp.tool(
        name="flow_get_run_status",
        description="Inspect current durable run state and SSE event cursor.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def flow_get_run_status(run_id: str, after_seq: int = 0) -> str:
        caller = _caller("read")
        rec = service.get_run(principal=caller, run_id=run_id)
        events = service.get_events_after(
            principal=caller, run_id=run_id, last_event_id=after_seq
        )
        payload: dict[str, Any] = {
            "run": rec.model_dump(mode="json"),
            "events": [e.model_dump(mode="json") for e in events],
            "next_cursor": events[-1].seq if events else after_seq,
        }
        return json.dumps(payload, ensure_ascii=False)

    @mcp.tool(
        name="flow_start_run",
        description="Start a governed MeowFlow workflow run (supports optional named workflow).",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def flow_start_run(
        query: str,
        session_id: str | None = None,
        workflow_name: str = "default",
    ) -> str:
        rec = await service.astart_run(
            principal=_caller("write"),
            query=query,
            session_id=session_id,
            workflow_name=workflow_name,
        )
        return json.dumps(rec.model_dump(mode="json"), ensure_ascii=False)

    @mcp.tool(
        name="flow_list_workflows",
        description="List registered named workflows and the active 7-slot CapabilityBus stack.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def flow_list_workflows() -> str:
        _caller("read")
        return json.dumps(service.list_capabilities(), ensure_ascii=False)

    @mcp.tool(
        name="flow_resume_run",
        description="Resume an interrupted MeowFlow run with an explicit approve/reject/respond decision.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def flow_resume_run(
        run_id: str,
        ticket_id: str,
        decision: str,
        reason: str = "",
        response_text: str | None = None,
    ) -> str:
        norm = decision.strip().lower()
        if norm not in ("approve", "approved", "reject", "rejected", "respond"):
            raise PolicyDeniedError(f"Unsupported resume decision '{decision}'.", rule_id="INVALID_DECISION")
        rec = await service.aresume_run(
            principal=_caller("write"),
            run_id=run_id,
            ticket_id=ticket_id,
            decision=norm,  # type: ignore[arg-type]
            reason=reason,
            response_text=response_text,
        )
        return json.dumps(rec.model_dump(mode="json"), ensure_ascii=False)

    @mcp.tool(
        name="flow_steer_run",
        description="Send a live steering instruction to an active MeowFlow run.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def flow_steer_run(run_id: str, instruction: str) -> str:
        rec = service.steer_run(principal=_caller("write"), run_id=run_id, instruction=instruction)
        return json.dumps(rec.model_dump(mode="json"), ensure_ascii=False)

    @mcp.tool(
        name="flow_abort_run",
        description="Abort an active MeowFlow run fail-closed.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def flow_abort_run(run_id: str) -> str:
        rec = service.abort_run(principal=_caller("write"), run_id=run_id)
        return json.dumps(rec.model_dump(mode="json"), ensure_ascii=False)

    @mcp.tool(
        name="flow_component_guard",
        description="Atomic Slot-3 SecurityGuardrail check (NFKC/injection/PII masking).",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def flow_component_guard(text: str) -> str:
        return json.dumps(service.component_guard(principal=_caller("read"), text=text), ensure_ascii=False)

    @mcp.tool(
        name="flow_component_policy_check",
        description="Atomic Slot-6 dry-run policy check (KillSwitch + Trust + ShellAstGuard).",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def flow_component_policy_check(
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        permission_tier: str = "L0_READ",
    ) -> str:
        tier = PermissionTier(permission_tier)
        out = service.component_policy_check(
            principal=_caller("read"),
            tool_name=tool_name,
            arguments=arguments,
            permission_tier=tier,
        )
        return json.dumps(out, ensure_ascii=False)

    @mcp.tool(
        name="flow_component_compact",
        description="Atomic Slot-4 context compaction and CJK-aware token estimation.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def flow_component_compact(messages: list[dict[str, Any]], force_summarize: bool = False) -> str:
        out = service.component_compact(
            principal=_caller("read"),
            messages=messages,
            force_summarize=force_summarize,
        )
        return json.dumps(out, ensure_ascii=False)

    @mcp.tool(
        name="flow_component_route",
        description="Atomic Slot-5 7-tier model router preview.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def flow_component_route(query: str) -> str:
        return json.dumps(service.component_route(principal=_caller("read"), query=query), ensure_ascii=False)

    @mcp.tool(
        name="flow_component_verify",
        description="Atomic Slot-7 structured JSON/schema verifier.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def flow_component_verify(
        payload: str,
        required_fields: list[str] | None = None,
    ) -> str:
        out = service.component_verify(
            principal=_caller("read"),
            payload=payload,
            required_fields=required_fields,
        )
        return json.dumps(out, ensure_ascii=False)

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
