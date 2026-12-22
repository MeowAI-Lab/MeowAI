"""Standard FastMCP Server (Streamable HTTP /mcp + Stdio with zero stdout pollution)."""

from __future__ import annotations

import json

from fastmcp import FastMCP
from mcp.types import ToolAnnotations
from meowcore.http_ops import get_mcp_principal

from meowharness.domain.errors import PolicyDeniedError
from meowharness.domain.models import PermissionMode, Principal
from meowharness.surfaces.service import MeowHarnessService


def build_mcp_server(service: MeowHarnessService, *, stdio_mode: bool = False) -> FastMCP:
    stdio_principal = Principal(
        tenant_id="tenant_default",
        user_id="mcp_stdio_local",
        roles=("engineer",),
        scopes=("read", "write"),
    )

    def _resolve_principal() -> Principal:
        ctx_p = get_mcp_principal()
        if isinstance(ctx_p, Principal):
            return ctx_p
        if stdio_mode:
            return stdio_principal
        raise PolicyDeniedError(
            "Verified MCP principal missing from request context (fail-closed).",
            rule_id="MCP_PRINCIPAL_MISSING",
        )

    mcp = FastMCP(
        name="meowharness",
        instructions="MeowHarness Pure-Harness MCP Server (read-only status/sessions + governed run trigger).",
    )

    @mcp.tool(
        name="harness_list_sessions",
        description="List tenant-scoped harness sessions.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def harness_list_sessions() -> str:
        principal = _resolve_principal()
        return json.dumps([s.model_dump(mode="json") for s in service.list_sessions(principal=principal)], ensure_ascii=False)

    @mcp.tool(
        name="harness_start_run",
        description="Trigger a PlanMode or governed harness run.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def harness_start_run(prompt: str, mode: str = "plan") -> str:
        principal = _resolve_principal()
        parsed_mode = PermissionMode(mode)
        if parsed_mode == PermissionMode.BYPASS_PERMISSIONS and (
            not service.in_isolated_sandbox or "admin" not in principal.roles
        ):
            raise PolicyDeniedError(
                "bypassPermissions via MCP requires an isolated sandbox and admin role.",
                rule_id="MCP_BYPASS_DENY",
            )
        rv = await service.astart_run(principal=principal, prompt=prompt, mode=parsed_mode)
        return json.dumps(rv.model_dump(mode="json"), ensure_ascii=False)

    @mcp.resource("harness://acp-manifest")
    async def acp_manifest_resource() -> str:
        return json.dumps(service.acp_manifest(), ensure_ascii=False)

    return mcp
