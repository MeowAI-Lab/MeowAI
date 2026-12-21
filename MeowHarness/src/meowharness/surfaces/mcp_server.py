"""Standard FastMCP Server (Streamable HTTP /mcp + Stdio with zero stdout pollution)."""

from __future__ import annotations

import json

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from meowharness.domain.models import PermissionMode, Principal
from meowharness.surfaces.service import MeowHarnessService


def build_mcp_server(service: MeowHarnessService) -> FastMCP:
    principal = Principal(tenant_id="tenant_default", user_id="mcp_caller", roles=("engineer",), scopes=("read", "write"))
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
        return json.dumps([s.model_dump(mode="json") for s in service.list_sessions(principal=principal)], ensure_ascii=False)

    @mcp.tool(
        name="harness_start_run",
        description="Trigger a PlanMode or governed harness run.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def harness_start_run(prompt: str, mode: str = "plan") -> str:
        rv = await service.astart_run(principal=principal, prompt=prompt, mode=PermissionMode(mode))
        return json.dumps(rv.model_dump(mode="json"), ensure_ascii=False)

    @mcp.resource("harness://acp-manifest")
    async def acp_manifest_resource() -> str:
        return json.dumps(service.acp_manifest(), ensure_ascii=False)

    return mcp
