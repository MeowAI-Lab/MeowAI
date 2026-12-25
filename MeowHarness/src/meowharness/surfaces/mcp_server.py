"""Standard FastMCP Server (Streamable HTTP /mcp + Stdio with zero stdout pollution)."""

from __future__ import annotations

import json
from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations
from meowcore.http_ops import get_mcp_principal

from meowharness.domain.errors import PolicyDeniedError
from meowharness.domain.models import PermissionMode, PermissionTier, Principal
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
        instructions=(
            "MeowHarness Pure-Harness MCP Server: supports full governed runs "
            "(harness_start_run / harness_get_run / harness_resume_run / harness_steer_run / "
            "harness_abort_run / harness_rewind_session) AND atomic vehicle inspection tools "
            "(policy_check, verify_workspace, compact_context, skills, repo_map)."
        ),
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
    async def harness_start_run(
        prompt: str,
        mode: str = "plan",
        session_id: str | None = None,
        max_steps: int = 6,
    ) -> str:
        principal = _resolve_principal()
        parsed_mode = PermissionMode(mode)
        if parsed_mode == PermissionMode.BYPASS_PERMISSIONS and (
            not service.in_isolated_sandbox or "admin" not in principal.roles
        ):
            raise PolicyDeniedError(
                "bypassPermissions via MCP requires an isolated sandbox and admin role.",
                rule_id="MCP_BYPASS_DENY",
            )
        rv = await service.astart_run(
            principal=principal,
            prompt=prompt,
            session_id=session_id,
            mode=parsed_mode,
            max_steps=max_steps,
        )
        return json.dumps(rv.model_dump(mode="json"), ensure_ascii=False)

    @mcp.tool(
        name="harness_get_run",
        description="Inspect a tenant-scoped harness run status and events cursor.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def harness_get_run(run_id: str, after_seq: int = 0) -> str:
        principal = _resolve_principal()
        rv = service.get_run(principal=principal, run_id=run_id)
        evts = service.events_after(principal=principal, run_id=run_id, last_seq=after_seq)
        return json.dumps(
            {
                "run": rv.model_dump(mode="json"),
                "events": [e.model_dump(mode="json") for e in evts],
            },
            ensure_ascii=False,
        )

    @mcp.tool(
        name="harness_resume_run",
        description="Resolve a pending approval ticket (approve/reject/respond) on a paused harness run.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def harness_resume_run(
        run_id: str,
        ticket_id: str,
        decision: str,
        reason: str = "",
        response_text: str | None = None,
    ) -> str:
        principal = _resolve_principal()
        norm = decision.strip().lower()
        if norm not in ("approve", "approved", "reject", "rejected", "respond"):
            raise PolicyDeniedError(f"Unsupported resume decision '{decision}'.", rule_id="INVALID_DECISION")
        rv = service.resume_run(
            principal=principal,
            run_id=run_id,
            ticket_id=ticket_id,
            decision=norm,  # type: ignore[arg-type]
            reason=reason,
            response_text=response_text,
        )
        return json.dumps(rv.model_dump(mode="json"), ensure_ascii=False)

    @mcp.tool(
        name="harness_steer_run",
        description="Send a live steering instruction to an active harness run.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def harness_steer_run(run_id: str, instruction: str) -> str:
        principal = _resolve_principal()
        return json.dumps(
            service.steer(principal=principal, run_id=run_id, text=instruction).model_dump(mode="json"),
            ensure_ascii=False,
        )

    @mcp.tool(
        name="harness_abort_run",
        description="Abort an active harness run fail-closed.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def harness_abort_run(run_id: str) -> str:
        principal = _resolve_principal()
        return json.dumps(
            service.abort(principal=principal, run_id=run_id).model_dump(mode="json"),
            ensure_ascii=False,
        )

    @mcp.tool(
        name="harness_rewind_session",
        description="Rewind a harness session using 4-mode rewind (conversation_only/code_only/both/summarize_from_here).",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def harness_rewind_session(
        session_id: str,
        mode: str = "conversation_only",
        up_to_message_id: str | None = None,
        checkpoint_id: str | None = None,
        summary_text: str | None = None,
    ) -> str:
        principal = _resolve_principal()
        if mode not in ("both", "conversation_only", "code_only", "summarize_from_here"):
            raise PolicyDeniedError(f"Unsupported rewind mode '{mode}'.", rule_id="INVALID_REWIND_MODE")
        res = await service.arewind_session(
            principal=principal,
            session_id=session_id,
            mode=mode,  # type: ignore[arg-type]
            up_to_message_id=up_to_message_id,
            checkpoint_id=checkpoint_id,
            summary_text=summary_text,
        )
        return json.dumps(res, ensure_ascii=False)

    @mcp.tool(
        name="harness_list_components",
        description="Inspect mounted MeowHarness vehicles, ACI tools and runtime governance state.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def harness_list_components() -> str:
        _resolve_principal()
        return json.dumps(service.list_components(), ensure_ascii=False)

    @mcp.tool(
        name="harness_policy_check",
        description="Atomic Vehicle-3 dry-run policy & ShellAstGuard evaluation.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def harness_policy_check(
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        mode: str = "plan",
        permission_tier: str = "L0_READ",
        mutates_workspace: bool = False,
    ) -> str:
        principal = _resolve_principal()
        out = await service.component_policy_check(
            principal=principal,
            tool_name=tool_name,
            arguments=arguments,
            mode=PermissionMode(mode),
            permission_tier=PermissionTier(permission_tier),
            mutates_workspace=mutates_workspace,
        )
        return json.dumps(out, ensure_ascii=False)

    @mcp.tool(
        name="harness_verify_workspace",
        description="Atomic Vehicle-6 MultiStageStopVerifier execution.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def harness_verify_workspace(workspace_mutated: bool = True) -> str:
        principal = _resolve_principal()
        out = await service.component_verify(
            principal=principal,
            workspace_mutated=workspace_mutated,
        )
        return json.dumps(out, ensure_ascii=False)

    @mcp.tool(
        name="harness_compact_context",
        description="Atomic Vehicle-2 context compaction and CJK-aware token estimation.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def harness_compact_context(messages: list[dict[str, Any]], force_summarize: bool = False) -> str:
        principal = _resolve_principal()
        out = service.component_compact(
            principal=principal,
            messages=messages,
            force_summarize=force_summarize,
        )
        return json.dumps(out, ensure_ascii=False)

    @mcp.tool(
        name="harness_list_skills",
        description="Discover Level-1 SKILL.md index from the mounted skills directory.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def harness_list_skills() -> str:
        principal = _resolve_principal()
        return json.dumps(service.component_list_skills(principal=principal), ensure_ascii=False)

    @mcp.tool(
        name="harness_activate_skill",
        description="Activate Level-2 instructions of a discovered SKILL.md by name.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def harness_activate_skill(name: str) -> str:
        principal = _resolve_principal()
        return json.dumps(service.component_activate_skill(principal=principal, name=name), ensure_ascii=False)

    @mcp.tool(
        name="harness_repo_map",
        description="Build an AST PageRank repository map snapshot for the mounted workspace.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def harness_repo_map(max_tokens: int = 1024) -> str:
        principal = _resolve_principal()
        out = await service.component_repo_map(principal=principal, max_map_tokens=max_tokens)
        return json.dumps(out, ensure_ascii=False)

    @mcp.resource("harness://acp-manifest")
    async def acp_manifest_resource() -> str:
        return json.dumps(service.acp_manifest(), ensure_ascii=False)

    return mcp
