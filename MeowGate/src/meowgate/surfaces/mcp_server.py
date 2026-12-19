"""Stateless MCP Server (2026-07-28 Spec: stateless_http=True, structuredContent & zero-stdout Stdio)."""

from __future__ import annotations

from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from meowgate.domain.models import FailMode, Principal, RiskTier
from meowgate.surfaces.sidecar_sdk import MeowGateSidecar

# Critical rules strictly self-contained in first 512 chars to survive client truncation!
_MCP_INSTRUCTIONS = (
    "MeowGate Stateless System-1 Server (0 Agent Loop): use meowgate_route before spawning MeowFlow/MeowHarness, "
    "meowgate_extract_compliance for 0-LLM invoice/contract checks, meowgate_guard_action for blind-to-tool-output "
    "approval, and meowgate_judge_output for calibrated evaluation. All tools return strict structuredContent."
)


def create_stateless_mcp_server(sidecar: MeowGateSidecar) -> FastMCP:
    mcp = FastMCP(name="MeowGate", instructions=_MCP_INSTRUCTIONS)
    default_principal = Principal(tenant_id="tenant_default", user_id="mcp_caller", roles=("engineer",), scopes=("read", "write"))

    @mcp.tool(
        name="meowgate_route",
        description="7-stage deterministic-first Pre-Router deciding DIRECT_ANSWER / MEOWRAG / MEOWFLOW / MEOWHARNESS / HUMAN_REVIEW.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_route(text: str, mime_type: str = "text/plain") -> dict[str, Any]:
        dec, tp = await sidecar.pre_route(text=text, principal=default_principal, mime_type=mime_type)
        return {"traceparent": tp, "decision": dec.model_dump(mode="json")}

    @mcp.tool(
        name="meowgate_extract_compliance",
        description="0-LLM invoice/contract table extraction, arithmetic reconciliation & compiled compliance rule evaluation.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_extract_compliance(document_text: str, mime_type: str = "text/plain") -> dict[str, Any]:
        out, tp = await sidecar.extract_and_check_compliance(
            document_text=document_text, principal=default_principal, mime_type=mime_type
        )
        return {"traceparent": tp, **out}

    @mcp.tool(
        name="meowgate_guard_action",
        description="Auto-Mode blind-to-tool-output gatekeeper reviewing proposed actions strictly against trusted user intent.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_guard_action(
        trusted_user_intent: str,
        proposed_action: str,
        proposed_args: dict[str, Any],
        risk_tier: str = "medium",
    ) -> dict[str, Any]:
        rt = RiskTier(risk_tier) if risk_tier in ("low", "medium", "high") else RiskTier.MEDIUM
        verdict, tp = await sidecar.guard_action_blind(
            trusted_user_intent=trusted_user_intent,
            proposed_action=proposed_action,
            proposed_args=proposed_args,
            principal=default_principal,
            risk_tier=rt,
            fail_mode=FailMode.CLOSED,
        )
        return {"traceparent": tp, "verdict": verdict.model_dump(mode="json")}

    @mcp.tool(
        name="meowgate_batch_cost_advisor",
        description="Compares 50%-discount Offline Batch API vs Prompt-Cached Online Micro-Batch unit cost.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_batch_cost_advisor(
        item_count: int,
        shared_prefix_tokens: int,
        per_item_dynamic_tokens: int,
        per_item_output_tokens: int,
        sla_hours: float = 24.0,
    ) -> dict[str, Any]:
        rec = sidecar.advise_batch_vs_cached(
            item_count=item_count,
            shared_prefix_tokens=shared_prefix_tokens,
            per_item_dynamic_tokens=per_item_dynamic_tokens,
            per_item_output_tokens=per_item_output_tokens,
            sla_hours=sla_hours,
        )
        return {
            "recommended_track": rec.recommended_track,
            "online_cached_usd": str(rec.online_cached_usd),
            "offline_batch_usd": str(rec.offline_batch_usd),
            "reason": rec.reason,
        }

    return mcp
