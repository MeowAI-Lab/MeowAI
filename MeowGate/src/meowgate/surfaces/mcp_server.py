"""Stateless MCP Server (2026-07-28 Spec: stateless_http=True, structuredContent & zero-stdout Stdio)."""

from __future__ import annotations

from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations
from meowcore.http_ops import get_mcp_principal

from meowgate.domain.errors import PolicyDeniedError
from meowgate.domain.models import BatchItemRequest, FailMode, Principal, ProviderName, RiskTier
from meowgate.surfaces.sidecar_sdk import MeowGateSidecar

# Critical rules strictly self-contained in first 512 chars to survive client truncation!
_MCP_INSTRUCTIONS = (
    "MeowGate Stateless System-1 Server (0 Agent Loop): use meowgate_route before spawning MeowFlow/MeowHarness, "
    "meowgate_extract_compliance for 0-LLM invoice/contract checks, meowgate_guard_action for blind-to-tool-output "
    "approval, and meowgate_judge_output for calibrated evaluation. All tools return strict structuredContent."
)


def _resolve_mcp_caller(
    *,
    allow_stdio_default: bool,
    fallback_principal: Principal,
) -> Principal:
    """Resolve verified caller Principal from MeowCore's MCP_PRINCIPAL_CTX; fail closed in HTTP mode."""
    raw = get_mcp_principal()
    if raw is None:
        if allow_stdio_default:
            return fallback_principal
        raise PolicyDeniedError(
            "Verified MCP Bearer principal missing from request context (fail-closed).",
            rule_id="MCP_PRINCIPAL_MISSING",
        )
    if isinstance(raw, Principal):
        return raw
    tenant_id = getattr(raw, "tenant_id", None)
    user_id = getattr(raw, "user_id", None)
    if not tenant_id or not user_id:
        raise PolicyDeniedError(
            "Verified MCP principal missing tenant_id or user_id.",
            rule_id="MCP_PRINCIPAL_INVALID",
        )
    roles = tuple(getattr(raw, "roles", ("engineer",)) or ("engineer",))
    scopes = tuple(getattr(raw, "scopes", ("read", "write")) or ("read", "write"))
    return Principal(tenant_id=str(tenant_id), user_id=str(user_id), roles=roles, scopes=scopes)


def create_stateless_mcp_server(
    sidecar: MeowGateSidecar,
    *,
    allow_stdio_default: bool = False,
) -> FastMCP:
    mcp = FastMCP(name="MeowGate", instructions=_MCP_INSTRUCTIONS)
    stdio_principal = Principal(tenant_id="tenant_default", user_id="mcp_stdio", roles=("engineer",), scopes=("read", "write"))

    def _caller() -> Principal:
        return _resolve_mcp_caller(
            allow_stdio_default=allow_stdio_default,
            fallback_principal=stdio_principal,
        )

    @mcp.tool(
        name="meowgate_route",
        description="7-stage deterministic-first Pre-Router deciding DIRECT_ANSWER / MEOWRAG / MEOWFLOW / MEOWHARNESS / HUMAN_REVIEW.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_route(text: str, mime_type: str = "text/plain") -> dict[str, Any]:
        dec, tp = await sidecar.pre_route(text=text, principal=_caller(), mime_type=mime_type)
        return {"traceparent": tp, "decision": dec.model_dump(mode="json")}

    @mcp.tool(
        name="meowgate_extract_compliance",
        description="0-LLM invoice/contract table extraction, arithmetic reconciliation & compiled compliance rule evaluation.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_extract_compliance(document_text: str, mime_type: str = "text/plain") -> dict[str, Any]:
        out, tp = await sidecar.extract_and_check_compliance(
            document_text=document_text, principal=_caller(), mime_type=mime_type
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
        norm_tier = risk_tier.strip().lower()
        # Fail closed to HIGH on unrecognized risk_tier values!
        rt = RiskTier(norm_tier) if norm_tier in ("low", "medium", "high") else RiskTier.HIGH
        verdict, tp = await sidecar.guard_action_blind(
            trusted_user_intent=trusted_user_intent,
            proposed_action=proposed_action,
            proposed_args=proposed_args,
            principal=_caller(),
            risk_tier=rt,
            fail_mode=FailMode.CLOSED,
        )
        return {"traceparent": tp, "verdict": verdict.model_dump(mode="json")}

    @mcp.tool(
        name="meowgate_judge_output",
        description="Calibrated Cheap Judge evaluating candidate output against a rubric with 128-bit nonce fencing.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_judge_output(
        rubric: str,
        candidate_output: str,
        expected_reference: str | None = None,
        stop_gate: bool = False,
    ) -> dict[str, Any]:
        verdict, tp = await sidecar.judge_output(
            rubric=rubric,
            candidate_output=candidate_output,
            principal=_caller(),
            expected_reference=expected_reference,
            stop_gate=stop_gate,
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

    @mcp.tool(
        name="meowgate_run_pipeline",
        description="End-to-end loop-free System-1 pipeline: guard_ingress -> pre_route -> optional extract/decide -> optional judge.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_run_pipeline(
        text: str,
        mime_type: str = "text/plain",
        document_text: str | None = None,
        decision_options: list[str] | None = None,
        rubric: str | None = None,
        expected_reference: str | None = None,
    ) -> dict[str, Any]:
        out, tp = await sidecar.run_pipeline(
            text=text,
            principal=_caller(),
            mime_type=mime_type,
            document_text=document_text,
            decision_options=decision_options,
            rubric=rubric,
            expected_reference=expected_reference,
        )
        return {"traceparent": tp, **out}

    @mcp.tool(
        name="meowgate_guard_ingress",
        description="Atomic ingress guardrail checking untrusted text for injection, invisible unicode & PII.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_guard_ingress(text: str) -> dict[str, Any]:
        verdict, tp = await sidecar.guard_ingress(
            text=text, principal=_caller(), fail_mode=FailMode.CLOSED
        )
        return {"traceparent": tp, "verdict": verdict.model_dump(mode="json")}

    @mcp.tool(
        name="meowgate_decide",
        description="Atomic System-1 single-pass First-Token logprobs Verbalizer classification.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_decide(
        text: str,
        options: list[str],
        system_rubric: str = "Classify strictly into one option letter.",
    ) -> dict[str, Any]:
        verdict, tp = await sidecar.decide_system1(
            text=text,
            options=options,
            principal=_caller(),
            system_rubric=system_rubric,
        )
        return {"traceparent": tp, "verdict": verdict.model_dump(mode="json")}

    @mcp.tool(
        name="meowgate_submit_batch",
        description="Submit a 50%-discount offline batch job scoped to the verified caller tenant.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def meowgate_submit_batch(
        batch_id: str,
        items: list[dict[str, Any]],
        provider: str = "openai",
        model: str = "fast-mini",
        system_prompt: str = "Classify each item into strict JSON.",
    ) -> dict[str, Any]:
        caller = _caller()
        parsed_items = [BatchItemRequest.model_validate(it) for it in items]
        rec = await sidecar.submit_offline_batch(
            provider=ProviderName(provider),
            batch_id=batch_id,
            model=model,
            items=parsed_items,
            system_prompt=system_prompt,
            tenant_id=caller.tenant_id,
        )
        return rec.model_dump(mode="json")

    @mcp.tool(
        name="meowgate_get_batch_results",
        description="Fetch completed offline batch results strictly scoped to the verified caller tenant.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )
    async def meowgate_get_batch_results(batch_id: str, provider: str = "openai") -> dict[str, Any]:
        rows = await sidecar.get_offline_batch_results(
            provider=ProviderName(provider),
            batch_id=batch_id,
            principal=_caller(),
        )
        return {"batch_id": batch_id, "provider": provider, "items": rows}

    return mcp
