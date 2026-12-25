"""FastAPI REST + SSE/AG-UI + A2A v1.0 + OAuth RFC 9728 discovery router.

Note: Deliberately omits `from __future__ import annotations` so FastAPI evaluates
`Annotated[Principal, Depends(...)]` cleanly inside factory functions.
"""

import asyncio
import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from meowcore.protocol import KillSwitchPayload, format_sse_heartbeat, sse_response_headers
from pydantic import BaseModel, ConfigDict

from meowflow.domain.errors import PolicyDeniedError, WorkflowBlockedError
from meowflow.domain.models import PermissionTier, Principal
from meowflow.graph.engine import DoubleTextingStrategy
from meowflow.harness.capabilities.policy_and_authz import KillSwitchLevel
from meowflow.transports.service import MeowFlowService


class StartRunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str
    session_id: str | None = None
    double_texting: DoubleTextingStrategy = DoubleTextingStrategy.REJECT


class CronTriggerBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    job_id: str
    tier: PermissionTier = PermissionTier.L0_READ
    dry_run: bool = True


class SteerBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    instruction: str


class RenameSessionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = None
    tags: list[str] | None = None


class ForkSessionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    up_to_message_id: str | None = None


_FLOW_KS_MAP: dict[StandardKillSwitchLevel, KillSwitchLevel] = {
    StandardKillSwitchLevel.NORMAL: KillSwitchLevel.NORMAL,
    StandardKillSwitchLevel.TOOL_SHEDDING: KillSwitchLevel.TOOL_SHEDDING,
    StandardKillSwitchLevel.DEGRADED_READ_ONLY: KillSwitchLevel.HUMAN_FALLBACK,
    StandardKillSwitchLevel.GLOBAL_KILL: KillSwitchLevel.GLOBAL_KILL,
}


class ResumeRunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ticket_id: str
    decision: Literal["approve", "approved", "reject", "rejected", "respond", "edit", "edit_and_approve"]
    reason: str = ""
    response_text: str | None = None
    edited_arguments: dict[str, Any] | None = None


class A2ATaskBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    input_text: str


class ComponentGuardBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str


class ComponentPolicyCheckBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_name: str
    arguments: dict[str, Any] = {}
    permission_tier: PermissionTier = PermissionTier.L0_READ


class ComponentCompactBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    messages: list[dict[str, Any]]
    force_summarize: bool = False


class ComponentRouteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str


class ComponentBudgetBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: str
    estimated_input_tokens: int
    max_output_tokens: int
    is_batch: bool = False


class ComponentVerifyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    payload: str | dict[str, Any]
    required_fields: list[str] | None = None


def build_rest_router(service: MeowFlowService) -> APIRouter:
    router = APIRouter()

    def _require_principal(
        authorization: Annotated[str | None, Header()] = None,
    ) -> Principal:
        try:
            return service.oauth_config.verify_bearer(authorization)
        except PolicyDeniedError as exc:
            status = 403 if exc.error_code == "OAUTH_AUD_MISMATCH" else 401
            raise HTTPException(status_code=status, detail=str(exc)) from exc

    AuthPrincipal = Annotated[Principal, Depends(_require_principal)]

    def _require_scope(principal: Principal, scope: str) -> None:
        if scope not in principal.scopes and "admin" not in principal.scopes and "admin" not in principal.roles:
            raise HTTPException(status_code=403, detail=f"OAUTH_INSUFFICIENT_SCOPE:{scope}")

    @router.get("/healthz")
    @router.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "MeowFlow",
            "kill_switch": service.control_plane.level.value,
            "kill_switch_level": service.control_plane.level.value,
            "capability_slots": list(service.capability_bus.capability_ids),
            "workflows": service.list_workflows(),
            "release_bundle": service.release_bundle().model_dump(mode="json"),
        }

    @router.get("/readyz")
    async def readyz() -> Response:
        if service.control_plane.level == KillSwitchLevel.GLOBAL_KILL:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "not_ready",
                    "ready": False,
                    "service": "MeowFlow",
                    "kill_switch": service.control_plane.level.value,
                },
            )
        return JSONResponse(
            status_code=200,
            content={
                "status": "ready",
                "ready": True,
                "service": "MeowFlow",
                "kill_switch": service.control_plane.level.value,
            },
        )

    @router.get("/.well-known/oauth-protected-resource")
    async def oauth_protected_resource() -> dict[str, Any]:
        return service.oauth_config.metadata_document()

    @router.get("/.well-known/agent-card.json")
    async def a2a_agent_card() -> dict[str, Any]:
        return service.agent_card()

    @router.post("/v1/runs")
    async def start_run(body: StartRunBody, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "write")
        try:
            rec = await service.astart_run(
                principal=principal,
                query=body.query,
                session_id=body.session_id,
                double_texting=body.double_texting,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return rec.model_dump(mode="json")

    @router.post("/api/workflows/{workflow_name}/runs")
    async def start_named_workflow_run(
        workflow_name: str,
        body: StartRunBody,
        principal: AuthPrincipal,
    ) -> dict[str, Any]:
        _require_scope(principal, "write")
        try:
            rec = await service.astart_run(
                principal=principal,
                query=body.query,
                session_id=body.session_id,
                workflow_name=workflow_name,
                double_texting=body.double_texting,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return rec.model_dump(mode="json")

    @router.post("/v1/triggers/webhook")
    async def trigger_webhook(
        request: Request,
        x_meowflow_signature: Annotated[str | None, Header(alias="X-MeowFlow-Signature")] = None,
        x_meowflow_turn_id: Annotated[str, Header(alias="X-MeowFlow-Turn-Id")] = "webhook",
        x_meowflow_call_id: Annotated[str, Header(alias="X-MeowFlow-Call-Id")] = "",
        x_meowflow_timestamp: Annotated[str | None, Header(alias="X-MeowFlow-Timestamp")] = None,
    ) -> dict[str, Any]:
        raw_body = await request.body()
        ts = int(x_meowflow_timestamp) if (x_meowflow_timestamp and x_meowflow_timestamp.isdigit()) else None
        try:
            fresh = service.webhook_verifier.verify_and_dedup(
                raw_body=raw_body,
                signature_hex=x_meowflow_signature or "",
                turn_id=x_meowflow_turn_id,
                call_id=x_meowflow_call_id or "call_0",
                timestamp=ts,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        if not fresh:
            return {"accepted": False, "deduplicated": True}
        payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        service.stream_queue.publish(event_id=f"{x_meowflow_turn_id}:{x_meowflow_call_id}", payload=payload)
        return {"accepted": True, "deduplicated": False}

    @router.post("/v1/triggers/cron")
    async def trigger_cron(body: CronTriggerBody, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "write")
        try:
            return service.cron_guard.evaluate_job(
                job_id=body.job_id,
                tier=body.tier,
                dry_run=body.dry_run,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.post("/v1/runs/{run_id}/resume")
    async def resume_run(
        run_id: str,
        body: ResumeRunBody,
        principal: AuthPrincipal,
    ) -> dict[str, Any]:
        _require_scope(principal, "write")
        try:
            rec = await service.aresume_run(
                principal=principal,
                run_id=run_id,
                ticket_id=body.ticket_id,
                decision=body.decision,
                reason=body.reason,
                response_text=body.response_text,
                edited_arguments=body.edited_arguments,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except WorkflowBlockedError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return rec.model_dump(mode="json")

    @router.get("/v1/runs/{run_id}/stream")
    async def stream_run(
        run_id: str,
        principal: AuthPrincipal,
        last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
        stream_mode: Annotated[
            Literal["all", "updates", "messages", "custom"],
            Query(),
        ] = "all",
    ) -> StreamingResponse:
        _require_scope(principal, "read")
        after_seq = int(last_event_id) if (last_event_id and last_event_id.isdigit()) else 0
        try:
            rec = service.get_run(principal=principal, run_id=run_id)
            replay_events = service.get_events_after(
                principal=principal,
                run_id=run_id,
                last_event_id=after_seq,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        def _matches_mode(event_type: str) -> bool:
            if stream_mode == "all":
                return True
            if stream_mode == "messages":
                return event_type in ("token_delta", "completed", "aborted", "failed")
            if stream_mode == "updates":
                return event_type in (
                    "run_started",
                    "node_started",
                    "node_completed",
                    "interrupt_required",
                    "completed",
                    "aborted",
                )
            return event_type not in ("node_started", "node_completed")

        sub_q = service.subscribe_run_events(run_id) if rec.status == "running" else None

        async def _event_gen() -> Any:
            try:
                yield format_sse_heartbeat()
                last_emitted = after_seq
                for evt in replay_events:
                    last_emitted = max(last_emitted, evt.seq)
                    if not _matches_mode(evt.event_type):
                        continue
                    data = json.dumps(evt.model_dump(mode="json"), ensure_ascii=False)
                    yield f"id: {evt.seq}\nevent: {evt.event_type}\ndata: {data}\n\n"
                if sub_q is not None:
                    while True:
                        try:
                            live_evt = await asyncio.wait_for(sub_q.get(), timeout=15.0)
                        except TimeoutError:
                            yield format_sse_heartbeat()
                            continue
                        if live_evt is None:
                            break
                        if live_evt.seq <= last_emitted:
                            continue
                        last_emitted = live_evt.seq
                        if not _matches_mode(live_evt.event_type):
                            continue
                        data = json.dumps(live_evt.model_dump(mode="json"), ensure_ascii=False)
                        yield f"id: {live_evt.seq}\nevent: {live_evt.event_type}\ndata: {data}\n\n"
            finally:
                if sub_q is not None:
                    service.unsubscribe_run_events(run_id, sub_q)

        return StreamingResponse(
            _event_gen(),
            media_type="text/event-stream",
            headers=sse_response_headers(),
        )

    @router.post("/v1/runs/{run_id}/abort")
    async def abort_run(run_id: str, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "write")
        try:
            return service.abort_run(principal=principal, run_id=run_id).model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except WorkflowBlockedError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @router.post("/v1/runs/{run_id}/steer")
    async def steer_run(run_id: str, body: SteerBody, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "write")
        try:
            return service.steer_run(
                principal=principal, run_id=run_id, instruction=body.instruction
            ).model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except WorkflowBlockedError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @router.get("/v1/sessions")
    async def list_sessions(principal: AuthPrincipal) -> list[dict[str, Any]]:
        _require_scope(principal, "read")
        return [s.model_dump(mode="json") for s in service.list_sessions(principal=principal)]

    @router.get("/v1/sessions/{session_id}/messages")
    async def get_session_messages(session_id: str, principal: AuthPrincipal) -> list[dict[str, Any]]:
        _require_scope(principal, "read")
        try:
            msgs = service.get_session_messages(principal=principal, session_id=session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return [m.model_dump(mode="json") for m in msgs]

    @router.patch("/v1/sessions/{session_id}")
    async def rename_session(
        session_id: str,
        body: RenameSessionBody,
        principal: AuthPrincipal,
    ) -> dict[str, Any]:
        _require_scope(principal, "write")
        try:
            rec = service.rename_session(
                principal=principal,
                session_id=session_id,
                title=body.title,
                tags=body.tags,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return rec.model_dump(mode="json")

    @router.post("/v1/sessions/{session_id}/fork")
    async def fork_session(
        session_id: str,
        body: ForkSessionBody,
        principal: AuthPrincipal,
    ) -> dict[str, Any]:
        _require_scope(principal, "write")
        try:
            rec = service.fork_session(
                principal=principal,
                source_session_id=session_id,
                up_to_message_id=body.up_to_message_id,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return rec.model_dump(mode="json")

    @router.delete("/v1/sessions/{session_id}")
    async def delete_session(session_id: str, principal: AuthPrincipal) -> dict[str, bool]:
        _require_scope(principal, "write")
        return {"deleted": service.delete_session(principal=principal, session_id=session_id)}

    @router.post("/v1/admin/kill-switch")
    async def set_kill_switch(body: KillSwitchPayload, principal: AuthPrincipal) -> dict[str, str]:
        _require_scope(principal, "admin")
        try:
            std_lv = normalize_kill_switch_level(level=body.level, active=body.active)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            return service.set_kill_switch(
                principal=principal,
                level=_FLOW_KS_MAP[std_lv],
                reason=body.reason,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.get("/v1/workflows")
    async def list_workflows(principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "read")
        return {"workflows": service.list_workflows(), "capability_slots": list(service.capability_bus.capability_ids)}

    @router.get("/v1/runs/{run_id}")
    async def get_run(run_id: str, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "read")
        try:
            return service.get_run(principal=principal, run_id=run_id).model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.get("/v1/components")
    async def list_components(principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "read")
        return service.list_capabilities()

    @router.post("/v1/components/guard")
    async def component_guard(body: ComponentGuardBody, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "read")
        try:
            return service.component_guard(principal=principal, text=body.text)
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.post("/v1/components/policy-check")
    async def component_policy_check(body: ComponentPolicyCheckBody, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "read")
        return service.component_policy_check(
            principal=principal,
            tool_name=body.tool_name,
            arguments=body.arguments,
            permission_tier=body.permission_tier,
        )

    @router.post("/v1/components/compact")
    async def component_compact(body: ComponentCompactBody, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "read")
        try:
            return service.component_compact(
                principal=principal,
                messages=body.messages,
                force_summarize=body.force_summarize,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.post("/v1/components/route")
    async def component_route(body: ComponentRouteBody, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "read")
        try:
            return service.component_route(principal=principal, query=body.query)
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.post("/v1/components/budget-estimate")
    async def component_budget_estimate(body: ComponentBudgetBody, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "read")
        return service.component_budget_estimate(
            principal=principal,
            model=body.model,
            estimated_input_tokens=body.estimated_input_tokens,
            max_output_tokens=body.max_output_tokens,
            is_batch=body.is_batch,
        )

    @router.post("/v1/components/verify")
    async def component_verify(body: ComponentVerifyBody, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "read")
        try:
            return service.component_verify(
                principal=principal,
                payload=body.payload,
                required_fields=body.required_fields,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.post("/a2a/tasks")
    async def submit_a2a_task(body: A2ATaskBody, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "write")
        try:
            return service.submit_a2a_task(
                principal=principal, input_text=body.input_text
            ).model_dump(mode="json")
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.get("/a2a/tasks/{task_id}")
    async def get_a2a_task(task_id: str, principal: AuthPrincipal) -> dict[str, Any]:
        _require_scope(principal, "read")
        try:
            return service.get_a2a_task(principal=principal, task_id=task_id).model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    return router
