"""FastAPI REST + SSE/AG-UI + A2A v1.0 + OAuth RFC 9728 discovery router.

Note: Deliberately omits `from __future__ import annotations` so FastAPI evaluates
`Annotated[Principal, Depends(...)]` cleanly inside factory functions.
"""

import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from fastapi.responses import JSONResponse, StreamingResponse
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from meowcore.protocol import KillSwitchPayload
from pydantic import BaseModel, ConfigDict

from meowflow.domain.errors import PolicyDeniedError, WorkflowBlockedError
from meowflow.domain.models import Principal
from meowflow.harness.capabilities.policy_and_authz import KillSwitchLevel
from meowflow.transports.service import MeowFlowService


class StartRunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str
    session_id: str | None = None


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
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return rec.model_dump(mode="json")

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
    ) -> StreamingResponse:
        _require_scope(principal, "read")
        after_seq = int(last_event_id) if (last_event_id and last_event_id.isdigit()) else 0
        try:
            events = service.get_events_after(
                principal=principal,
                run_id=run_id,
                last_event_id=after_seq,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        async def _event_gen() -> Any:
            yield ": ping\n\n"
            for evt in events:
                data = json.dumps(evt.model_dump(mode="json"), ensure_ascii=False)
                yield f"id: {evt.seq}\nevent: {evt.event_type}\ndata: {data}\n\n"

        return StreamingResponse(
            _event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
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
