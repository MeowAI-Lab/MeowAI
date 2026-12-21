"""FastAPI Realtime Voice Control & Media Gateway (:8030).

Exposes:
- `GET  /healthz`                                 (probed by MeowConsole Ops Panel)
- `POST /v1/sessions`                             (create inbound/outbound/WebRTC voice session)
- `GET  /v1/sessions`                             (list active/historical voice sessions)
- `GET  /v1/sessions/{session_id}/stream`         (Audio-Stripped AG-UI 1.0 SSE for MeowConsole)
- `POST /v1/sessions/{session_id}/turn`           (process audio/text voice turn)
- `POST /v1/sessions/{session_id}/steer`          (live steer / barge-in / mute control)
- `POST /v1/sessions/{session_id}/approve`        (HMAC-SHA256 / Ed25519 L2 approval resume)
- `POST /v1/sessions/{session_id}/abort`          (graceful session abort & cleanup)
- `POST /v1/voice/webrtc/offer`                   (Sideband-isolated WebRTC SDP Offer/Answer)
- `WS   /v1/voice/ws/{session_id}`                (Hardened full-duplex WS with CallProtocol allowlist)
- `POST /v1/telephony/{provider}/webhook`         (Twilio/Telnyx/Plivo signed SIP webhook + TwiML)
- `POST /v1/admin/kill-switch`                    (3-level Kill Switch matching MeowConsole protocol)
- `POST /v1/eval/run`                             (Crawl -> Walk -> Run voice eval suite)
"""

from __future__ import annotations

import hmac as _hmac
import json
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any, Literal
from urllib.parse import parse_qsl

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import StreamingResponse
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from meowcore.http_ops import MCPBearerAuthMiddleware, install_standard_http_governance
from meowcore.protocol import (
    BearerAuthError,
    KillSwitchPayload,
    make_bearer_admin_dependency,
    verify_signed_bearer_token,
)
from pydantic import BaseModel, Field

from meowvoice import __version__
from meowvoice.config import EngineMode, VoiceSettings
from meowvoice.evaluation.runner import VoiceEvalHarness
from meowvoice.models import AudioCodec, AudioFormat, KillSwitchLevel
from meowvoice.runtime import MeowVoiceRuntime
from meowvoice.transport import (
    CallProtocolAllowlist,
    TelephonySecurityError,
    WebRtcSignalingError,
    WsSecurityError,
    build_twiml_stream_response,
    negotiated_telephony_format,
    sanitize_ws_close_reason,
    validate_host_header,
    verify_plivo_v3_signature,
    verify_twilio_signature,
)


class CreateSessionRequest(BaseModel):
    tenant_id: str = "org-default"
    direction: Literal["inbound", "outbound", "webrtc"] = "webrtc"
    engine_mode: EngineMode | None = None
    codec: AudioCodec | None = None
    sample_rate_hz: int | None = None
    prompt: str | None = None  # Compatible with MeowConsole 2-step start adapter!
    query: str | None = None


class TurnRequest(BaseModel):
    utterance: str
    use_scripted: bool = False
    front_brain_delegated: bool = False
    silence_elapsed_ms: float = 0.0


class SteerRequest(BaseModel):
    action: Literal["barge_in", "mute", "unmute", "text"] = "barge_in"
    text: str = ""
    played_ms: float | None = None
    seq: int = 1


class ApproveRequest(BaseModel):
    ticket_id: str
    decision: Literal["approved", "rejected"]
    hmac_challenge: str
    expected_plan_hash: str | None = None


class WebRtcOfferRequest(BaseModel):
    session_id: str
    sdp: str
    preferred_codec: AudioCodec = AudioCodec.OPUS_FRAME


_VOICE_KS_MAP: dict[StandardKillSwitchLevel, KillSwitchLevel] = {
    StandardKillSwitchLevel.NORMAL: KillSwitchLevel.NORMAL,
    StandardKillSwitchLevel.DEGRADED_READ_ONLY: KillSwitchLevel.DEGRADED_AUDIO_ONLY,
    StandardKillSwitchLevel.TOOL_SHEDDING: KillSwitchLevel.READ_ONLY_INBOUND,
    StandardKillSwitchLevel.GLOBAL_KILL: KillSwitchLevel.GLOBAL_KILL,
}


class EvalRunRequest(BaseModel):
    runs_per_case: int = Field(default=3, ge=1, le=10)


def create_app(
    runtime: MeowVoiceRuntime | None = None,
    *,
    rate_limit_rpm: int | None = None,
) -> FastAPI:
    from meowvoice.api.mcp_server import build_mcp_server

    rt = runtime or MeowVoiceRuntime(VoiceSettings())
    mcp_server = build_mcp_server(rt)
    mcp_http_app = mcp_server.http_app(path="/", stateless_http=True, transport="streamable-http")

    @asynccontextmanager
    async def _voice_lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            if hasattr(mcp_http_app, "lifespan") and mcp_http_app.lifespan is not None:
                await stack.enter_async_context(mcp_http_app.lifespan(mcp_http_app))
            yield

    app = FastAPI(
        title="MeowVoice Realtime Full-Duplex Voice & Audio/Video Gateway",
        version=__version__,
        lifespan=_voice_lifespan,
    )
    app.state.runtime = rt
    app.state.mcp_server = mcp_server
    require_admin = make_bearer_admin_dependency(admin_token=rt.settings.admin_bearer_token)

    def _verify_mcp_bearer(auth: str | None) -> dict[str, Any]:
        if not auth or not auth.startswith("Bearer "):
            raise BearerAuthError("AUTH_CONTEXT_MISSING", "Missing Bearer token", status_code=401)
        raw = auth.removeprefix("Bearer ").strip()
        if _hmac.compare_digest(raw, rt.settings.auth_bearer_token) or _hmac.compare_digest(
            raw, rt.settings.admin_bearer_token
        ):
            return {"principal": "meowvoice_static_bearer"}
        verify_signed_bearer_token(
            auth, secret=rt.settings.hitl_hmac_secret, expected_audience="meowvoice"
        )
        return {"principal": "meowvoice_signed_bearer"}

    app.add_middleware(MCPBearerAuthMiddleware, verifier=_verify_mcp_bearer, require_auth=True)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": rt.settings.service_name,
            "version": __version__,
            "profile": rt.settings.profile.value,
            "replica_id": rt.settings.replica_id,
            "kill_switch": rt.kill_switch.state.level.value,
            "zero_data_retention": rt.settings.zero_data_retention,
            "inference_geo": rt.settings.inference_geo,
            "siblings": rt.siblings.sibling_endpoints_metadata(),
            "media_worker": rt.media_worker.stats,
        }

    @app.post("/v1/sessions")
    async def create_session(req: CreateSessionRequest) -> dict[str, Any]:
        fmt = (
            AudioFormat(
                codec=req.codec or AudioCodec.PCM16,
                sample_rate_hz=req.sample_rate_hz or 24000,
            )
            if (req.codec is not None or req.sample_rate_hz is not None)
            else None
        )
        try:
            ctx = await rt.create_session(
                tenant_id=req.tenant_id,
                direction=req.direction,
                engine_mode=req.engine_mode,
                audio_format=fmt,
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

        initial_turn: dict[str, Any] | None = None
        initial_input = req.prompt or req.query
        if initial_input:
            initial_turn = await rt.process_user_turn(
                ctx.session_id,
                utterance=initial_input,
                use_scripted=True,
                front_brain_delegated=True,
            )

        summary = await rt.summarize_session(ctx.session_id)
        return {
            "run_id": ctx.session_id,  # Alias compatible with MeowConsole 2-step stream adapter
            "session": summary.model_dump(),
            "stream_url": f"/v1/sessions/{ctx.session_id}/stream",
            "ws_url": f"/v1/voice/ws/{ctx.session_id}",
            "webrtc_offer_url": "/v1/voice/webrtc/offer",
            "initial_turn": initial_turn,
        }

    @app.get("/v1/sessions")
    async def list_sessions() -> dict[str, Any]:
        items = await rt.list_sessions()
        return {"sessions": [s.model_dump() for s in items]}

    @app.get("/v1/sessions/{session_id}/stream")
    async def stream_control_events(
        session_id: str,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
        once: bool = False,
    ) -> Response:
        try:
            rt.get_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        after_seq = int(last_event_id) if (last_event_id and last_event_id.isdigit()) else 0
        if once:
            frames = "".join(
                rt.control_bus.format_sse_frame(ev)
                for ev in rt.control_bus.list_events(session_id, after_seq=after_seq)
            )
            return Response(content=frames, media_type="text/event-stream")

        return StreamingResponse(
            rt.control_bus.subscribe_sse(session_id, last_event_id=after_seq),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/v1/sessions/{session_id}/turn")
    async def process_turn(session_id: str, req: TurnRequest) -> dict[str, Any]:
        try:
            return await rt.process_user_turn(
                session_id,
                utterance=req.utterance,
                use_scripted=req.use_scripted,
                front_brain_delegated=req.front_brain_delegated,
                silence_elapsed_ms=req.silence_elapsed_ms,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/steer")
    async def steer_session(session_id: str, req: SteerRequest) -> dict[str, Any]:
        try:
            ctx = rt.get_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        if req.action == "barge_in":
            return await rt.handle_barge_in(
                session_id,
                provisional_transcript=req.text,
                played_ms=req.played_ms,
            )
        if req.action in ("mute", "unmute"):
            res = ctx.mute.set_muted(req.action == "mute", current_seq=req.seq)
            rt.control_bus.publish(
                session_id,
                "state_delta",
                {"muted": res.is_muted, "generation": res.generation},
            )
            return {"muted": res.is_muted, "generation": res.generation, "buffers_reset": res.buffers_reset}
        return await rt.process_user_turn(session_id, utterance=req.text, use_scripted=True)

    @app.post("/v1/sessions/{session_id}/approve")
    async def approve_session_ticket(session_id: str, req: ApproveRequest) -> dict[str, Any]:
        try:
            res = await rt.resolve_approval(
                session_id,
                ticket_id=req.ticket_id,
                decision=req.decision,
                hmac_challenge=req.hmac_challenge,
                expected_plan_hash=req.expected_plan_hash,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if not res.get("ok"):
            raise HTTPException(status_code=403, detail=res.get("code", "APPROVAL_REJECTED"))
        return res

    @app.post("/v1/sessions/{session_id}/abort")
    async def abort_session(session_id: str) -> dict[str, Any]:
        try:
            summary = await rt.close_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"aborted": True, "session": summary.model_dump()}

    @app.post("/v1/voice/webrtc/offer")
    async def webrtc_offer(req: WebRtcOfferRequest) -> dict[str, Any]:
        try:
            ctx = rt.get_session(req.session_id)
            offer_res = rt.webrtc.accept_offer(
                session_id=req.session_id,
                offer_sdp=req.sdp,
                preferred_codec=req.preferred_codec,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except WebRtcSignalingError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        ctx.active_webrtc_call_id = offer_res.call_id
        return {
            "session_id": offer_res.session_id,
            "call_id": offer_res.call_id,
            "sdp": offer_res.answer_sdp,
            "data_channel_label": offer_res.data_channel_label,
            "ice_servers": offer_res.ice_servers,
            "sideband_isolated": offer_res.sideband_isolated,
            "allowed_client_events": offer_res.allowed_client_events,
        }

    @app.post("/v1/telephony/{provider}/webhook")
    async def telephony_webhook(provider: str, request: Request) -> Response:
        host_hdr = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
        try:
            validated_host = validate_host_header(host_hdr, rt.settings.allowed_hosts)
        except TelephonySecurityError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        raw_body = await request.body()
        content_type = (request.headers.get("content-type") or "").lower()
        params: dict[str, str] = {}
        body_text = raw_body.decode("utf-8", errors="replace") if raw_body else ""
        if "application/x-www-form-urlencoded" in content_type:
            params = {k: v for k, v in parse_qsl(body_text, keep_blank_values=True)}
        elif body_text:
            try:
                parsed = json.loads(body_text)
                if isinstance(parsed, dict):
                    params = {str(k): str(v) for k, v in parsed.items()}
            except Exception:
                params = {k: v for k, v in parse_qsl(body_text, keep_blank_values=True)}

        norm_provider = provider.lower()
        if norm_provider == "twilio":
            sig = request.headers.get("x-twilio-signature", "")
            if not verify_twilio_signature(
                auth_token=rt.settings.twilio_auth_token,
                url=str(request.url),
                params=params,
                signature_header=sig,
            ):
                raise HTTPException(status_code=403, detail="INVALID_TWILIO_SIGNATURE")
        elif norm_provider == "plivo":
            sig = request.headers.get("x-plivo-signature-v3", "")
            nonce = request.headers.get("x-plivo-signature-v3-nonce", "")
            if not verify_plivo_v3_signature(
                auth_token=rt.settings.plivo_auth_token,
                method=request.method,
                url=str(request.url),
                nonce=nonce,
                signature_header=sig,
                params=params,
            ):
                raise HTTPException(status_code=403, detail="INVALID_PLIVO_SIGNATURE")
        elif norm_provider == "telnyx":
            ts = request.headers.get("telnyx-timestamp", "")
            sig = request.headers.get("telnyx-signature-ed25519", "")
            if not rt.settings.telnyx_public_key_hex:
                raise HTTPException(status_code=403, detail="TELNYX_PUBKEY_NOT_CONFIGURED")
            pub_bytes = bytes.fromhex(rt.settings.telnyx_public_key_hex)
            if not rt.telnyx_verifier.verify(
                public_key_bytes=pub_bytes,
                timestamp_header=ts,
                signature_b64=sig,
                raw_body=raw_body,
            ):
                raise HTTPException(status_code=403, detail="INVALID_OR_REPLAYED_TELNYX_SIGNATURE")
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported telephony provider: {provider}")

        fmt = negotiated_telephony_format(norm_provider)
        ctx = await rt.create_session(direction="inbound", audio_format=fmt)
        ephemeral_stream_token = rt.ws_governor.issue_ephemeral_stream_token(
            session_id=ctx.session_id,
            ttl_seconds=300,
        )
        twiml = build_twiml_stream_response(
            wss_url=f"wss://{validated_host}/v1/voice/ws/{ctx.session_id}",
            session_id=ctx.session_id,
            stream_token=ephemeral_stream_token,
        )
        return Response(content=twiml, media_type="application/xml")

    @app.websocket("/v1/voice/ws/{session_id}")
    async def realtime_voice_ws(websocket: WebSocket, session_id: str) -> None:
        client_ip = websocket.client.host if websocket.client else "unknown"
        await websocket.accept()
        try:
            guard_state = rt.ws_governor.begin_handshake(client_ip)
            token = websocket.headers.get("authorization", "").removeprefix("Bearer ").strip()
            if not token:
                token = websocket.query_params.get("token", "")
            rt.ws_governor.authenticate(guard_state, token, session_id=session_id)
            rt.get_session(session_id)
        except (WsSecurityError, KeyError) as exc:
            code = exc.ws_close_code if isinstance(exc, WsSecurityError) else 4404
            err_tag = exc.code if isinstance(exc, WsSecurityError) else "SESSION_NOT_FOUND"
            await websocket.close(code=code, reason=sanitize_ws_close_reason(err_tag))
            return

        try:
            while True:
                raw_text = await websocket.receive_text()
                rt.ws_governor.check_live_session(guard_state, token, session_id=session_id)
                if len(raw_text.encode("utf-8")) > rt.settings.ws_preauth_max_payload_bytes:
                    raise WsSecurityError("WS_PAYLOAD_TOO_LARGE", "Payload exceeded limit", 1009)
                msg = json.loads(raw_text)
                msg_type = str(msg.get("type", ""))
                CallProtocolAllowlist.validate(msg_type)

                if msg_type == "client.ping":
                    await websocket.send_json({"type": "server.pong", "session_id": session_id})
                elif msg_type == "client.text":
                    out = await rt.process_user_turn(
                        session_id,
                        utterance=str(msg.get("text", "")),
                        use_scripted=True,
                    )
                    await websocket.send_json({"type": "server.turn", "data": out})
                elif msg_type == "client.interrupt":
                    res = await rt.handle_barge_in(
                        session_id,
                        provisional_transcript=str(msg.get("transcript", "")),
                        played_ms=float(msg.get("played_ms", 0.0)),
                    )
                    await websocket.send_json({"type": "server.barge_in", "data": res})
                else:
                    await websocket.send_json({"type": "server.ack", "received": msg_type})
        except WsSecurityError as exc:
            await websocket.close(
                code=exc.ws_close_code,
                reason=sanitize_ws_close_reason(exc.code, str(exc)),
            )
        except WebSocketDisconnect:
            return

    @app.get("/readyz")
    async def readyz() -> dict[str, Any]:
        return {
            "status": "ready",
            "ready": True,
            "service": rt.settings.service_name,
            "version": __version__,
            "kill_switch": rt.kill_switch.state.level.value,
        }

    @app.post("/v1/admin/kill-switch", dependencies=[Depends(require_admin)])
    async def set_kill_switch(req: KillSwitchPayload) -> dict[str, Any]:
        try:
            std_level = normalize_kill_switch_level(level=req.level, active=req.active)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        level = _VOICE_KS_MAP[std_level]
        state = rt.kill_switch.set_level(level, reason=req.reason or "ops_console")
        return {
            "level": state.level.value,
            "reason": state.reason,
            "allow_video_or_avatar": state.allow_video_or_avatar(),
            "allow_outbound_or_l2_writes": state.allow_outbound_or_l2_writes(),
            "allow_inbound_ai_voice": state.allow_inbound_ai_voice(),
        }

    @app.post("/v1/eval/run")
    async def run_eval(req: EvalRunRequest) -> dict[str, Any]:
        harness = VoiceEvalHarness(settings=rt.settings)
        return await harness.run_full_suite(runs_per_case=req.runs_per_case)

    app.mount("/mcp", mcp_http_app)
    install_standard_http_governance(
        app,
        service_name=rt.settings.service_name,
        max_requests_per_minute=rate_limit_rpm,
        kill_switch_provider=lambda: rt.kill_switch.state.level.value,
    )
    return app
