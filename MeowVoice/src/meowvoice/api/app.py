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
from fastapi.responses import JSONResponse, StreamingResponse
from meowcore.config_base import resolve_allowed_hosts, resolve_strict_environment
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from meowcore.http_ops import MCPBearerAuthMiddleware, install_standard_http_governance
from meowcore.protocol import (
    BearerAuthError,
    KillSwitchPayload,
    verify_signed_bearer_token,
)
from pydantic import BaseModel, ConfigDict, Field

from meowvoice import __version__
from meowvoice.config import EngineMode, RuntimeProfile, VoiceSettings
from meowvoice.evaluation.runner import VoiceEvalHarness
from meowvoice.media_worker.mute_privacy import MuteControlQueueSaturatedError
from meowvoice.models import AudioCodec, AudioFormat, KillSwitchLevel
from meowvoice.observability.budget import BudgetExhaustedError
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
from meowvoice.transport.realtime_bridges import TwilioMediaStreamBridge


class CreateSessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = None
    direction: Literal["inbound", "outbound", "webrtc"] = "webrtc"
    engine_mode: EngineMode | None = None
    codec: AudioCodec | None = None
    sample_rate_hz: int | None = None
    prompt: str | None = None  # Compatible with MeowConsole 2-step start adapter!
    query: str | None = None


class TurnRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    utterance: str
    use_scripted: bool = False
    front_brain_delegated: bool = False
    silence_elapsed_ms: float = 0.0


class SteerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["barge_in", "mute", "unmute", "text"] = "barge_in"
    text: str = ""
    played_ms: float | None = None
    seq: int = 1


class ApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ticket_id: str
    decision: Literal["approved", "rejected"]
    hmac_challenge: str
    expected_plan_hash: str | None = None
    approver_key_id: str | None = None
    ed25519_signature_b64url: str | None = None


class WebRtcOfferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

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
    model_config = ConfigDict(extra="forbid")

    runs_per_case: int = Field(default=3, ge=1, le=10)


class _VoiceCaller:
    __slots__ = ("tenant_id", "user_id", "roles", "is_admin")

    def __init__(self, *, tenant_id: str, user_id: str, roles: tuple[str, ...], is_admin: bool) -> None:
        self.tenant_id = tenant_id
        self.user_id = user_id
        self.roles = roles
        self.is_admin = is_admin


def create_app(
    runtime: MeowVoiceRuntime | None = None,
    *,
    rate_limit_rpm: int | None = None,
    allowed_hosts: frozenset[str] | None = None,
) -> FastAPI:
    from meowvoice.api.mcp_server import build_mcp_server

    rt = runtime or MeowVoiceRuntime(VoiceSettings())
    effective_env = resolve_strict_environment(
        "MEOWVOICE",
        explicit="production" if rt.settings.profile == RuntimeProfile.PRODUCTION else rt.settings.environment,
    )
    mcp_server = build_mcp_server(rt, stdio_mode=False)
    mcp_http_app = mcp_server.http_app(path="/", stateless_http=True, transport="streamable-http")

    @asynccontextmanager
    async def _voice_lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            if hasattr(mcp_http_app, "lifespan") and mcp_http_app.lifespan is not None:
                await stack.enter_async_context(mcp_http_app.lifespan(mcp_http_app))
            try:
                yield
            finally:
                await rt.aclose()

    app = FastAPI(
        title="MeowVoice Realtime Full-Duplex Voice & Audio/Video Gateway",
        version=__version__,
        lifespan=_voice_lifespan,
    )
    app.state.runtime = rt
    app.state.mcp_server = mcp_server

    def _authenticate_bearer(auth: str | None) -> _VoiceCaller:
        if not auth or not auth.startswith("Bearer "):
            raise BearerAuthError("AUTH_CONTEXT_MISSING", "Missing Bearer token", status_code=401)
        raw = auth.removeprefix("Bearer ").strip()
        if not raw:
            raise BearerAuthError("AUTH_CONTEXT_MISSING", "Empty Bearer token", status_code=401)
        if _hmac.compare_digest(raw, rt.settings.admin_bearer_token):
            return _VoiceCaller(
                tenant_id="org-default",
                user_id="voice_admin",
                roles=("admin", "approver"),
                is_admin=True,
            )
        if _hmac.compare_digest(raw, rt.settings.auth_bearer_token):
            return _VoiceCaller(
                tenant_id="org-default",
                user_id="voice_user",
                roles=("operator",),
                is_admin=False,
            )
        secrets_to_try = [rt.settings.effective_bearer_hmac_secret]
        if rt.settings.hitl_hmac_secret not in secrets_to_try:
            secrets_to_try.append(rt.settings.hitl_hmac_secret)
        last_err: BearerAuthError | None = None
        for sec in secrets_to_try:
            try:
                claims = verify_signed_bearer_token(auth, secret=sec, expected_audience="meowvoice")
                return _VoiceCaller(
                    tenant_id=claims.tenant_id,
                    user_id=claims.user_id,
                    roles=claims.roles,
                    is_admin="admin" in claims.roles,
                )
            except BearerAuthError as exc:
                last_err = exc
        raise last_err or BearerAuthError("INVALID_BEARER_TOKEN", "Invalid Bearer token", status_code=401)

    def _require_caller(authorization: str | None = Header(default=None)) -> _VoiceCaller:
        try:
            return _authenticate_bearer(authorization)
        except BearerAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.code) from exc

    caller_dep: Any = Depends(_require_caller)

    def _require_admin(caller: _VoiceCaller = caller_dep) -> _VoiceCaller:
        if not caller.is_admin:
            raise HTTPException(status_code=403, detail="ADMIN_ROLE_REQUIRED")
        return caller

    admin_dep: Any = Depends(_require_admin)

    def _require_tenant_session(session_id: str, caller: _VoiceCaller) -> Any:
        try:
            ctx = rt.get_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if ctx.tenant_id != caller.tenant_id:
            raise HTTPException(status_code=403, detail="CROSS_TENANT_SESSION_ACCESS_DENIED")
        return ctx

    def _verify_mcp_bearer(auth: str | None) -> dict[str, Any]:
        caller = _authenticate_bearer(auth)
        return {
            "tenant_id": caller.tenant_id,
            "user_id": caller.user_id,
            "roles": list(caller.roles),
            "is_admin": caller.is_admin,
        }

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
    async def create_session(
        req: CreateSessionRequest,
        caller: _VoiceCaller = caller_dep,
    ) -> dict[str, Any]:
        if req.tenant_id and req.tenant_id != caller.tenant_id:
            raise HTTPException(status_code=403, detail="CROSS_TENANT_ACCESS_DENIED")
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
                tenant_id=caller.tenant_id,
                direction=req.direction,
                engine_mode=req.engine_mode,
                audio_format=fmt,
                initiator_id=caller.user_id,
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

        initial_turn: dict[str, Any] | None = None
        initial_input = req.prompt or req.query
        if initial_input:
            try:
                initial_turn = await rt.process_user_turn(
                    ctx.session_id,
                    utterance=initial_input,
                    use_scripted=True,
                    front_brain_delegated=True,
                )
            except BudgetExhaustedError as exc:
                await rt.close_session(ctx.session_id)
                raise HTTPException(status_code=429, detail=str(exc)) from exc
            except PermissionError as exc:
                await rt.close_session(ctx.session_id)
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except RuntimeError as exc:
                await rt.close_session(ctx.session_id)
                raise HTTPException(status_code=503, detail=str(exc)) from exc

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
    async def list_sessions(caller: _VoiceCaller = caller_dep) -> dict[str, Any]:
        items = await rt.list_sessions()
        return {"sessions": [s.model_dump() for s in items if s.tenant_id == caller.tenant_id]}

    @app.get("/v1/sessions/{session_id}/stream")
    async def stream_control_events(
        session_id: str,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
        once: bool = False,
        caller: _VoiceCaller = caller_dep,
    ) -> Response:
        _require_tenant_session(session_id, caller)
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
    async def process_turn(
        session_id: str,
        req: TurnRequest,
        caller: _VoiceCaller = caller_dep,
    ) -> dict[str, Any]:
        _require_tenant_session(session_id, caller)
        try:
            return await rt.process_user_turn(
                session_id,
                utterance=req.utterance,
                use_scripted=req.use_scripted,
                front_brain_delegated=req.front_brain_delegated,
                silence_elapsed_ms=req.silence_elapsed_ms,
            )
        except BudgetExhaustedError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/steer")
    async def steer_session(
        session_id: str,
        req: SteerRequest,
        caller: _VoiceCaller = caller_dep,
    ) -> dict[str, Any]:
        ctx = _require_tenant_session(session_id, caller)
        if ctx.status == "closed":
            raise HTTPException(status_code=403, detail="SESSION_CLOSED")

        if req.action == "barge_in":
            try:
                return await rt.handle_barge_in(
                    session_id,
                    provisional_transcript=req.text,
                    played_ms=req.played_ms,
                )
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
        if req.action in ("mute", "unmute"):
            try:
                res = ctx.mute.set_muted(req.action == "mute", current_seq=req.seq)
            except MuteControlQueueSaturatedError as exc:
                await rt.close_session(session_id)
                raise HTTPException(status_code=503, detail=f"MUTE_QUEUE_SATURATED_SESSION_CLOSED:{exc}") from exc
            rt.control_bus.publish(
                session_id,
                "state_delta",
                {"muted": res.is_muted, "generation": res.generation},
            )
            return {"muted": res.is_muted, "generation": res.generation, "buffers_reset": res.buffers_reset}
        try:
            return await rt.process_user_turn(session_id, utterance=req.text, use_scripted=True)
        except BudgetExhaustedError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/approve")
    async def approve_session_ticket(
        session_id: str,
        req: ApproveRequest,
        caller: _VoiceCaller = caller_dep,
    ) -> dict[str, Any]:
        _require_tenant_session(session_id, caller)
        res = await rt.resolve_approval(
            session_id,
            ticket_id=req.ticket_id,
            decision=req.decision,
            hmac_challenge=req.hmac_challenge,
            expected_plan_hash=req.expected_plan_hash,
            approver_id=caller.user_id,
            approver_key_id=req.approver_key_id,
            ed25519_signature_b64url=req.ed25519_signature_b64url,
        )
        if not res.get("ok"):
            raise HTTPException(status_code=403, detail=res.get("code", "APPROVAL_REJECTED"))
        return res

    @app.post("/v1/sessions/{session_id}/abort")
    async def abort_session(
        session_id: str,
        caller: _VoiceCaller = caller_dep,
    ) -> dict[str, Any]:
        _require_tenant_session(session_id, caller)
        summary = await rt.close_session(session_id)
        return {"aborted": True, "session": summary.model_dump()}

    @app.post("/v1/voice/webrtc/offer")
    async def webrtc_offer(
        req: WebRtcOfferRequest,
        caller: _VoiceCaller = caller_dep,
    ) -> dict[str, Any]:
        ctx = _require_tenant_session(req.session_id, caller)
        if ctx.status == "closed":
            raise HTTPException(status_code=403, detail="SESSION_CLOSED")
        # Hang up any prior WebRTC call before accepting a new offer (prevents active_calls leak)
        if ctx.active_webrtc_call_id:
            rt.webrtc.hang_up(ctx.active_webrtc_call_id, ignore_ended_call=True)
            ctx.active_webrtc_call_id = None
        try:
            offer_res = rt.webrtc.accept_offer(
                session_id=req.session_id,
                offer_sdp=req.sdp,
                preferred_codec=req.preferred_codec,
            )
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
        client_host = request.client.host if request.client else ""
        # Only trust X-Forwarded-Host when request arrives from an explicitly trusted reverse proxy!
        if client_host and client_host in rt.settings.trusted_proxy_ips:
            host_hdr = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
        else:
            host_hdr = request.headers.get("host") or ""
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
            try:
                pub_bytes = bytes.fromhex(rt.settings.telnyx_public_key_hex)
            except ValueError as exc:
                raise HTTPException(status_code=403, detail="INVALID_TELNYX_PUBKEY_HEX") from exc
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
        try:
            ctx = await rt.create_session(direction="inbound", audio_format=fmt)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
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
        # Validate Origin header against CSWSH when present (browser clients)
        origin = websocket.headers.get("origin")
        if origin is not None:
            allowed_origins = {o.rstrip("/").lower() for o in rt.settings.ws_allowed_origins}
            if origin.rstrip("/").lower() not in allowed_origins:
                await websocket.close(code=4403, reason=sanitize_ws_close_reason("WS_ORIGIN_FORBIDDEN"))
                return

        await websocket.accept()
        guard_state = None
        twilio_bridge: TwilioMediaStreamBridge | None = None
        token = websocket.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not token:
            token = websocket.query_params.get("token", "")
        try:
            guard_state = rt.ws_governor.begin_handshake(client_ip)
            # Support Twilio `<Stream>` first-frame `<Parameter name="stream_token">` authentication!
            if not token:
                first_raw = await websocket.receive_text()
                if len(first_raw.encode("utf-8")) > rt.settings.ws_preauth_max_payload_bytes:
                    raise WsSecurityError("PREAUTH_PAYLOAD_TOO_LARGE", "Pre-auth payload exceeded limit", 1009)
                try:
                    first_obj = json.loads(first_raw)
                except json.JSONDecodeError as exc:
                    raise WsSecurityError("WS_INVALID_JSON", "Malformed JSON in pre-auth frame", 1003) from exc
                if isinstance(first_obj, dict) and first_obj.get("event") == "start":
                    twilio_bridge = TwilioMediaStreamBridge()
                    tw_ev = twilio_bridge.handle_inbound_json(first_raw)
                    token = tw_ev.custom_parameters.get("stream_token", "")
            rt.ws_governor.authenticate(guard_state, token, session_id=session_id)
            rt.get_session(session_id)
        except (WsSecurityError, KeyError) as exc:
            if guard_state is not None:
                rt.ws_governor.release_pending_handshake(guard_state)
            code = exc.ws_close_code if isinstance(exc, WsSecurityError) else 4404
            err_tag = exc.code if isinstance(exc, WsSecurityError) else "SESSION_NOT_FOUND"
            await websocket.close(code=code, reason=sanitize_ws_close_reason(err_tag))
            return
        except WebSocketDisconnect:
            if guard_state is not None:
                rt.ws_governor.release_pending_handshake(guard_state)
            return

        try:
            while True:
                raw_text = await websocket.receive_text()
                rt.ws_governor.check_live_session(guard_state, token, session_id=session_id)
                if len(raw_text.encode("utf-8")) > rt.settings.ws_preauth_max_payload_bytes:
                    raise WsSecurityError("WS_PAYLOAD_TOO_LARGE", "Payload exceeded limit", 1009)
                try:
                    msg = json.loads(raw_text)
                except json.JSONDecodeError as exc:
                    raise WsSecurityError("WS_INVALID_JSON", "Malformed JSON frame", 1003) from exc
                if not isinstance(msg, dict):
                    raise WsSecurityError("WS_INVALID_FRAME", "Frame payload must be a JSON object", 1003)

                # Twilio `<Stream>` media/mark/stop frames
                if twilio_bridge is not None and "event" in msg:
                    tw_ev = twilio_bridge.handle_inbound_json(raw_text)
                    if tw_ev.event_type == "media":
                        ctx = rt.get_session(session_id)
                        if not ctx.mute.is_muted and tw_ev.pcm16_audio:
                            ctx.vad.push_audio_frame(
                                tw_ev.pcm16_audio,
                                provisional_item_id=f"tw_{tw_ev.stream_sid}",
                                assistant_is_playing=ctx.playback.is_playing,
                            )
                    elif tw_ev.event_type == "stop":
                        await rt.close_session(session_id)
                        break
                    await websocket.send_json({"event": "ack", "received": tw_ev.event_type})
                    continue

                msg_type = str(msg.get("type", ""))
                CallProtocolAllowlist.validate(msg_type)

                if msg_type == "client.ping":
                    await websocket.send_json({"type": "server.pong", "session_id": session_id})
                elif msg_type in ("client.mute", "client.unmute"):
                    ctx = rt.get_session(session_id)
                    try:
                        mute_res = ctx.mute.set_muted(msg_type == "client.mute", current_seq=int(msg.get("seq", 1)))
                    except MuteControlQueueSaturatedError:
                        await rt.close_session(session_id)
                        await websocket.close(
                            code=1011,
                            reason=sanitize_ws_close_reason("MUTE_QUEUE_SATURATED_SESSION_CLOSED"),
                        )
                        return
                    rt.control_bus.publish(
                        session_id,
                        "state_delta",
                        {"muted": mute_res.is_muted, "generation": mute_res.generation},
                    )
                    await websocket.send_json(
                        {"type": "server.mute_state", "muted": mute_res.is_muted, "generation": mute_res.generation}
                    )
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
        finally:
            if guard_state is not None:
                rt.ws_governor.release_pending_handshake(guard_state)

    @app.get("/readyz")
    async def readyz() -> Any:
        ready = rt.kill_switch.state.level != KillSwitchLevel.GLOBAL_KILL
        payload = {
            "status": "ready" if ready else "draining",
            "ready": ready,
            "service": rt.settings.service_name,
            "version": __version__,
            "kill_switch": rt.kill_switch.state.level.value,
        }
        if not ready:
            return JSONResponse(status_code=503, content=payload)
        return payload

    @app.post("/v1/admin/kill-switch", dependencies=[admin_dep])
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
            "shed_lanes": list(req.shed_lanes or []),
        }

    @app.post("/v1/eval/run", dependencies=[admin_dep])
    async def run_eval(req: EvalRunRequest) -> dict[str, Any]:
        harness = VoiceEvalHarness(settings=rt.settings)
        return await harness.run_full_suite(runs_per_case=req.runs_per_case)

    app.mount("/mcp", mcp_http_app)
    effective_hosts = (
        allowed_hosts
        if allowed_hosts is not None
        else resolve_allowed_hosts("meowvoice", extra_hosts=tuple(rt.settings.allowed_hosts))
    )
    install_standard_http_governance(
        app,
        service_name=rt.settings.service_name,
        max_requests_per_minute=rate_limit_rpm,
        redis_url=rt.settings.redis_url,
        kill_switch_provider=lambda: rt.kill_switch.state.level.value,
        environment=effective_env,
        allowed_hosts=effective_hosts,
    )
    return app
