"""Wave 4 P10: Production Realtime Voice Transport Bridges.

Reusable plug-and-play production adapters for any voice/telephony project:
1. `OpenAIRealtimeWebSocketBridge`: OpenAI Realtime API WS wire protocol + barge-in `response.cancel`.
2. `GeminiLiveWebSocketBridge`: Gemini Multimodal Live BidiGenerateContent WS wire protocol.
3. `TwilioMediaStreamBridge`: Twilio `<Stream>` WS μ-law 8kHz <-> PCM16 bidirectional bridge + `clear`/`mark`.
4. `AiortcWebRtcPeerBridge`: Lazy-imported real `aiortc` RTCPeerConnection SDP negotiation (`uv sync --extra webrtc`).
5. `RedisVoiceSessionStore`: Async Redis cross-replica voice session store (`uv sync --extra production`).
"""

from __future__ import annotations

import base64
import importlib
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from meowvoice.codecs.audio import pcm16_to_ulaw, resample_pcm16, ulaw_to_pcm16
from meowvoice.transport.webrtc import MAX_SDP_BYTES, WebRtcSignalingError


class AsyncWebSocketProtocol(Protocol):
    async def send(self, data: str) -> Any: ...
    async def recv(self) -> str | bytes: ...
    async def close(self) -> Any: ...


WsConnector = Callable[[str, dict[str, str]], Awaitable[AsyncWebSocketProtocol]]


async def _default_ws_connect(url: str, headers: dict[str, str]) -> AsyncWebSocketProtocol:
    import websockets

    conn: Any = await websockets.connect(url, additional_headers=headers)
    return conn  # type: ignore[no-any-return]


@dataclass(frozen=True, slots=True)
class ParsedRealtimeEvent:
    provider: str
    event_type: str
    audio_pcm16: bytes = b""
    text_delta: str = ""
    barge_in_triggered: bool = False
    turn_complete: bool = False
    tool_calls: tuple[dict[str, Any], ...] = ()
    raw: dict[str, Any] = field(default_factory=dict)


class OpenAIRealtimeWebSocketBridge:
    """Real OpenAI Realtime WebSocket wire-protocol adapter (`wss://api.openai.com/v1/realtime`)."""

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "gpt-4o-realtime-preview",
        base_wss_url: str = "wss://api.openai.com/v1/realtime",
        connector: WsConnector | None = None,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.base_wss_url = base_wss_url
        self._connector = connector or _default_ws_connect
        self._ws: AsyncWebSocketProtocol | None = None

    async def connect(self) -> None:
        url = f"{self.base_wss_url}?model={self.model}"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "OpenAI-Beta": "realtime=v1",
        }
        self._ws = await self._connector(url, headers)

    def _require_ws(self) -> AsyncWebSocketProtocol:
        if self._ws is None:
            raise RuntimeError("OpenAIRealtimeWebSocketBridge is not connected.")
        return self._ws

    async def send_session_update(
        self,
        *,
        instructions: str,
        voice: str = "alloy",
        input_audio_format: str = "pcm16",
        output_audio_format: str = "pcm16",
        tools: list[dict[str, Any]] | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "type": "session.update",
            "session": {
                "instructions": instructions,
                "voice": voice,
                "input_audio_format": input_audio_format,
                "output_audio_format": output_audio_format,
                "modalities": ["audio", "text"],
                "tools": tools or [],
            },
        }
        await self._require_ws().send(json.dumps(payload, ensure_ascii=False))

    async def append_audio_pcm16(self, pcm_bytes: bytes) -> None:
        payload = {
            "type": "input_audio_buffer.append",
            "audio": base64.b64encode(pcm_bytes).decode("ascii"),
        }
        await self._require_ws().send(json.dumps(payload))

    async def cancel_response(self) -> None:
        """Emit immediate server-side `response.cancel` on user barge-in."""
        await self._require_ws().send(json.dumps({"type": "response.cancel"}))

    async def truncate_item(
        self,
        *,
        item_id: str,
        audio_end_ms: int,
        content_index: int = 0,
    ) -> None:
        """Align server conversation history to actual client heard milliseconds."""
        payload = {
            "type": "conversation.item.truncate",
            "item_id": item_id,
            "content_index": max(0, content_index),
            "audio_end_ms": max(0, audio_end_ms),
        }
        await self._require_ws().send(json.dumps(payload))

    async def send_tool_output(self, *, call_id: str, output: str) -> None:
        await self._require_ws().send(
            json.dumps(
                {
                    "type": "conversation.item.create",
                    "item": {
                        "type": "function_call_output",
                        "call_id": call_id,
                        "output": output,
                    },
                },
                ensure_ascii=False,
            )
        )
        await self._require_ws().send(json.dumps({"type": "response.create"}))

    @staticmethod
    def parse_server_event(raw_frame: str | bytes) -> ParsedRealtimeEvent:
        text = raw_frame.decode("utf-8", errors="replace") if isinstance(raw_frame, bytes) else raw_frame
        obj = json.loads(text)
        ev_type = str(obj.get("type", "unknown"))
        if ev_type == "response.audio.delta":
            audio = base64.b64decode(str(obj.get("delta", ""))) if obj.get("delta") else b""
            return ParsedRealtimeEvent(provider="openai", event_type=ev_type, audio_pcm16=audio, raw=obj)
        if ev_type in ("response.audio_transcript.delta", "response.text.delta"):
            return ParsedRealtimeEvent(
                provider="openai", event_type=ev_type, text_delta=str(obj.get("delta", "")), raw=obj
            )
        if ev_type == "input_audio_buffer.speech_started":
            return ParsedRealtimeEvent(
                provider="openai", event_type=ev_type, barge_in_triggered=True, raw=obj
            )
        if ev_type == "response.function_call_arguments.done":
            call = {
                "call_id": str(obj.get("call_id", "")),
                "name": str(obj.get("name", "")),
                "arguments": str(obj.get("arguments", "{}")),
            }
            return ParsedRealtimeEvent(
                provider="openai", event_type=ev_type, tool_calls=(call,), raw=obj
            )
        if ev_type == "response.done":
            return ParsedRealtimeEvent(provider="openai", event_type=ev_type, turn_complete=True, raw=obj)
        return ParsedRealtimeEvent(provider="openai", event_type=ev_type, raw=obj)

    async def receive_event(self) -> ParsedRealtimeEvent:
        frame = await self._require_ws().recv()
        return self.parse_server_event(frame)

    async def close(self) -> None:
        if self._ws is not None:
            await self._ws.close()
            self._ws = None


class GeminiLiveWebSocketBridge:
    """Real Gemini Multimodal Live API (`BidiGenerateContent`) WebSocket wire-protocol adapter."""

    DEFAULT_WSS_URL = (
        "wss://generativelanguage.googleapis.com/ws/"
        "google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent"
    )

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "models/gemini-2.5-flash-native-audio-preview",
        wss_url: str = DEFAULT_WSS_URL,
        connector: WsConnector | None = None,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.wss_url = wss_url
        self._connector = connector or _default_ws_connect
        self._ws: AsyncWebSocketProtocol | None = None

    async def connect(self) -> None:
        headers = {"x-goog-api-key": self.api_key} if self.api_key else {}
        self._ws = await self._connector(self.wss_url, headers)

    def _require_ws(self) -> AsyncWebSocketProtocol:
        if self._ws is None:
            raise RuntimeError("GeminiLiveWebSocketBridge is not connected.")
        return self._ws

    async def send_setup(
        self,
        *,
        system_instruction: str,
        tools: list[dict[str, Any]] | None = None,
    ) -> None:
        setup_obj: dict[str, Any] = {
            "model": self.model,
            "generationConfig": {"responseModalities": ["AUDIO"]},
            "systemInstruction": {"parts": [{"text": system_instruction}]},
        }
        if tools:
            setup_obj["tools"] = tools
        await self._require_ws().send(json.dumps({"setup": setup_obj}, ensure_ascii=False))

    async def send_audio_pcm16(self, pcm_bytes: bytes, *, sample_rate_hz: int = 16000) -> None:
        payload = {
            "realtimeInput": {
                "mediaChunks": [
                    {
                        "mimeType": f"audio/pcm;rate={sample_rate_hz}",
                        "data": base64.b64encode(pcm_bytes).decode("ascii"),
                    }
                ]
            }
        }
        await self._require_ws().send(json.dumps(payload))

    async def send_tool_response(self, *, function_responses: list[dict[str, Any]]) -> None:
        await self._require_ws().send(
            json.dumps({"toolResponse": {"functionResponses": function_responses}}, ensure_ascii=False)
        )

    @staticmethod
    def parse_server_event(raw_frame: str | bytes) -> ParsedRealtimeEvent:
        text = raw_frame.decode("utf-8", errors="replace") if isinstance(raw_frame, bytes) else raw_frame
        obj = json.loads(text)
        server_content = obj.get("serverContent") or {}
        tool_call = obj.get("toolCall") or {}

        if tool_call:
            fcs = tuple(dict(fc) for fc in (tool_call.get("functionCalls") or []) if isinstance(fc, dict))
            return ParsedRealtimeEvent(provider="gemini", event_type="toolCall", tool_calls=fcs, raw=obj)

        if server_content:
            interrupted = bool(server_content.get("interrupted", False))
            turn_complete = bool(server_content.get("turnComplete", False))
            audio_chunks: list[bytes] = []
            text_chunks: list[str] = []
            model_turn = server_content.get("modelTurn") or {}
            for part in model_turn.get("parts") or []:
                if not isinstance(part, dict):
                    continue
                if "text" in part:
                    text_chunks.append(str(part["text"]))
                inline = part.get("inlineData") or {}
                if inline.get("data") and str(inline.get("mimeType", "")).startswith("audio/"):
                    audio_chunks.append(base64.b64decode(str(inline["data"])))
            return ParsedRealtimeEvent(
                provider="gemini",
                event_type="serverContent",
                audio_pcm16=b"".join(audio_chunks),
                text_delta="".join(text_chunks),
                barge_in_triggered=interrupted,
                turn_complete=turn_complete,
                raw=obj,
            )
        return ParsedRealtimeEvent(provider="gemini", event_type="control", raw=obj)

    async def receive_event(self) -> ParsedRealtimeEvent:
        frame = await self._require_ws().recv()
        return self.parse_server_event(frame)

    async def close(self) -> None:
        if self._ws is not None:
            await self._ws.close()
            self._ws = None


@dataclass
class TwilioMediaStreamEvent:
    event_type: str
    stream_sid: str = ""
    call_sid: str = ""
    custom_parameters: dict[str, str] = field(default_factory=dict)
    pcm16_audio: bytes = b""
    mark_name: str = ""


class TwilioMediaStreamBridge:
    """Bidirectional Twilio `<Stream>` WebSocket codec & barge-in `clear` bridge (8kHz u-law <-> PCM16)."""

    def __init__(self, *, target_pcm_rate_hz: int = 24000) -> None:
        self.target_pcm_rate_hz = target_pcm_rate_hz
        self.stream_sid: str = ""
        self.call_sid: str = ""
        self.custom_parameters: dict[str, str] = {}

    def handle_inbound_json(self, raw_json: str) -> TwilioMediaStreamEvent:
        obj = json.loads(raw_json)
        ev = str(obj.get("event", "unknown"))
        if ev == "start":
            start = obj.get("start") or {}
            self.stream_sid = str(start.get("streamSid") or obj.get("streamSid") or "")
            self.call_sid = str(start.get("callSid") or "")
            raw_params = start.get("customParameters") or {}
            self.custom_parameters = {str(k): str(v) for k, v in raw_params.items()}
            return TwilioMediaStreamEvent(
                event_type="start",
                stream_sid=self.stream_sid,
                call_sid=self.call_sid,
                custom_parameters=dict(self.custom_parameters),
            )
        if ev == "media":
            payload_b64 = str((obj.get("media") or {}).get("payload", ""))
            ulaw = base64.b64decode(payload_b64) if payload_b64 else b""
            pcm8k = ulaw_to_pcm16(ulaw)
            pcm_out = (
                resample_pcm16(pcm8k, 8000, self.target_pcm_rate_hz)
                if self.target_pcm_rate_hz != 8000
                else pcm8k
            )
            return TwilioMediaStreamEvent(
                event_type="media",
                stream_sid=str(obj.get("streamSid") or self.stream_sid),
                pcm16_audio=pcm_out,
            )
        if ev == "mark":
            return TwilioMediaStreamEvent(
                event_type="mark",
                stream_sid=str(obj.get("streamSid") or self.stream_sid),
                mark_name=str((obj.get("mark") or {}).get("name", "")),
            )
        return TwilioMediaStreamEvent(event_type=ev, stream_sid=str(obj.get("streamSid") or self.stream_sid))

    def build_outbound_media_json(self, pcm16_bytes: bytes, *, src_rate_hz: int | None = None) -> str:
        rate = src_rate_hz or self.target_pcm_rate_hz
        pcm8k = resample_pcm16(pcm16_bytes, rate, 8000) if rate != 8000 else pcm16_bytes
        ulaw = pcm16_to_ulaw(pcm8k)
        return json.dumps(
            {
                "event": "media",
                "streamSid": self.stream_sid,
                "media": {"payload": base64.b64encode(ulaw).decode("ascii")},
            }
        )

    def build_clear_json(self) -> str:
        """Emit Twilio `<Stream>` `clear` frame to instantly drop buffered speaker audio on barge-in."""
        return json.dumps({"event": "clear", "streamSid": self.stream_sid})

    def build_mark_json(self, mark_name: str) -> str:
        return json.dumps({"event": "mark", "streamSid": self.stream_sid, "mark": {"name": mark_name}})


class AiortcWebRtcPeerBridge:
    """Lazy-imported real `aiortc` WebRTC PeerConnection bridge (install via `uv sync --extra webrtc`)."""

    def __init__(self) -> None:
        self._peers: dict[str, Any] = {}

    @staticmethod
    def _import_aiortc() -> Any:
        try:
            return importlib.import_module("aiortc")
        except ImportError as exc:
            raise RuntimeError(
                "aiortc is required for real WebRTC media peers. "
                "Install via `uv sync --extra webrtc` in MeowVoice."
            ) from exc

    async def negotiate_offer(
        self,
        *,
        call_id: str,
        offer_sdp: str,
        offer_type: str = "offer",
    ) -> dict[str, str]:
        if len(offer_sdp.encode("utf-8")) > MAX_SDP_BYTES:
            raise WebRtcSignalingError("SDP offer exceeds 1 MiB cap")
        aiortc = self._import_aiortc()
        await self.close_call(call_id)
        pc = aiortc.RTCPeerConnection()
        try:
            await pc.setRemoteDescription(aiortc.RTCSessionDescription(sdp=offer_sdp, type=offer_type))
            answer = await pc.createAnswer()
            await pc.setLocalDescription(answer)
        except Exception:
            await pc.close()
            raise
        self._peers[call_id] = pc
        return {"call_id": call_id, "type": str(pc.localDescription.type), "sdp": str(pc.localDescription.sdp)}

    async def close_call(self, call_id: str) -> None:
        pc = self._peers.pop(call_id, None)
        if pc is not None:
            await pc.close()

    async def close_all(self) -> None:
        for cid in list(self._peers.keys()):
            await self.close_call(cid)


class RedisVoiceSessionStore:
    """Async Redis-backed cross-replica voice session state store (`uv sync --extra production`)."""

    def __init__(self, redis_client: Any, *, key_prefix: str = "meowvoice:session:") -> None:
        self._redis = redis_client
        self._prefix = key_prefix

    @classmethod
    def from_url(cls, redis_url: str, *, key_prefix: str = "meowvoice:session:") -> RedisVoiceSessionStore:
        try:
            aioredis: Any = importlib.import_module("redis.asyncio")
        except ImportError as exc:
            raise RuntimeError(
                "redis>=5.0.0 is required for RedisVoiceSessionStore.from_url(). "
                "Install via `uv sync --extra production` in MeowVoice."
            ) from exc
        return cls(aioredis.from_url(redis_url, decode_responses=True), key_prefix=key_prefix)

    async def save_session(
        self,
        session_id: str,
        state: dict[str, Any],
        *,
        ttl_seconds: int = 3600,
    ) -> None:
        await self._redis.set(
            f"{self._prefix}{session_id}",
            json.dumps(state, ensure_ascii=False),
            ex=ttl_seconds,
        )

    async def load_session(self, session_id: str) -> dict[str, Any] | None:
        raw = await self._redis.get(f"{self._prefix}{session_id}")
        if raw is None:
            return None
        text = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
        data = json.loads(text)
        return dict(data) if isinstance(data, dict) else None

    async def delete_session(self, session_id: str) -> None:
        await self._redis.delete(f"{self._prefix}{session_id}")

    async def close(self) -> None:
        if hasattr(self._redis, "aclose"):
            await self._redis.aclose()
        elif hasattr(self._redis, "close"):
            res = self._redis.close()
            if hasattr(res, "__await__"):
                await res
