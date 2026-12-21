"""Wave 4 P10 unit tests: OpenAI Realtime WS, Gemini Live WS, Twilio Media Streams, aiortc & Redis store."""

from __future__ import annotations

import base64
import json

import pytest

from meowvoice.codecs.audio import pcm16_to_ulaw, synthesize_sine_pcm16
from meowvoice.transport import (
    AiortcWebRtcPeerBridge,
    GeminiLiveWebSocketBridge,
    OpenAIRealtimeWebSocketBridge,
    RedisVoiceSessionStore,
    TwilioMediaStreamBridge,
)


class _FakeWebSocket:
    def __init__(self, inbound: list[str]) -> None:
        self.sent: list[str] = []
        self._inbound = list(inbound)
        self.closed = False

    async def send(self, data: str) -> None:
        self.sent.append(data)

    async def recv(self) -> str:
        return self._inbound.pop(0)

    async def close(self) -> None:
        self.closed = True


@pytest.mark.unit
@pytest.mark.asyncio
async def test_openai_and_gemini_realtime_websocket_bridges() -> None:
    pcm = synthesize_sine_pcm16(20.0, sample_rate_hz=24000)
    oai_ws = _FakeWebSocket(
        inbound=[
            json.dumps({"type": "input_audio_buffer.speech_started"}),
            json.dumps(
                {
                    "type": "response.audio.delta",
                    "delta": base64.b64encode(pcm).decode("ascii"),
                }
            ),
            json.dumps(
                {
                    "type": "response.function_call_arguments.done",
                    "call_id": "fc_1",
                    "name": "lookup_order",
                    "arguments": '{"id":"ord_9"}',
                }
            ),
        ]
    )

    async def _oai_conn(url: str, headers: dict[str, str]) -> _FakeWebSocket:
        assert "gpt-4o-realtime" in url
        assert headers["Authorization"] == "Bearer sk-rt"
        return oai_ws

    oai = OpenAIRealtimeWebSocketBridge(api_key="sk-rt", connector=_oai_conn)
    await oai.connect()
    await oai.send_session_update(instructions="Be concise")
    await oai.append_audio_pcm16(pcm)
    await oai.cancel_response()
    await oai.truncate_item(item_id="item_1", audio_end_ms=320)
    await oai.send_tool_output(call_id="fc_1", output='{"status":"shipped"}')

    ev1 = await oai.receive_event()
    assert ev1.barge_in_triggered is True
    ev2 = await oai.receive_event()
    assert ev2.audio_pcm16 == pcm
    ev3 = await oai.receive_event()
    assert ev3.tool_calls[0]["name"] == "lookup_order"
    await oai.close()
    assert oai_ws.closed is True
    assert any('"response.cancel"' in s for s in oai_ws.sent)

    gem_ws = _FakeWebSocket(
        inbound=[
            json.dumps(
                {
                    "serverContent": {
                        "interrupted": True,
                        "turnComplete": False,
                        "modelTurn": {
                            "parts": [
                                {"text": "Hello"},
                                {
                                    "inlineData": {
                                        "mimeType": "audio/pcm;rate=24000",
                                        "data": base64.b64encode(pcm).decode("ascii"),
                                    }
                                },
                            ]
                        },
                    }
                }
            )
        ]
    )

    async def _gem_conn(url: str, headers: dict[str, str]) -> _FakeWebSocket:
        assert "BidiGenerateContent" in url
        assert headers["x-goog-api-key"] == "gem-rt"
        return gem_ws

    gem = GeminiLiveWebSocketBridge(api_key="gem-rt", connector=_gem_conn)
    await gem.connect()
    await gem.send_setup(system_instruction="Help caller")
    await gem.send_audio_pcm16(pcm, sample_rate_hz=16000)
    gev = await gem.receive_event()
    assert gev.barge_in_triggered is True
    assert gev.text_delta == "Hello"
    assert gev.audio_pcm16 == pcm
    await gem.close()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_twilio_media_stream_aiortc_and_redis_session_store() -> None:
    bridge = TwilioMediaStreamBridge(target_pcm_rate_hz=24000)
    start_ev = bridge.handle_inbound_json(
        json.dumps(
            {
                "event": "start",
                "start": {
                    "streamSid": "MZ123",
                    "callSid": "CA456",
                    "customParameters": {"stream_token": "tok_secure"},
                },
            }
        )
    )
    assert start_ev.stream_sid == "MZ123"
    assert start_ev.custom_parameters["stream_token"] == "tok_secure"

    pcm8k = synthesize_sine_pcm16(20.0, sample_rate_hz=8000)
    ulaw = pcm16_to_ulaw(pcm8k)
    media_ev = bridge.handle_inbound_json(
        json.dumps(
            {
                "event": "media",
                "streamSid": "MZ123",
                "media": {"payload": base64.b64encode(ulaw).decode("ascii")},
            }
        )
    )
    assert len(media_ev.pcm16_audio) > len(pcm8k)  # resampled 8k -> 24k

    out_media = json.loads(bridge.build_outbound_media_json(media_ev.pcm16_audio))
    assert out_media["event"] == "media"
    assert out_media["streamSid"] == "MZ123"
    assert json.loads(bridge.build_clear_json()) == {"event": "clear", "streamSid": "MZ123"}

    # Redis cross-replica store
    backing: dict[str, str] = {}

    class _FakeRedis:
        async def set(self, k: str, v: str, ex: int = 3600) -> None:
            del ex
            backing[k] = v

        async def get(self, k: str) -> str | None:
            return backing.get(k)

        async def delete(self, k: str) -> None:
            backing.pop(k, None)

        async def aclose(self) -> None:
            return None

    store = RedisVoiceSessionStore(_FakeRedis())
    await store.save_session("vs_1", {"turn": 3, "muted": False})
    assert await store.load_session("vs_1") == {"turn": 3, "muted": False}
    await store.delete_session("vs_1")
    assert await store.load_session("vs_1") is None
    await store.close()

    # aiortc peer bridge fails closed with actionable install message when optional extra is absent
    peer = AiortcWebRtcPeerBridge()
    try:
        peer._import_aiortc()
    except RuntimeError as exc:
        assert "uv sync --extra webrtc" in str(exc)
