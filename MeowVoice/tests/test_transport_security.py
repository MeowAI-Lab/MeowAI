"""Security & transport boundary tests: config redlines, Twilio/Telnyx/Plivo, WebRTC, WS, Cross-Replica & AG-UI."""

from __future__ import annotations

import base64
import hashlib
import hmac
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import ValidationError

from meowvoice.config import VoiceSettings
from meowvoice.models import AudioCodec
from meowvoice.transport import (
    AudioStrippedControlBus,
    CallProtocolAllowlist,
    CrossReplicaSessionRegistry,
    DtmfBuffer,
    ReplayProtectedTelnyxVerifier,
    TelephonySecurityError,
    WebRtcSidebandGateway,
    WebRtcSignalingError,
    WsConnectionGovernor,
    WsSecurityError,
    build_sip_initial_session_payload,
    build_twiml_stream_response,
    parse_call_id_from_location,
    sanitize_ws_close_reason,
    validate_host_header,
    verify_plivo_v3_signature,
    verify_twilio_signature,
)


@pytest.mark.security
def test_config_enforces_privacy_retry_and_fps_redlines() -> None:
    with pytest.raises(ValidationError):
        VoiceSettings(allow_silent_local_to_cloud_stt_fallback=True)
    with pytest.raises(ValidationError):
        VoiceSettings(llm_max_retries=2)
    with pytest.raises(ValidationError):
        VoiceSettings(video_target_fps=30.0)
    with pytest.raises(ValidationError):
        VoiceSettings(telemetry_privacy_mode="raw_audio")


@pytest.mark.security
def test_telephony_signatures_replay_host_sip_and_dtmf() -> None:
    # Host header rejects `@` userinfo spoofing
    assert validate_host_header("127.0.0.1:8030", ["127.0.0.1"]) == "127.0.0.1:8030"
    with pytest.raises(TelephonySecurityError):
        validate_host_header("evil.com@127.0.0.1", ["127.0.0.1"])

    # Twilio HMAC-SHA1 passes across :443 port variant & passes token via TwiML <Parameter>
    token = "twilio-secret"
    url_no_port = "https://voice.org-default.cn/v1/telephony/twilio/webhook"
    url_with_port = "https://voice.org-default.cn:443/v1/telephony/twilio/webhook"
    params = {"CallSid": "CA123", "From": "+8613800138000"}
    data = url_with_port + "".join(f"{k}{params[k]}" for k in sorted(params))
    sig = base64.b64encode(hmac.new(token.encode(), data.encode(), hashlib.sha1).digest()).decode()
    assert verify_twilio_signature(auth_token=token, url=url_no_port, params=params, signature_header=sig)
    assert not verify_twilio_signature(auth_token=token, url=url_no_port, params=params, signature_header="bad")

    twiml = build_twiml_stream_response(
        wss_url="wss://voice.org-default.cn/v1/voice/ws/vs_1", session_id="vs_1", stream_token="tok123"
    )
    assert '<Parameter name="stream_token" value="tok123" />' in twiml

    # Telnyx Ed25519 + 5m anti-replay window
    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    now_ts = int(time.time())
    body = b'{"event_type":"call.initiated"}'
    telnyx_sig = base64.b64encode(priv.sign(f"{now_ts}|".encode() + body)).decode()
    verifier = ReplayProtectedTelnyxVerifier(replay_window_seconds=300)
    assert verifier.verify(
        public_key_bytes=pub_bytes, timestamp_header=str(now_ts), signature_b64=telnyx_sig, raw_body=body, now_ts=float(now_ts)
    )
    # Exact replay MUST fail
    assert not verifier.verify(
        public_key_bytes=pub_bytes, timestamp_header=str(now_ts), signature_b64=telnyx_sig, raw_body=body, now_ts=float(now_ts)
    )
    # Expired (>5m) MUST fail
    assert not verifier.verify(
        public_key_bytes=pub_bytes, timestamp_header=str(now_ts - 400), signature_b64=telnyx_sig, raw_body=body, now_ts=float(now_ts)
    )

    # Plivo HMAC-SHA256 V3
    plivo_tok = "plivo-secret"
    nonce = "n999"
    p_url = "https://voice.org-default.cn/v1/telephony/plivo/webhook"
    p_payload = f"POST{p_url}CallUUIDabc.{nonce}"
    p_sig = base64.b64encode(hmac.new(plivo_tok.encode(), p_payload.encode(), hashlib.sha256).digest()).decode()
    assert verify_plivo_v3_signature(
        auth_token=plivo_tok, method="POST", url=p_url, nonce=nonce, signature_header=p_sig, params={"CallUUID": "abc"}
    )

    # SIP payload honors negotiated G.711 (fixes OpenAI SIP forced-PCM16 bug)
    sip_payload = build_sip_initial_session_payload(call_id="sip_1", carrier_codec=AudioCodec.G711_ULAW, sample_rate_hz=8000)
    assert sip_payload["input_audio_format"] == "g711_ulaw"
    assert sip_payload["output_audio_format"] == "g711_ulaw"

    # DTMF `#` terminator and 1.5s idle flush
    dtmf = DtmfBuffer(idle_flush_ms=1500.0)
    assert dtmf.push("4", 100.0) is None
    assert dtmf.push("0", 200.0) is None
    assert dtmf.push("2", 300.0) is None
    ev_hash = dtmf.push("#", 400.0)
    assert ev_hash is not None and ev_hash.digits == "402" and ev_hash.terminated_by_hash
    dtmf.push("8", 1000.0)
    assert dtmf.poll_idle_flush(2000.0) is None
    ev_idle = dtmf.poll_idle_flush(2600.0)
    assert ev_idle is not None and ev_idle.digits == "8" and not ev_idle.terminated_by_hash


@pytest.mark.security
async def test_webrtc_sideband_ws_hardening_cross_replica_and_audio_stripped_bus() -> None:
    # WebRTC rejects 3xx redirect Location spoofing
    with pytest.raises(WebRtcSignalingError):
        parse_call_id_from_location(302, "https://attacker.tld/calls/fake_call")
    assert parse_call_id_from_location(201, "https://api.openai.com/v1/realtime/calls/rtc_9988") == "rtc_9988"

    rtc = WebRtcSidebandGateway()
    offer = rtc.accept_offer(session_id="vs_rtc", offer_sdp="v=0\r\nm=audio 9 RTP/SAVPF 111\r\n")
    assert offer.sideband_isolated is True
    rtc.validate_datachannel_event("client.mute")
    with pytest.raises(WebRtcSignalingError):
        rtc.validate_datachannel_event("session.update")

    # WS governor: pre-auth payload limit, IP limit, 60s re-auth, 1h cap, CallProtocol allowlist, <=120B UTF-8 close
    gov = WsConnectionGovernor(
        expected_bearer_token="tok",
        preauth_max_payload_bytes=64,
        max_pending_per_ip=1,
        reauth_interval_seconds=60,
        hard_session_max_seconds=3600,
    )
    st = gov.begin_handshake("10.0.0.1", now_mono=0.0)
    with pytest.raises(WsSecurityError):
        gov.begin_handshake("10.0.0.1", now_mono=0.0)
    with pytest.raises(WsSecurityError):
        gov.buffer_preauth_frame(st, b"x" * 100)
    gov.buffer_preauth_frame(st, b"ok")
    flushed = gov.authenticate(st, "tok", now_mono=1.0)
    assert flushed == [b"ok"]

    # Revoked token caught at 60s re-auth
    gov.revoke_token("tok")
    with pytest.raises(WsSecurityError):
        gov.check_live_session(st, "tok", now_mono=65.0)

    # Hard 1h cap
    st2 = gov.begin_handshake("10.0.0.2", now_mono=0.0)
    gov._revoked_tokens.clear()
    gov.authenticate(st2, "tok", now_mono=1.0)
    with pytest.raises(WsSecurityError):
        gov.check_live_session(st2, "tok", now_mono=3601.0)

    # CallProtocol blocks raw session.update
    CallProtocolAllowlist.validate("audio.append")
    with pytest.raises(WsSecurityError):
        CallProtocolAllowlist.validate("session.update")

    # UTF-8 byte-safe <= 120B close reason (CJK safe!)
    reason = sanitize_ws_close_reason("ERR_VOICE", "中文详细错误说明" * 20, max_utf8_bytes=120)
    assert len(reason.encode("utf-8")) <= 120

    # Cross-replica smooth handoff (eliminates AgentScope HTTP 409)
    reg = CrossReplicaSessionRegistry(replica_id="pod-a")
    evicted_epochs: list[int] = []

    async def _on_evict(_sid: str, epoch: int) -> None:
        evicted_epochs.append(epoch)

    l1 = await reg.claim_session("vs_shared", replica_id="pod-a", on_evicted=_on_evict)
    l2 = await reg.claim_session("vs_shared", replica_id="pod-b")
    assert l1.lease_epoch == 1 and l2.lease_epoch == 2 and evicted_epochs == [2]

    # Audio-Stripped SSE Bus strips raw PCM/audio fields
    bus = AudioStrippedControlBus()
    ev = bus.publish("vs_shared", "text_delta", {"delta": "你好", "audio_pcm": b"\x00\x01" * 100, "audio_b64": "AAAA"})
    assert "audio_pcm" not in ev.payload and "audio_b64" not in ev.payload
    assert ev.payload["audio_pcm_stripped"] is True
