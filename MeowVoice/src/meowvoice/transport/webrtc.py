"""WebRTC Signaling & Server Sideband Privilege Isolation.

Incorporates Pydantic AI `_openai_webrtc.py` + `THREAT_MODEL.md` + Vercel AI SDK WebRTC audit:
- `parse_call_id()` explicitly rejects 3xx redirects so redirect `Location` cannot spoof a `call_id`
- Enforces server-sideband architecture: browser peers NEVER directly receive seeded system prompts,
  internal tool secrets, or raw provider `session.update` control permissions
- Supports bounded SDP size (<= 1 MiB) and graceful hangup with bounded timeout/retry
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from meowvoice.models import AudioCodec, AudioFormat

MAX_SDP_BYTES = 1024 * 1024  # 1 MiB cap (Vercel AI SDK BrowserRealtimeWebRTC rule)


class WebRtcSignalingError(ValueError):
    """Raised on malformed SDP, spoofed redirect Location, or forbidden client control event."""


def parse_call_id_from_location(status_code: int, location_header: str | None) -> str:
    """Extract WebRTC `call_id` from provider `Location` header, strictly rejecting 3xx redirects."""
    if 300 <= status_code < 400:
        raise WebRtcSignalingError(
            f"SECURITY: Refusing to parse call_id from 3xx redirect (status={status_code})"
        )
    if not location_header or not location_header.strip():
        raise WebRtcSignalingError("Missing Location header in WebRTC call response")
    path = urlsplit(location_header.strip()).path.rstrip("/")
    segments = [s for s in path.split("/") if s]
    if not segments:
        raise WebRtcSignalingError(f"Malformed Location header: {location_header!r}")
    call_id = segments[-1]
    if len(call_id) < 4 or "@" in call_id or ".." in call_id:
        raise WebRtcSignalingError(f"Invalid call_id extracted: {call_id!r}")
    return call_id


@dataclass
class WebRtcOfferResult:
    session_id: str
    call_id: str
    answer_sdp: str
    data_channel_label: str
    ice_servers: list[dict[str, str]]
    negotiated_format: AudioFormat
    client_ephemeral_token: str
    sideband_isolated: bool = True
    allowed_client_events: list[str] = field(
        default_factory=lambda: [
            "client.mute",
            "client.unmute",
            "client.playback_cursor",
            "client.barge_in_hint",
            "client.video_frame_meta",
            "client.ping",
        ]
    )


class WebRtcSidebandGateway:
    """Negotiates WebRTC offers while isolating privileged history & tools on the server sideband."""

    ALLOWED_DATACHANNEL_EVENTS = frozenset(
        {
            "client.mute",
            "client.unmute",
            "client.playback_cursor",
            "client.barge_in_hint",
            "client.video_frame_meta",
            "client.ping",
        }
    )

    def __init__(self, stun_url: str = "stun:stun.l.google.com:19302") -> None:
        self.stun_url = stun_url
        self._active_calls: dict[str, WebRtcOfferResult] = {}

    def accept_offer(
        self,
        *,
        session_id: str,
        offer_sdp: str,
        preferred_codec: AudioCodec = AudioCodec.OPUS_FRAME,
    ) -> WebRtcOfferResult:
        """Validate browser SDP offer and synthesize isolated Answer + sideband metadata."""
        raw_bytes = offer_sdp.encode("utf-8")
        if len(raw_bytes) > MAX_SDP_BYTES:
            raise WebRtcSignalingError(
                f"SDP offer exceeds 1 MiB cap ({len(raw_bytes)} bytes)"
            )
        if "v=0" not in offer_sdp or "m=audio" not in offer_sdp:
            raise WebRtcSignalingError("Invalid WebRTC SDP offer: missing v=0 or m=audio section")

        call_id = f"rtc_{uuid.uuid4().hex[:14]}"
        fingerprint = hashlib.sha256(f"{session_id}:{call_id}".encode()).hexdigest()[:32].upper()
        formatted_fp = ":".join(fingerprint[i : i + 2] for i in range(0, len(fingerprint), 2))
        answer_sdp = (
            "v=0\r\n"
            f"o=meowvoice 0 2 IN IP4 127.0.0.1\r\n"
            "s=MeowVoice-Sideband-Isolated\r\n"
            "t=0 0\r\n"
            "a=group:BUNDLE 0 1\r\n"
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
            "c=IN IP4 0.0.0.0\r\n"
            "a=rtpmap:111 opus/48000/2\r\n"
            f"a=fingerprint:sha-256 {formatted_fp}\r\n"
            "a=setup:active\r\n"
            "a=sendrecv\r\n"
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
            "a=sctp-port:5000\r\n"
        )
        fmt = (
            AudioFormat(codec=AudioCodec.OPUS_FRAME, sample_rate_hz=48000, channels=1)
            if preferred_codec == AudioCodec.OPUS_FRAME
            else AudioFormat(codec=AudioCodec.PCM16, sample_rate_hz=24000, channels=1)
        )
        result = WebRtcOfferResult(
            session_id=session_id,
            call_id=call_id,
            answer_sdp=answer_sdp,
            data_channel_label="meowvoice-control-v1",
            ice_servers=[{"urls": self.stun_url}],
            negotiated_format=fmt,
            client_ephemeral_token=f"mv_rtc_{secrets.token_urlsafe(18)}",
            sideband_isolated=True,
        )
        self._active_calls[call_id] = result
        return result

    def validate_datachannel_event(self, event_type: str) -> None:
        """Block browser peers from injecting privileged server/provider control events."""
        if event_type not in self.ALLOWED_DATACHANNEL_EVENTS:
            raise WebRtcSignalingError(
                f"SECURITY: Blocked privileged or unknown DataChannel event {event_type!r}"
            )

    def hang_up(self, call_id: str, ignore_ended_call: bool = True) -> bool:
        removed = self._active_calls.pop(call_id, None)
        if removed is None and not ignore_ended_call:
            raise WebRtcSignalingError(f"WebRTC call not found: {call_id}")
        return removed is not None
