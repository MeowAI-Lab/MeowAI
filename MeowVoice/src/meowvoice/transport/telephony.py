"""Telephony (SIP/PSTN) Webhook Signature Verification, Anti-Replay, Codec Negotiation & DTMF.

Incorporates OpenClaw + OpenAI Agents SDK + Google ADK LiveKit SIP audit findings:
- Twilio HMAC-SHA1 with multi-port URL variant retry + TwiML `<Parameter>` token pass-through
  (Twilio strips WebSocket query params when opening Media Streams!)
- Telnyx Ed25519 signature verification + 5-minute anti-replay timestamp & nonce window
- Plivo HMAC-SHA256 V3 signature verification
- Strict Host / X-Forwarded-Host allowlist rejecting `@` userinfo injection
- Dynamic SIP session payload honoring negotiated G.711 u-law/A-law (fixes OpenAI SIP forced-PCM16 bug)
- DTMF digit accumulator with 1.5s idle timeout flush & `#` terminator
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import time
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from meowcore.http_ops import parse_http_host_header

from meowvoice.models import AudioCodec, AudioFormat


class TelephonySecurityError(PermissionError):
    """Raised when telephony webhook signature, host, or replay verification fails."""


def validate_host_header(host_header: str, allowed_hosts: list[str]) -> str:
    """Strictly validate RFC 3986 Host / X-Forwarded-Host header (supports IPv6, blocks XML/userinfo injection)."""
    cleaned = host_header.strip()
    parsed_host = parse_http_host_header(cleaned)
    if parsed_host is None:
        raise TelephonySecurityError(f"Invalid or spoofed Host header: {host_header!r}")
    if parsed_host not in {h.strip().lower().rstrip(".") for h in allowed_hosts}:
        raise TelephonySecurityError(f"Host {parsed_host!r} not in allowed_hosts")
    return cleaned


def _twilio_signature_for_url(auth_token: str, url: str, params: dict[str, str]) -> str:
    data = url + "".join(f"{k}{params[k]}" for k in sorted(params.keys()))
    digest = hmac.new(auth_token.encode("utf-8"), data.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(digest).decode("ascii")


def _url_port_variants(url: str) -> list[str]:
    """Generate Twilio multi-port variants (reverse proxies often add/strip :443 or :80)."""
    parts = urlsplit(url)
    variants = [url]
    netloc = parts.netloc
    if ":" in netloc:
        host_only = netloc.rsplit(":", 1)[0]
        variants.append(urlunsplit((parts.scheme, host_only, parts.path, parts.query, "")))
    else:
        default_port = "443" if parts.scheme == "https" else "80"
        variants.append(
            urlunsplit((parts.scheme, f"{netloc}:{default_port}", parts.path, parts.query, ""))
        )
    return list(dict.fromkeys(variants))


def verify_twilio_signature(
    *,
    auth_token: str,
    url: str,
    params: dict[str, str],
    signature_header: str,
) -> bool:
    """Verify Twilio X-Twilio-Signature (HMAC-SHA1) across proxy port variants."""
    if not signature_header:
        return False
    for candidate_url in _url_port_variants(url):
        expected = _twilio_signature_for_url(auth_token, candidate_url, params)
        if hmac.compare_digest(expected, signature_header.strip()):
            return True
    return False


def build_twiml_stream_response(*, wss_url: str, session_id: str, stream_token: str) -> str:
    """Emit XML-escaped TwiML passing auth token inside `<Parameter>` (Twilio strips WS query strings!)."""
    esc_url = html.escape(wss_url, quote=True)
    esc_sid = html.escape(session_id, quote=True)
    esc_tok = html.escape(stream_token, quote=True)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<Response><Connect>"
        f'<Stream url="{esc_url}">'
        f'<Parameter name="session_id" value="{esc_sid}" />'
        f'<Parameter name="stream_token" value="{esc_tok}" />'
        "</Stream>"
        "</Connect></Response>"
    )


_PLIVO_SEEN_NONCES: dict[str, float] = {}


def verify_plivo_v3_signature(
    *,
    auth_token: str,
    method: str,
    url: str,
    nonce: str,
    signature_header: str,
    params: dict[str, str] | None = None,
    replay_window_seconds: int = 300,
    now_ts: float | None = None,
    check_replay: bool = True,
) -> bool:
    """Verify Plivo V3 HMAC-SHA256 signature with reverse-proxy port normalization & nonce replay cache."""
    if not signature_header or not nonce:
        return False
    now = time.time() if now_ts is None else now_ts
    # Prune expired nonces
    expired = [k for k, exp in _PLIVO_SEEN_NONCES.items() if exp <= now]
    for k in expired:
        _PLIVO_SEEN_NONCES.pop(k, None)

    sig_clean = signature_header.strip()
    replay_key = hashlib.sha256(f"{nonce}:{sig_clean}".encode()).hexdigest()
    if check_replay and replay_key in _PLIVO_SEEN_NONCES:
        return False

    sorted_params = "".join(f"{k}{v}" for k, v in sorted((params or {}).items()))
    matched = False
    for candidate_url in _url_port_variants(url):
        base_url = candidate_url.split("?")[0]
        payload = f"{method.upper()}{base_url}{sorted_params}.{nonce}"
        digest = hmac.new(auth_token.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).digest()
        expected = base64.b64encode(digest).decode("ascii")
        if hmac.compare_digest(expected, sig_clean):
            matched = True
            break
    if matched and check_replay:
        if len(_PLIVO_SEEN_NONCES) >= 50_000:
            _PLIVO_SEEN_NONCES.pop(next(iter(_PLIVO_SEEN_NONCES)), None)
        _PLIVO_SEEN_NONCES[replay_key] = now + replay_window_seconds
    return matched


class ReplayProtectedTelnyxVerifier:
    """Telnyx Ed25519 webhook verifier with canonical base64 validation & 2x-skew-proof replay cache."""

    def __init__(self, replay_window_seconds: int = 300) -> None:
        self.replay_window_seconds = replay_window_seconds
        self._seen_signatures: dict[str, float] = {}

    def verify(
        self,
        *,
        public_key_bytes: bytes,
        timestamp_header: str,
        signature_b64: str,
        raw_body: bytes,
        now_ts: float | None = None,
    ) -> bool:
        now = time.time() if now_ts is None else now_ts
        self._prune(now)
        try:
            ts = int(timestamp_header)
        except ValueError:
            return False
        if abs(now - ts) > self.replay_window_seconds:
            return False

        # Strictly validate canonical Base64 and exact 64-byte Ed25519 signature BEFORE replay check
        try:
            sig_bytes = base64.b64decode(signature_b64, validate=True)
        except Exception:
            return False
        if len(sig_bytes) != 64:
            return False

        replay_key = f"{ts}:{sig_bytes.hex()}"
        if replay_key in self._seen_signatures:
            return False

        signed_payload = f"{timestamp_header}|".encode() + raw_body
        try:
            pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
            pub.verify(sig_bytes, signed_payload)
        except (ValueError, InvalidSignature):
            return False

        if len(self._seen_signatures) >= 50_000:
            self._seen_signatures.pop(next(iter(self._seen_signatures)), None)
        # Retain past max(now, ts) + replay_window_seconds + 1 so future-skewed timestamps cannot replay!
        self._seen_signatures[replay_key] = max(now, float(ts)) + self.replay_window_seconds + 1.0
        return True

    def _prune(self, now: float) -> None:
        expired = [k for k, exp in self._seen_signatures.items() if exp <= now]
        for k in expired:
            self._seen_signatures.pop(k, None)


def build_sip_initial_session_payload(
    *,
    call_id: str,
    carrier_codec: AudioCodec = AudioCodec.G711_ULAW,
    sample_rate_hz: int = 8000,
    voice: str = "alloy",
    instructions: str = "",
) -> dict[str, object]:
    """Build SIP session payload honoring G.711 codec (fixes OpenAI SDK forced-PCM16 SIP bug)."""
    codec_wire = {
        AudioCodec.G711_ULAW: "g711_ulaw",
        AudioCodec.G711_ALAW: "g711_alaw",
        AudioCodec.PCM16: "pcm16",
        AudioCodec.OPUS_FRAME: "opus",
    }[carrier_codec]
    return {
        "call_id": call_id,
        "voice": voice,
        "instructions": instructions,
        "input_audio_format": codec_wire,
        "output_audio_format": codec_wire,
        "sample_rate_hz": sample_rate_hz,
        # Provisional VAD baseline (Open WebUI gold standard)
        "turn_detection": {
            "type": "server_vad",
            "interrupt_response": False,
            "create_response": False,
        },
    }


def negotiated_telephony_format(provider: str) -> AudioFormat:
    """Return canonical carrier wire format for SIP/PSTN providers."""
    norm = provider.lower()
    if norm in ("twilio", "telnyx", "plivo"):
        return AudioFormat(codec=AudioCodec.G711_ULAW, sample_rate_hz=8000, channels=1)
    if norm == "livekit_sip":
        return AudioFormat(codec=AudioCodec.PCM16, sample_rate_hz=16000, channels=1)
    return AudioFormat(codec=AudioCodec.G711_ALAW, sample_rate_hz=8000, channels=1)


@dataclass
class DtmfFlushEvent:
    digits: str
    terminated_by_hash: bool
    flushed_at_ms: float


class DtmfBuffer:
    """DTMF tone accumulator flushing after 1.5s idle gap or immediate `#` terminator."""

    VALID_DIGITS = frozenset("0123456789*#ABCD")

    def __init__(self, idle_flush_ms: float = 1500.0, max_digits: int = 32) -> None:
        self.idle_flush_ms = idle_flush_ms
        self.max_digits = max_digits
        self._digits: list[str] = []
        self._last_digit_ms: float | None = None

    def push(self, digit: str, now_ms: float) -> DtmfFlushEvent | None:
        d = digit.strip().upper()
        if d not in self.VALID_DIGITS:
            return None
        if d == "#":
            if not self._digits:
                return None
            out = "".join(self._digits)
            self._digits.clear()
            self._last_digit_ms = None
            return DtmfFlushEvent(digits=out, terminated_by_hash=True, flushed_at_ms=now_ms)
        if len(self._digits) < self.max_digits:
            self._digits.append(d)
        self._last_digit_ms = now_ms
        return None

    def poll_idle_flush(self, now_ms: float) -> DtmfFlushEvent | None:
        if not self._digits or self._last_digit_ms is None:
            return None
        if (now_ms - self._last_digit_ms) >= self.idle_flush_ms:
            out = "".join(self._digits)
            self._digits.clear()
            self._last_digit_ms = None
            return DtmfFlushEvent(digits=out, terminated_by_hash=False, flushed_at_ms=now_ms)
        return None
