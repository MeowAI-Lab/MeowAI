"""Hardened Realtime WebSocket Gateway Guardrails (OpenClaw + Open WebUI + Google ADK audit).

Enforces:
- Pre-auth max payload size (128 KiB) & per-IP pending connection cap
- Frame pause / bounded `pendingFrames` buffer during async auth check
- Periodic 60s dynamic `check_auth()` re-verification + 1h hard session cap
- Strict `CallProtocol` client allowlist (NEVER forwards raw client `session.update` to upstream LLM!)
- UTF-8 byte-safe <= 120B close-frame truncation with error code sanitization (fixes ADK `str(e)[:123]` bug)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict
from dataclasses import dataclass, field


class WsSecurityError(PermissionError):
    """Raised when WebSocket security bounds or CallProtocol allowlist are violated."""

    def __init__(self, code: str, message: str, ws_close_code: int = 1008) -> None:
        super().__init__(message)
        self.code = code
        self.ws_close_code = ws_close_code


def sanitize_ws_close_reason(error_code: str, detail: str = "", max_utf8_bytes: int = 120) -> str:
    """Truncate WebSocket close reason strictly by UTF-8 bytes <= 120B (fixes ADK 123-byte overflow)."""
    # Never leak raw exception tracebacks; emit only canonical error code + short safe note
    safe_code = "".join(ch for ch in error_code if ch.isalnum() or ch in ("_", "-", "."))[:40]
    raw = f"{safe_code}: {detail}" if detail else safe_code
    encoded = raw.encode("utf-8")
    if len(encoded) <= max_utf8_bytes:
        return raw
    # Back off cleanly on UTF-8 continuation bytes
    truncated = encoded[:max_utf8_bytes]
    while truncated and (truncated[-1] & 0xC0) == 0x80:
        truncated = truncated[:-1]
    return truncated.decode("utf-8", errors="ignore")


class CallProtocolAllowlist:
    """Strict allowlist of client-to-server realtime commands (blocks raw `session.update`)."""

    ALLOWED_CLIENT_TYPES = frozenset(
        {
            "audio.append",
            "audio.commit",
            "audio.clear",
            "playback.cursor",
            "client.mute",
            "client.unmute",
            "client.interrupt",
            "client.text",
            "client.video_frame",
            "client.dtmf",
            "client.ping",
        }
    )

    FORBIDDEN_PRIVILEGED_TYPES = frozenset(
        {
            "session.update",
            "response.create",
            "conversation.item.create",
            "system.instructions",
            "tool.override",
        }
    )

    @classmethod
    def validate(cls, msg_type: str) -> None:
        if msg_type in cls.FORBIDDEN_PRIVILEGED_TYPES:
            raise WsSecurityError(
                "FORBIDDEN_CLIENT_CONTROL_EVENT",
                f"Client is forbidden from sending privileged upstream event {msg_type!r}",
                ws_close_code=1008,
            )
        if msg_type not in cls.ALLOWED_CLIENT_TYPES:
            raise WsSecurityError(
                "UNKNOWN_CALL_PROTOCOL_EVENT",
                f"Event type {msg_type!r} is not in CallProtocol allowlist",
                ws_close_code=1008,
            )


@dataclass
class WsConnectionGuardState:
    client_ip: str
    authenticated: bool = False
    connected_at: float = field(default_factory=time.monotonic)
    last_reauth_at: float = field(default_factory=time.monotonic)
    paused: bool = True
    pending_released: bool = False
    pending_frames: list[bytes] = field(default_factory=list)


class WsConnectionGovernor:
    """Tracks per-IP pending pre-auth connections, payload limits, live re-auth, and 1h cap."""

    def __init__(
        self,
        *,
        expected_bearer_token: str,
        stream_token_secret: str | None = None,
        preauth_max_payload_bytes: int = 128 * 1024,
        max_pending_per_ip: int = 8,
        max_pending_frames: int = 16,
        reauth_interval_seconds: int = 60,
        hard_session_max_seconds: int = 3600,
    ) -> None:
        self.expected_bearer_token = expected_bearer_token
        self._stream_token_secret = stream_token_secret or hashlib.sha256(
            f"meowvoice-stream:{expected_bearer_token}".encode()
        ).hexdigest()
        self.preauth_max_payload_bytes = preauth_max_payload_bytes
        self.max_pending_per_ip = max_pending_per_ip
        self.max_pending_frames = max_pending_frames
        self.reauth_interval_seconds = reauth_interval_seconds
        self.hard_session_max_seconds = hard_session_max_seconds
        self._pending_by_ip: dict[str, int] = defaultdict(int)
        self._revoked_tokens: set[str] = set()

    def issue_ephemeral_stream_token(
        self,
        *,
        session_id: str,
        ttl_seconds: int = 300,
        now_ts: int | None = None,
    ) -> str:
        """Issue a short-lived, session-bound HMAC stream token (NEVER exposes master auth_bearer_token)."""
        now = int(time.time()) if now_ts is None else now_ts
        payload = {
            "sid": session_id,
            "exp": now + ttl_seconds,
            "jti": secrets.token_hex(8),
        }
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        sig = hmac.new(
            self._stream_token_secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
        return f"vst1.{payload_b64}.{sig_b64}"

    def _verify_ephemeral_stream_token(
        self,
        token: str,
        *,
        session_id: str | None = None,
        now_ts: int | None = None,
    ) -> bool:
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "vst1":
            return False
        _, payload_b64, sig_b64 = parts
        expected_sig = base64.urlsafe_b64encode(
            hmac.new(
                self._stream_token_secret.encode("utf-8"),
                payload_b64.encode("ascii"),
                hashlib.sha256,
            ).digest()
        ).rstrip(b"=").decode("ascii")
        if not hmac.compare_digest(sig_b64, expected_sig):
            return False
        try:
            padded = payload_b64 + "=" * (-len(payload_b64) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        except Exception:
            return False
        now = int(time.time()) if now_ts is None else now_ts
        if not isinstance(data.get("exp"), int) or now >= data["exp"]:
            return False
        return not (session_id is not None and data.get("sid") != session_id)

    def begin_handshake(self, client_ip: str, now_mono: float | None = None) -> WsConnectionGuardState:
        if self._pending_by_ip[client_ip] >= self.max_pending_per_ip:
            raise WsSecurityError(
                "PREAUTH_IP_LIMIT_EXCEEDED",
                f"Too many pending pre-auth WS connections from {client_ip}",
                ws_close_code=1008,
            )
        self._pending_by_ip[client_ip] += 1
        ts = time.monotonic() if now_mono is None else now_mono
        return WsConnectionGuardState(
            client_ip=client_ip,
            authenticated=False,
            connected_at=ts,
            last_reauth_at=ts,
            paused=True,
        )

    def buffer_preauth_frame(self, state: WsConnectionGuardState, frame: bytes) -> None:
        if len(frame) > self.preauth_max_payload_bytes:
            raise WsSecurityError(
                "PREAUTH_PAYLOAD_TOO_LARGE",
                f"Pre-auth frame {len(frame)}B > {self.preauth_max_payload_bytes}B",
                ws_close_code=1009,
            )
        if len(state.pending_frames) >= self.max_pending_frames:
            raise WsSecurityError(
                "PREAUTH_FRAME_BUFFER_OVERFLOW",
                "Too many frames received before authentication completed",
                ws_close_code=1008,
            )
        state.pending_frames.append(frame)

    def release_pending_handshake(self, state: WsConnectionGuardState) -> None:
        """Idempotently decrement `_pending_by_ip` on auth completion, error, or early disconnect."""
        if not state.pending_released:
            state.pending_released = True
            if self._pending_by_ip[state.client_ip] > 0:
                self._pending_by_ip[state.client_ip] -= 1
                if self._pending_by_ip[state.client_ip] == 0:
                    self._pending_by_ip.pop(state.client_ip, None)

    def authenticate(
        self,
        state: WsConnectionGuardState,
        presented_token: str,
        now_mono: float | None = None,
        *,
        session_id: str | None = None,
    ) -> list[bytes]:
        try:
            if not self.check_token_valid(presented_token, session_id=session_id):
                raise WsSecurityError(
                    "WS_AUTH_FAILED",
                    "Invalid or revoked bearer/stream token",
                    ws_close_code=4401,
                )
            state.authenticated = True
            state.paused = False
            state.last_reauth_at = time.monotonic() if now_mono is None else now_mono
            buffered = list(state.pending_frames)
            state.pending_frames.clear()
            return buffered
        finally:
            self.release_pending_handshake(state)

    def check_live_session(
        self,
        state: WsConnectionGuardState,
        presented_token: str,
        now_mono: float | None = None,
        *,
        session_id: str | None = None,
    ) -> None:
        """Enforce 1-hour hard session cap and periodic 60s dynamic revocation check.

        Separates initial handshake `vst1.*` token TTL (5m) from live authenticated session lease (1h)
        so live Twilio/WebSocket calls are NOT disconnected at 5 minutes while still honoring revocation.
        """
        ts = time.monotonic() if now_mono is None else now_mono
        if (ts - state.connected_at) >= self.hard_session_max_seconds:
            raise WsSecurityError(
                "WS_HARD_SESSION_CAP_REACHED",
                "Hard 1-hour WebSocket session duration reached; rotate session",
                ws_close_code=4408,
            )
        if (ts - state.last_reauth_at) >= self.reauth_interval_seconds:
            if presented_token in self._revoked_tokens:
                raise WsSecurityError(
                    "WS_REAUTH_FAILED",
                    "Session token revoked during periodic live check_auth()",
                    ws_close_code=4401,
                )
            # For static bearer tokens, re-check validity; for already-authenticated ephemeral handshake
            # tokens (`vst1.*`), honor the 1h session lease unless explicitly revoked.
            if not presented_token.startswith("vst1.") and not self.check_token_valid(
                presented_token, session_id=session_id
            ):
                raise WsSecurityError(
                    "WS_REAUTH_FAILED",
                    "Session token invalid during periodic live check_auth()",
                    ws_close_code=4401,
                )
            state.last_reauth_at = ts

    def revoke_token(self, token: str) -> None:
        if len(self._revoked_tokens) >= 50_000:
            self._revoked_tokens = set(list(self._revoked_tokens)[-25_000:])
        self._revoked_tokens.add(token)

    def check_token_valid(
        self,
        presented_token: str,
        *,
        session_id: str | None = None,
    ) -> bool:
        if not presented_token or presented_token in self._revoked_tokens:
            return False
        if hmac.compare_digest(presented_token, self.expected_bearer_token):
            return True
        return self._verify_ephemeral_stream_token(presented_token, session_id=session_id)
