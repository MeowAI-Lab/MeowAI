"""Ed25519 Challenge-Response Sandbox Bridge Authentication (Vercel AI SDK `HBAUTH-1`/`HBAUTH-2`).

Security invariant:
- A fresh Ed25519 keypair is generated per sandbox session on the host control plane.
- ONLY the base64url public key enters the sandbox (`MEOWHUB_BRIDGE_AUTH_PUBLIC_KEY`).
- The private key NEVER leaves the host!
- When the host connects to the in-sandbox bridge WebSocket, the bridge issues a random nonce
  challenge; the host signs it with its private key, and the bridge verifies using the injected
  public key before emitting `bridge-hello`.
- Even if malicious code inside the sandbox reads all env vars and `/proc/environ`, it CANNOT
  forge a host connection or hijack the bridge!
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from meowhub.crypto.jcs_receipts import b64url_decode, b64url_encode

BRIDGE_AUTH_PUBLIC_KEY_ENV = "MEOWHUB_BRIDGE_AUTH_PUBLIC_KEY"


@dataclass(frozen=True)
class HostBridgeKeyPair:
    """Host retains private_key; only public_key_b64url is injected into sandbox env."""

    session_id: str
    public_key_b64url: str
    private_key: Ed25519PrivateKey

    def sandbox_env_fragment(self) -> dict[str, str]:
        """Safe env map exported into sandbox — ZERO private key material."""
        return {BRIDGE_AUTH_PUBLIC_KEY_ENV: self.public_key_b64url}

    def sign_bridge_challenge(self, challenge_nonce: str) -> str:
        msg = f"meowhub-bridge-auth-v1:{self.session_id}:{challenge_nonce}".encode()
        return b64url_encode(self.private_key.sign(msg))


def create_bridge_auth_keypair(session_id: str) -> HostBridgeKeyPair:
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return HostBridgeKeyPair(
        session_id=session_id,
        public_key_b64url=b64url_encode(pub_raw),
        private_key=priv,
    )


class SandboxBridgeAuthenticator:
    """Runs inside sandbox bridge holding ONLY the public key; gates `bridge-hello`."""

    def __init__(self, *, session_id: str, public_key_b64url: str) -> None:
        self.session_id = session_id
        self._pubkey = Ed25519PublicKey.from_public_bytes(b64url_decode(public_key_b64url))
        self._active_nonce: str | None = None
        self._authenticated: bool = False

    def issue_challenge(self) -> str:
        self._active_nonce = secrets.token_urlsafe(24)
        return self._active_nonce

    def verify_host_response(self, signature_b64url: str) -> bool:
        if self._active_nonce is None:
            return False
        msg = f"meowhub-bridge-auth-v1:{self.session_id}:{self._active_nonce}".encode()
        try:
            self._pubkey.verify(b64url_decode(signature_b64url), msg)
            self._authenticated = True
            self._active_nonce = None  # One-shot nonce prevents replay
            return True
        except (ValueError, InvalidSignature):
            return False

    @property
    def authenticated(self) -> bool:
        return self._authenticated
