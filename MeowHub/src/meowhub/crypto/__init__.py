"""Cryptographic primitives and Ed25519 bridge authentication for MeowHub."""

from meowhub.crypto.bridge_auth import (
    BRIDGE_AUTH_PUBLIC_KEY_ENV,
    HostBridgeKeyPair,
    SandboxBridgeAuthenticator,
    create_bridge_auth_keypair,
)
from meowhub.crypto.jcs_receipts import (
    Aes256GcmVaultCipher,
    PinnedKeyEntry,
    PinnedKeyRegistry,
    SignedExecutionReceipt,
    b64url_decode,
    b64url_encode,
    canonicalize_jcs,
    sha256_jcs_hex,
    sign_approval_hmac_array,
    sign_dual_authority_receipt,
    verify_approval_hmac_array,
    verify_dual_authority_receipt,
)

__all__ = [
    "BRIDGE_AUTH_PUBLIC_KEY_ENV",
    "Aes256GcmVaultCipher",
    "HostBridgeKeyPair",
    "PinnedKeyEntry",
    "PinnedKeyRegistry",
    "SandboxBridgeAuthenticator",
    "SignedExecutionReceipt",
    "b64url_decode",
    "b64url_encode",
    "canonicalize_jcs",
    "create_bridge_auth_keypair",
    "sha256_jcs_hex",
    "sign_approval_hmac_array",
    "sign_dual_authority_receipt",
    "verify_approval_hmac_array",
    "verify_dual_authority_receipt",
]
