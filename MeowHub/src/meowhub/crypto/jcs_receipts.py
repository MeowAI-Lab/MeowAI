"""Cryptographic Primitives re-exported from `meowcore.crypto` (UTF-16 JCS, HMAC, Ed25519, AES-256-GCM)."""

from meowcore.crypto import (
    Aes256GcmVaultCipher,
    KeyRole,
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
    "KeyRole",
    "canonicalize_jcs",
    "sha256_jcs_hex",
    "b64url_encode",
    "b64url_decode",
    "sign_approval_hmac_array",
    "verify_approval_hmac_array",
    "Aes256GcmVaultCipher",
    "PinnedKeyEntry",
    "PinnedKeyRegistry",
    "SignedExecutionReceipt",
    "sign_dual_authority_receipt",
    "verify_dual_authority_receipt",
]
