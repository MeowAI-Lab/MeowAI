"""Vehicle 3 exports: Hooks, PlanMode, OPA/Shell AST, Ed25519 Receipts, Kill Switch & FIDES/PII."""

from __future__ import annotations

from meowharness.vehicles.governance.fides_and_pii import (
    FailClosedPiiGateway,
    FidesGuard,
    SecretScrubber,
    run_two_stage_security_audit,
    sanitize_untrusted_text,
    strip_jpeg_exif,
)
from meowharness.vehicles.governance.hooks_and_plan import (
    ApprovedPlanRecord,
    HookEngine,
    HookEvent,
    HookOutcome,
    PlanModeController,
    escape_hook_context,
)
from meowharness.vehicles.governance.policy_and_receipts import (
    DualAuthorityReceiptVerifier,
    GovernancePolicyEngine,
    KillSwitchLevel,
    OpaPolicyAdapter,
    PinnedKeyRegistry,
    PolicyAction,
    PolicyDecision,
    RuntimeControlPlane,
    ShellAstGuard,
    SignedReceipt,
    TrustLadder,
    sign_receipt,
)

__all__ = [
    "ApprovedPlanRecord",
    "DualAuthorityReceiptVerifier",
    "FailClosedPiiGateway",
    "FidesGuard",
    "GovernancePolicyEngine",
    "HookEngine",
    "HookEvent",
    "HookOutcome",
    "KillSwitchLevel",
    "OpaPolicyAdapter",
    "PinnedKeyRegistry",
    "PlanModeController",
    "PolicyAction",
    "PolicyDecision",
    "RuntimeControlPlane",
    "SecretScrubber",
    "ShellAstGuard",
    "SignedReceipt",
    "TrustLadder",
    "escape_hook_context",
    "run_two_stage_security_audit",
    "sanitize_untrusted_text",
    "sign_receipt",
    "strip_jpeg_exif",
]
