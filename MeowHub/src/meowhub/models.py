"""Canonical typed contracts for HarnessV1, Sandboxes, Egress Proxy, OPA, FIDES, HITL, SCIM & FinOps."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class HarnessKind(StrEnum):
    CLAUDE_CODE = "claude-code"
    CODEX = "codex"
    GEMINI_CLI = "gemini-cli"
    ACP_OPENHANDS = "acp-openhands"
    MEOW_HARNESS = "meowharness"
    MEOW_FLOW = "meowflow"
    SCRIPTED = "scripted"


class UnifiedPermissionTier(StrEnum):
    """6-tier unified permission vocabulary mapped across all heterogeneous harnesses."""

    READ_ONLY_PLAN = "READ_ONLY_PLAN"
    STRICT_ASK = "STRICT_ASK"
    RISKY_CONFIRM = "RISKY_CONFIRM"
    HEADLESS_FAIL_CLOSED = "HEADLESS_FAIL_CLOSED"
    SANDBOXED_AUTO = "SANDBOXED_AUTO"
    BREAK_GLASS_ADMIN = "BREAK_GLASS_ADMIN"


class CommonToolName(StrEnum):
    """Vercel HarnessV1 8 canonical builtin tool names."""

    READ = "read"
    WRITE = "write"
    EDIT = "edit"
    BASH = "bash"
    GREP = "grep"
    GLOB = "glob"
    WEB_SEARCH = "webSearch"
    ASK_USER_QUESTIONS = "askUserQuestions"


class SandboxBackendKind(StrEnum):
    LOCAL_ISOLATED = "local_isolated"
    OS_NATIVE = "os_native"
    DOCKER = "docker"
    K8S_POD_POOL = "k8s_pod_pool"
    E2B = "e2b"
    DAYTONA = "daytona"
    MODAL = "modal"


class IntegrityLabel(StrEnum):
    """FIDES Information-Flow Integrity Lattice."""

    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class ConfidentialityLabel(StrEnum):
    """FIDES Information-Flow Confidentiality Lattice."""

    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    SECRET = "SECRET"


class FidesLabel(BaseModel):
    integrity: IntegrityLabel = IntegrityLabel.TRUSTED
    confidentiality: ConfidentialityLabel = ConfidentialityLabel.PUBLIC
    source: str = "system"


class ApprovalStatus(StrEnum):
    """Microsoft AG-UI server-authoritative 8-state approval FSM."""

    PENDING = "PENDING"
    CLAIMED = "CLAIMED"
    EXECUTING = "EXECUTING"
    SETTLED = "SETTLED"
    REJECTED = "REJECTED"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"
    INDETERMINATE = "INDETERMINATE"


class KillSwitchLevel(StrEnum):
    NORMAL = "normal"
    DEGRADED_READ_ONLY = "degraded_read_only"  # L1: downgrade models + shed high-risk writes
    SHED_WRITES_AND_NEW_SANDBOX = "shed_writes_and_new_sandbox"  # L2: halt writes & new sandboxes
    GLOBAL_KILL = "global_kill"  # L3: instant global stop + revoke active virtual keys


class BillingAttribution(BaseModel):
    """7-dimensional enterprise FinOps Chargeback/Showback attribution tags."""

    org_id: str = "org-default"
    cost_center: str = "CC-RD-01"
    team_id: str = "platform-team"
    project_id: str = "default-project"
    principal_id: str = "usr_lin"
    harness_id: str = HarnessKind.CLAUDE_CODE.value
    model_id: str = "claude-sonnet-4-6"


FrameType = Literal[
    "sync",
    "durable",
    "transient",
    "item_started",
    "delta",
    "tool_call",
    "tool_approval_request",
    "file_change",
    "compaction",
    "item_aborted",
    "error",
]


class HarnessEventFrame(BaseModel):
    """OpenHands 7-frame + Vercel HarnessV1 + AG-UI 1.0 unified wire frame."""

    seq: int
    session_id: str
    frame_type: FrameType
    attempt: int = 1
    timestamp: str = Field(default_factory=utc_now_iso)
    payload: dict[str, Any] = Field(default_factory=dict)


class SessionSummary(BaseModel):
    session_id: str
    harness_kind: HarnessKind
    sandbox_backend: SandboxBackendKind
    sandbox_id: str
    token_in_sandbox: bool
    permission_tier: UnifiedPermissionTier
    attribution: BillingAttribution
    status: Literal["starting", "active", "suspended", "awaiting_approval", "closed", "killed"]
    last_seq: int = 0
    suspended_cursor_seq: int | None = None
    created_at: str = Field(default_factory=utc_now_iso)
    spent_usd_fraction: str = "0"


class PrincipalRecord(BaseModel):
    """Zero-trust human or ServiceAccount (`sa:`) principal with atomic SCIM tombstone."""

    principal_id: str
    org_id: str
    team_id: str
    kind: Literal["human", "service_account"] = "human"
    capabilities: list[str] = Field(default_factory=list)
    allowed_harnesses: list[HarnessKind] = Field(default_factory=lambda: list(HarnessKind))
    disabled: bool = False  # Atomic SCIM tombstone (never resurrected by concurrent JIT login!)
    password_version: int = 1
    human_sponsor: str | None = None
    updated_at: str = Field(default_factory=utc_now_iso)


class ToolEffectRecord(BaseModel):
    """Pydantic AI crash-safe side-effect ledger (`started` -> `unknown_after_crash`)."""

    tool_call_id: str
    session_id: str
    tool_name: str
    idempotency_key: str
    state: Literal["started", "completed", "failed", "unknown_after_crash"]
    recorded_at: str = Field(default_factory=utc_now_iso)
