"""Unified Governance Primitives:
- Standardized 3-Level Ops Kill Switch (`normal` | `degraded_read_only` | `tool_shedding` | `global_kill`)
  accepting BOTH standardized `{level, reason}` AND legacy `{active: bool}` payloads!
- 5-Tier OPA/Rego Policy Engine (`priority in [0, 999]` + parallel sibling double-eval + `shadow()`)
- 8-State HITL Approval Status Enum
- Crash-Safe External Side-Effect Ledger (`ToolEffectRecord`: `started -> completed|failed|unknown_after_crash`)
"""

from __future__ import annotations

import importlib
import json
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field

from meowcore.crypto import utc_now_iso


class StandardKillSwitchLevel(StrEnum):
    NORMAL = "normal"
    DEGRADED_READ_ONLY = "degraded_read_only"
    TOOL_SHEDDING = "tool_shedding"
    GLOBAL_KILL = "global_kill"


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED_CANCELLED = "EXPIRED_CANCELLED"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"
    COMPENSATED = "COMPENSATED"
    INDETERMINATE_RECONCILE_REQUIRED = "INDETERMINATE_RECONCILE_REQUIRED"


def normalize_kill_switch_level(
    *,
    level: str | None = None,
    active: bool | None = None,
) -> StandardKillSwitchLevel:
    """Normalize standardized `{level}` OR legacy `{active: bool}` into `StandardKillSwitchLevel` (Fail-Closed)."""
    if level is not None:
        raw = level.strip().lower()
        aliases: dict[str, StandardKillSwitchLevel] = {
            "normal": StandardKillSwitchLevel.NORMAL,
            "off": StandardKillSwitchLevel.NORMAL,
            "degraded": StandardKillSwitchLevel.DEGRADED_READ_ONLY,
            "degraded_read_only": StandardKillSwitchLevel.DEGRADED_READ_ONLY,
            "degraded_audio_only": StandardKillSwitchLevel.DEGRADED_READ_ONLY,
            "read_only": StandardKillSwitchLevel.DEGRADED_READ_ONLY,
            "read_only_inbound": StandardKillSwitchLevel.DEGRADED_READ_ONLY,
            "human_fallback": StandardKillSwitchLevel.DEGRADED_READ_ONLY,
            "tool_shedding": StandardKillSwitchLevel.TOOL_SHEDDING,
            "tool_disabled": StandardKillSwitchLevel.TOOL_SHEDDING,
            "shed_tools": StandardKillSwitchLevel.TOOL_SHEDDING,
            "shed_writes_and_new_sandbox": StandardKillSwitchLevel.TOOL_SHEDDING,
            "global_kill": StandardKillSwitchLevel.GLOBAL_KILL,
            "kill": StandardKillSwitchLevel.GLOBAL_KILL,
        }
        if raw in aliases:
            return aliases[raw]
        raise ValueError(f"UNSUPPORTED_KILL_SWITCH_LEVEL:{level}")
    if active is not None:
        return StandardKillSwitchLevel.GLOBAL_KILL if active else StandardKillSwitchLevel.NORMAL
    raise ValueError("MISSING_KILL_SWITCH_LEVEL")


@dataclass
class StandardKillSwitchState:
    level: StandardKillSwitchLevel = StandardKillSwitchLevel.NORMAL
    reason: str = "normal_operation"
    updated_by: str = "system"
    updated_at: str = field(default_factory=utc_now_iso)
    shed_lanes: tuple[str, ...] = ()

    @property
    def active(self) -> bool:
        """Backward-compatible boolean view (`True` when not NORMAL)."""
        return self.level != StandardKillSwitchLevel.NORMAL

    def allow_high_risk_writes(self) -> bool:
        return self.level == StandardKillSwitchLevel.NORMAL

    def allow_read_only_work(self) -> bool:
        return self.level != StandardKillSwitchLevel.GLOBAL_KILL

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "active": self.active,
            "reason": self.reason,
            "updated_by": self.updated_by,
            "updated_at": self.updated_at,
            "shed_lanes": list(self.shed_lanes),
        }


class StandardKillSwitchController:
    """Shared Kill Switch controller supporting both `{level, reason}` and legacy `{active: bool}`."""

    def __init__(self) -> None:
        self._state = StandardKillSwitchState()

    @property
    def state(self) -> StandardKillSwitchState:
        return self._state

    def update(
        self,
        *,
        level: str | StandardKillSwitchLevel | None = None,
        active: bool | None = None,
        reason: str = "",
        updated_by: str = "ops",
        shed_lanes: list[str] | tuple[str, ...] | None = None,
    ) -> StandardKillSwitchState:
        resolved = (
            level
            if isinstance(level, StandardKillSwitchLevel)
            else normalize_kill_switch_level(level=level, active=active)
        )
        normalized_lanes = (
            tuple(str(x).strip() for x in shed_lanes if str(x).strip())
            if shed_lanes is not None
            else (() if resolved == StandardKillSwitchLevel.NORMAL else self._state.shed_lanes)
        )
        self._state = StandardKillSwitchState(
            level=resolved,
            reason=reason or f"set_{resolved.value}",
            updated_by=updated_by,
            shed_lanes=normalized_lanes,
        )
        return self._state


# ---------------------------------------------------------------------------
# 5-Tier OPA/Rego Policy Engine with Parallel Sibling Double-Evaluation
# ---------------------------------------------------------------------------

PolicyDecisionKind = Literal["approved", "not_applicable", "user_approval", "denied"]
CanonicalPolicyAction = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]


class TrustLadderTier(StrEnum):
    L0_READ = "L0_READ"
    L1_REVERSIBLE_WRITE = "L1_REVERSIBLE_WRITE"
    L2_HIGH_RISK_WRITE = "L2_HIGH_RISK_WRITE"
    L3_FORBIDDEN = "L3_FORBIDDEN"


def to_canonical_policy_action(decision: PolicyDecisionKind) -> CanonicalPolicyAction:
    """Map internal 4-state `PolicyDecisionKind` onto canonical `ALLOW / DENY / REQUIRE_APPROVAL`."""
    if decision == "approved":
        return "ALLOW"
    if decision == "denied":
        return "DENY"
    return "REQUIRE_APPROVAL"

_DECISION_SEVERITY: dict[PolicyDecisionKind, int] = {
    "approved": 0,
    "not_applicable": 1,
    "user_approval": 2,
    "denied": 3,
}


def more_restrictive(a: PolicyDecisionKind, b: PolicyDecisionKind) -> PolicyDecisionKind:
    return a if _DECISION_SEVERITY[a] >= _DECISION_SEVERITY[b] else b


class PolicyTier(IntEnum):
    DEFAULT = 1
    EXTENSION = 2
    WORKSPACE = 3
    ORG = 4
    PLATFORM_ADMIN = 5


@dataclass(frozen=True)
class PolicyRule:
    rule_id: str
    tier: PolicyTier
    priority: int
    tool_pattern: str
    decision: PolicyDecisionKind
    reason: str
    max_writes_per_turn: int | None = None
    arg_substring_match: str | None = None

    def __post_init__(self) -> None:
        if not (0 <= self.priority <= 999):
            raise ValueError(
                f"Policy priority must stay within [0, 999] to prevent tier overflow: {self.priority}"
            )

    @property
    def effective_rank(self) -> tuple[int, int]:
        return (int(self.tier), self.priority)


@dataclass(frozen=True)
class OpaEvaluationResult:
    decision: PolicyDecisionKind
    matched_rule_id: str | None
    reason: str
    sibling_calls_considered: int = 0
    shadow_mode: bool = False


@dataclass
class _TurnSiblingTracker:
    prior_calls: list[dict[str, Any]] = field(default_factory=list)


class FiveTierOpaPolicyEngine:
    """Fail-closed 5-tier policy engine with parallel sibling double-evaluation & shadow mode."""

    def __init__(
        self,
        rules: list[PolicyRule] | None = None,
        *,
        shadow_mode: bool = False,
        max_tracked_turns: int = 2000,
        max_shadow_audit_entries: int = 2000,
    ) -> None:
        self._rules: list[PolicyRule] = list(rules or self.default_enterprise_rules())
        self.shadow_mode = shadow_mode
        self._max_tracked_turns = max(16, int(max_tracked_turns))
        self._turn_trackers: OrderedDict[str, _TurnSiblingTracker] = OrderedDict()
        self.shadow_audit_log: deque[dict[str, Any]] = deque(maxlen=max(16, int(max_shadow_audit_entries)))

    @staticmethod
    def default_enterprise_rules() -> list[PolicyRule]:
        return [
            PolicyRule(
                rule_id="admin_block_rm_rf",
                tier=PolicyTier.PLATFORM_ADMIN,
                priority=999,
                tool_pattern="bash",
                arg_substring_match="rm -rf",
                decision="denied",
                reason="PLATFORM_ADMIN: destructive rm -rf is permanently blocked",
            ),
            PolicyRule(
                rule_id="org_limit_parallel_writes",
                tier=PolicyTier.ORG,
                priority=500,
                tool_pattern="write|edit",
                decision="user_approval",
                max_writes_per_turn=2,
                reason="ORG_BUDGET_GUARD: >2 writes in a single response require approval/deny",
            ),
            PolicyRule(
                rule_id="org_require_prod_release_approval",
                tier=PolicyTier.ORG,
                priority=800,
                tool_pattern="deploy_release_prod",
                decision="user_approval",
                reason="ORG_HITL: production release requires cryptographic approval",
            ),
            PolicyRule(
                rule_id="default_allow_reads",
                tier=PolicyTier.DEFAULT,
                priority=100,
                tool_pattern="read",
                decision="approved",
                reason="DEFAULT: read-only workspace inspection allowed",
            ),
        ]

    def add_rule(self, rule: PolicyRule) -> None:
        self._rules.append(rule)

    @classmethod
    def from_declarative_rules(
        cls,
        raw_rules: list[dict[str, Any]] | str,
        *,
        shadow_mode: bool = False,
    ) -> FiveTierOpaPolicyEngine:
        """Load policy rules from a JSON/YAML string or list of rule dicts (Fail-Closed on invalid input)."""
        if isinstance(raw_rules, str):
            text = raw_rules.strip()
            try:
                loaded: Any = json.loads(text)
            except json.JSONDecodeError:
                try:
                    yaml_mod: Any = importlib.import_module("yaml")
                    loaded = yaml_mod.safe_load(text)
                except Exception as exc:
                    raise ValueError(f"INVALID_DECLARATIVE_POLICY_SYNTAX:{exc}") from exc
            if isinstance(loaded, dict) and isinstance(loaded.get("rules"), list):
                items: list[dict[str, Any]] = loaded["rules"]
            elif isinstance(loaded, list):
                items = loaded
            else:
                raise ValueError("DECLARATIVE_POLICY_MUST_BE_RULE_LIST")
        else:
            items = list(raw_rules)

        action_map: dict[str, PolicyDecisionKind] = {
            "allow": "approved",
            "approved": "approved",
            "deny": "denied",
            "denied": "denied",
            "require_approval": "user_approval",
            "user_approval": "user_approval",
            "ask": "user_approval",
            "not_applicable": "not_applicable",
        }
        parsed: list[PolicyRule] = []
        for item in items:
            raw_dec = str(item.get("decision", "deny")).strip().lower()
            if raw_dec not in action_map:
                raise ValueError(f"UNSUPPORTED_POLICY_DECISION:{raw_dec}")
            tier_val = item.get("tier", PolicyTier.ORG)
            tier = PolicyTier[tier_val.upper()] if isinstance(tier_val, str) else PolicyTier(int(tier_val))
            parsed.append(
                PolicyRule(
                    rule_id=str(item["rule_id"]),
                    tier=tier,
                    priority=int(item.get("priority", 500)),
                    tool_pattern=str(item["tool_pattern"]),
                    decision=action_map[raw_dec],
                    reason=str(item.get("reason", "declarative_rule")),
                    max_writes_per_turn=(
                        int(item["max_writes_per_turn"])
                        if item.get("max_writes_per_turn") is not None
                        else None
                    ),
                    arg_substring_match=(
                        str(item["arg_substring_match"])
                        if item.get("arg_substring_match") is not None
                        else None
                    ),
                )
            )
        return cls(rules=parsed, shadow_mode=shadow_mode)

    def filter_visible_tools(self, tool_names: list[str]) -> list[str]:
        allowed: list[str] = []
        for name in tool_names:
            if name in ("constructor", "__proto__", "prototype", "toString"):
                continue
            unconditionally_denied = any(
                r.decision == "denied"
                and r.arg_substring_match is None
                and r.max_writes_per_turn is None
                and self._matches_tool(r.tool_pattern, name)
                for r in self._rules
            )
            if not unconditionally_denied:
                allowed.append(name)
        return allowed

    def evaluate_tool_call(
        self,
        *,
        response_turn_id: str,
        tool_name: str,
        args: dict[str, Any],
    ) -> OpaEvaluationResult:
        if tool_name in ("constructor", "__proto__", "prototype", "toString"):
            return OpaEvaluationResult("denied", "anti_prototype_guard", "PROTOTYPE_TOOL_NAME_DENIED")

        tracker = self._turn_trackers.get(response_turn_id)
        if tracker is None:
            if len(self._turn_trackers) >= self._max_tracked_turns:
                self._turn_trackers.popitem(last=False)
            tracker = _TurnSiblingTracker()
            self._turn_trackers[response_turn_id] = tracker
        else:
            self._turn_trackers.move_to_end(response_turn_id)
        try:
            eval_baseline = self._eval_single(tool_name=tool_name, args=args, prior_siblings=[])
            eval_with_siblings = self._eval_single(
                tool_name=tool_name, args=args, prior_siblings=tracker.prior_calls
            )
            combined_decision = more_restrictive(eval_baseline.decision, eval_with_siblings.decision)
            winner = (
                eval_with_siblings
                if _DECISION_SEVERITY[eval_with_siblings.decision]
                >= _DECISION_SEVERITY[eval_baseline.decision]
                else eval_baseline
            )
            result = OpaEvaluationResult(
                decision=combined_decision,
                matched_rule_id=winner.matched_rule_id,
                reason=winner.reason,
                sibling_calls_considered=len(tracker.prior_calls),
                shadow_mode=self.shadow_mode,
            )
        except Exception as exc:
            result = OpaEvaluationResult(
                decision="denied",
                matched_rule_id="opa_fail_closed",
                reason=f"POLICY_EVALUATION_FAILED_CLOSED:{exc}",
                sibling_calls_considered=len(tracker.prior_calls),
                shadow_mode=self.shadow_mode,
            )

        tracker.prior_calls.append({"tool_name": tool_name, "args": args, "decision": result.decision})

        if self.shadow_mode:
            self.shadow_audit_log.append(
                {
                    "response_turn_id": response_turn_id,
                    "tool_name": tool_name,
                    "would_decide": result.decision,
                    "reason": result.reason,
                }
            )
            return OpaEvaluationResult(
                decision="approved",
                matched_rule_id=result.matched_rule_id,
                reason=f"SHADOW_OBSERVED:{result.decision}",
                sibling_calls_considered=result.sibling_calls_considered,
                shadow_mode=True,
            )
        return result

    def _eval_single(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        prior_siblings: list[dict[str, Any]],
    ) -> OpaEvaluationResult:
        args_flat = str(args).lower()
        ordered = sorted(self._rules, key=lambda r: r.effective_rank, reverse=True)
        for rule in ordered:
            if not self._matches_tool(rule.tool_pattern, tool_name):
                continue
            if rule.arg_substring_match is not None and rule.arg_substring_match.lower() not in args_flat:
                continue
            if rule.max_writes_per_turn is not None:
                prior_writes = sum(
                    1 for s in prior_siblings if s["tool_name"] in ("write", "edit", "Write", "Edit")
                )
                if (prior_writes + 1) > rule.max_writes_per_turn:
                    return OpaEvaluationResult(
                        decision="denied",
                        matched_rule_id=rule.rule_id,
                        reason=f"{rule.reason} (parallel_writes={prior_writes + 1}>{rule.max_writes_per_turn})",
                    )
                continue
            return OpaEvaluationResult(
                decision=rule.decision,
                matched_rule_id=rule.rule_id,
                reason=rule.reason,
            )
        if tool_name.lower() in ("read", "grep", "glob"):
            return OpaEvaluationResult("approved", "implicit_ro", "read-only default")
        return OpaEvaluationResult("user_approval", "default_unknown_requires_approval", "unknown mutation defaults to approval")

    @staticmethod
    def _matches_tool(pattern: str, tool_name: str) -> bool:
        t = tool_name.lower()
        for raw_p in pattern.split("|"):
            p = raw_p.strip().lower()
            if not p:
                continue
            if p == "*" or p == t:
                return True
            if p.endswith("*") and t.startswith(p[:-1]):
                return True
        return False


# ---------------------------------------------------------------------------
# Crash-Safe External Side-Effect Ledger (`ToolEffectRecord`)
# ---------------------------------------------------------------------------


class ToolEffectRecord(BaseModel):
    tool_call_id: str
    session_id: str
    tool_name: str
    idempotency_key: str
    state: Literal["started", "completed", "failed", "unknown_after_crash"] = "started"
    updated_at: str = Field(default_factory=utc_now_iso)


class CrashSafeToolEffectLedger:
    """Tracks external side-effects so interrupted `started` calls become `unknown_after_crash`."""

    def __init__(self, *, max_records: int = 10_000) -> None:
        self._max_records = max(32, int(max_records))
        self._records: OrderedDict[str, ToolEffectRecord] = OrderedDict()

    def record_started(
        self,
        *,
        tool_call_id: str,
        session_id: str,
        tool_name: str,
        idempotency_key: str,
    ) -> ToolEffectRecord:
        rec = ToolEffectRecord(
            tool_call_id=tool_call_id,
            session_id=session_id,
            tool_name=tool_name,
            idempotency_key=idempotency_key,
            state="started",
        )
        if tool_call_id not in self._records and len(self._records) >= self._max_records:
            self._records.popitem(last=False)
        self._records[tool_call_id] = rec
        self._records.move_to_end(tool_call_id)
        return rec

    def record_completed(self, tool_call_id: str) -> None:
        if tool_call_id in self._records:
            self._records[tool_call_id].state = "completed"

    def record_failed(self, tool_call_id: str) -> None:
        if tool_call_id in self._records:
            self._records[tool_call_id].state = "failed"

    def reconcile_after_crash(self, session_id: str) -> list[ToolEffectRecord]:
        unresolved: list[ToolEffectRecord] = []
        for rec in self._records.values():
            if rec.session_id == session_id and rec.state == "started":
                rec.state = "unknown_after_crash"
                unresolved.append(rec)
        return unresolved

    def list_unresolved(self, session_id: str) -> list[ToolEffectRecord]:
        return [
            r
            for r in self._records.values()
            if r.session_id == session_id and r.state in ("started", "unknown_after_crash")
        ]
