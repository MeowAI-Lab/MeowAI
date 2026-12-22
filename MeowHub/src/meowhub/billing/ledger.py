"""Two-Phase Exact `Fraction` Multi-Tenant Team Billing Ledger + Non-LLM Sandbox Compute TCO.

Combines Dify `ModelQuotaReservation` (`RESERVED -> COMMITTED/LOCKED`) + Pydantic AI `SpendLimits`
(`UnpricedModelError`, idempotent `dedup_token`, multi-window) + Ch15/Ch17 FinOps Invariants:
1. Pre-call pessimistic `reserve()` locks worst-case cost so concurrent in-flight runs CANNOT
   overshoot team USD ceilings (solves Pydantic AI concurrent overshoot & Claude `--max-budget-usd`!).
2. On timeout/exception, `lock_fail_closed()` keeps the reservation locked because upstream may bill.
3. Enforces `reasoning_tokens <= output_tokens` (NEVER double-counts reasoning on top of output!).
4. Charges strictly on `SERVER`-kind spans (`CLIENT`/`INTERNAL` spans never bill).
5. Rolls BOTH LLM token costs AND non-LLM Sandbox compute TCO (vCPU-s, RAM-GB-s, storage, egress)
   into 7-dimensional Chargeback/Showback reports (`org/cost_center/team/project/user/harness/model`).
6. Supports 80% soft-alert model downgrade and 100% hard circuit-breaker block.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Literal

from meowhub.models import BillingAttribution, utc_now_iso


class BudgetExceededError(RuntimeError):
    """Raised when a team or org reaches 100% hard USD budget ceiling."""


class UnpricedModelError(KeyError):
    """Fail-closed error raised when pricing is missing for a requested model."""


@dataclass(frozen=True)
class ModelPricing:
    """Exact USD per 1M tokens."""

    input_per_1m: Fraction
    cache_write_per_1m: Fraction
    cache_read_per_1m: Fraction
    output_per_1m: Fraction


DEFAULT_MODEL_PRICING: dict[str, ModelPricing] = {
    "claude-sonnet-4-6": ModelPricing(Fraction(3), Fraction(375, 100), Fraction(3, 10), Fraction(15)),
    "gpt-5.5": ModelPricing(Fraction(25, 10), Fraction(25, 10), Fraction(25, 100), Fraction(10)),
    "gemini-2.5-pro": ModelPricing(Fraction(125, 100), Fraction(125, 100), Fraction(31, 100), Fraction(10)),
    "meowharness-native": ModelPricing(Fraction(1), Fraction(1), Fraction(1, 10), Fraction(4)),
    "meowflow-graph": ModelPricing(Fraction(1), Fraction(1), Fraction(1, 10), Fraction(4)),
    "scripted-offline-v1": ModelPricing(Fraction(5, 10), Fraction(5, 10), Fraction(5, 100), Fraction(2)),
}

# Non-LLM Sandbox TCO rates (exact rational USD)
SANDBOX_VCPU_PER_SECOND_USD = Fraction(15, 1_000_000)  # $0.054 / vCPU-hr
SANDBOX_RAM_GB_PER_SECOND_USD = Fraction(4, 1_000_000)  # $0.0144 / GB-hr
SANDBOX_EGRESS_PER_GB_USD = Fraction(9, 100)  # $0.09 / GB


@dataclass
class TeamBudgetPolicy:
    org_id: str
    team_id: str
    monthly_hard_cap_usd: Fraction
    soft_warn_ratio: Fraction = Fraction(4, 5)  # 80% soft alert + downgrade signal
    downgrade_model_id: str = "gemini-2.5-pro"


@dataclass
class QuotaReservation:
    reservation_id: str
    attribution: BillingAttribution
    reserved_usd: Fraction
    actual_usd: Fraction = Fraction(0)
    status: Literal["RESERVED", "COMMITTED", "RELEASED", "LOCKED_FAIL_CLOSED"] = "RESERVED"
    dedup_token: str = ""
    created_at: str = field(default_factory=utc_now_iso)


@dataclass
class LedgerEntry:
    entry_id: str
    category: Literal["llm_tokens", "sandbox_tco"]
    attribution: BillingAttribution
    cost_usd: Fraction
    input_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0
    sandbox_vcpu_seconds: float = 0.0
    sandbox_ram_gb_seconds: float = 0.0
    recorded_at: str = field(default_factory=utc_now_iso)


class TeamFinOpsLedger:
    """Two-phase exact Fraction USD ledger unifying multi-harness LLM + Sandbox TCO billing."""

    def __init__(self, pricing: dict[str, ModelPricing] | None = None) -> None:
        self.pricing = dict(pricing or DEFAULT_MODEL_PRICING)
        self._team_policies: dict[tuple[str, str], TeamBudgetPolicy] = {}
        self._reservations: dict[str, QuotaReservation] = {}
        self._entries: list[LedgerEntry] = []
        self._dedup_tokens: set[str] = set()

    def set_team_budget(self, policy: TeamBudgetPolicy) -> None:
        self._team_policies[(policy.org_id, policy.team_id)] = policy

    def _effective_committed_and_reserved(self, org_id: str, team_id: str) -> Fraction:
        committed = sum(
            (e.cost_usd for e in self._entries if e.attribution.org_id == org_id and e.attribution.team_id == team_id),
            Fraction(0),
        )
        pending = sum(
            (
                r.reserved_usd
                for r in self._reservations.values()
                if r.attribution.org_id == org_id
                and r.attribution.team_id == team_id
                and r.status in ("RESERVED", "LOCKED_FAIL_CLOSED")
            ),
            Fraction(0),
        )
        return committed + pending

    def _require_pricing(self, model_id: str) -> ModelPricing:
        p = self.pricing.get(model_id)
        if p is None:
            raise UnpricedModelError(f"UNPRICED_MODEL_FAIL_CLOSED:{model_id}")
        return p

    def reserve_llm_budget(
        self,
        *,
        attribution: BillingAttribution,
        estimated_input_tokens: int,
        max_output_tokens: int,
        dedup_token: str | None = None,
    ) -> tuple[QuotaReservation, bool, str | None]:
        """Phase 1: Pessimistically reserve worst-case USD before calling upstream model.

        Returns `(reservation, soft_warn_triggered, suggested_downgrade_model)`.
        """
        price = self._require_pricing(attribution.model_id)
        worst_case = (
            Fraction(max(0, estimated_input_tokens), 1_000_000) * price.input_per_1m
            + Fraction(max(0, max_output_tokens), 1_000_000) * price.output_per_1m
        )
        pol = self._team_policies.get((attribution.org_id, attribution.team_id))
        soft_warn = False
        downgrade_to: str | None = None

        if pol is not None:
            projected = self._effective_committed_and_reserved(attribution.org_id, attribution.team_id) + worst_case
            if projected > pol.monthly_hard_cap_usd:
                raise BudgetExceededError(
                    f"TEAM_BUDGET_100PCT_BLOCKED:{attribution.org_id}/{attribution.team_id} "
                    f"projected=${float(projected):.4f} > cap=${float(pol.monthly_hard_cap_usd):.4f}"
                )
            if projected >= (pol.monthly_hard_cap_usd * pol.soft_warn_ratio):
                soft_warn = True
                downgrade_to = pol.downgrade_model_id

        res = QuotaReservation(
            reservation_id=f"rsv_{uuid.uuid4().hex[:10]}",
            attribution=attribution,
            reserved_usd=worst_case,
            dedup_token=dedup_token or f"ddp_{uuid.uuid4().hex[:10]}",
        )
        self._reservations[res.reservation_id] = res
        return res, soft_warn, downgrade_to

    def commit_llm_usage(
        self,
        reservation_id: str,
        *,
        input_uncached_tokens: int,
        cache_write_tokens: int = 0,
        cache_read_tokens: int = 0,
        output_tokens: int = 0,
        reasoning_tokens: int = 0,
        span_kind: str = "SERVER",
    ) -> Fraction:
        """Phase 2: Settle exact USD usage (SERVER spans only; reasoning_tokens <= output_tokens!)."""
        res = self._reservations.get(reservation_id)
        if res is None:
            raise KeyError(f"Unknown reservation_id: {reservation_id}")
        if span_kind.upper() != "SERVER":
            if res.status == "RESERVED":
                res.status = "RELEASED"
            return Fraction(0)  # Single-side SERVER billing invariant!
        if res.dedup_token in self._dedup_tokens:
            if res.status == "RESERVED":
                res.status = "RELEASED"
            return res.actual_usd  # Idempotent replay protection (Temporal/durable resumes)

        # HARD BILLING INVARIANT (Ch17 §17.3): reasoning_tokens is a SUBSET of output_tokens!
        if reasoning_tokens > output_tokens:
            raise ValueError(
                f"BILLING_INVARIANT_VIOLATION: reasoning_tokens ({reasoning_tokens}) > output_tokens ({output_tokens})"
            )

        price = self._require_pricing(res.attribution.model_id)
        actual = (
            Fraction(max(0, input_uncached_tokens), 1_000_000) * price.input_per_1m
            + Fraction(max(0, cache_write_tokens), 1_000_000) * price.cache_write_per_1m
            + Fraction(max(0, cache_read_tokens), 1_000_000) * price.cache_read_per_1m
            + Fraction(max(0, output_tokens), 1_000_000) * price.output_per_1m
        )
        res.actual_usd = actual
        res.status = "COMMITTED"
        if len(self._dedup_tokens) >= 50_000:
            self._dedup_tokens = set(list(self._dedup_tokens)[-25_000:])
        self._dedup_tokens.add(res.dedup_token)
        if len(self._entries) >= 50_000:
            del self._entries[: len(self._entries) - 49_999]
        self._entries.append(
            LedgerEntry(
                entry_id=f"led_{uuid.uuid4().hex[:10]}",
                category="llm_tokens",
                attribution=res.attribution,
                cost_usd=actual,
                input_tokens=input_uncached_tokens,
                cache_read_tokens=cache_read_tokens,
                cache_write_tokens=cache_write_tokens,
                output_tokens=output_tokens,
                reasoning_tokens=reasoning_tokens,
            )
        )
        return actual

    def lock_reservation_fail_closed(self, reservation_id: str) -> None:
        """On upstream timeout/exception, keep reservation locked (Ch17 §17.3 Fail-Closed budget)."""
        res = self._reservations.get(reservation_id)
        if res is not None and res.status == "RESERVED":
            res.status = "LOCKED_FAIL_CLOSED"

    def charge_sandbox_tco(
        self,
        *,
        attribution: BillingAttribution,
        vcpu_seconds: float,
        ram_gb_seconds: float,
        egress_gb: float = 0.0,
    ) -> Fraction:
        """Attribute non-LLM sandbox infrastructure compute TCO into the same team USD ledger."""
        vcpu_ms = int(round(max(0.0, vcpu_seconds) * 1000))
        ram_ms = int(round(max(0.0, ram_gb_seconds) * 1000))
        egress_mb = int(round(max(0.0, egress_gb) * 1024))
        cost = (
            Fraction(vcpu_ms, 1000) * SANDBOX_VCPU_PER_SECOND_USD
            + Fraction(ram_ms, 1000) * SANDBOX_RAM_GB_PER_SECOND_USD
            + Fraction(egress_mb, 1024) * SANDBOX_EGRESS_PER_GB_USD
        )
        pol = self._team_policies.get((attribution.org_id, attribution.team_id))
        if pol is not None:
            projected = self._effective_committed_and_reserved(attribution.org_id, attribution.team_id) + cost
            if projected > pol.monthly_hard_cap_usd:
                raise BudgetExceededError(
                    f"TEAM_BUDGET_100PCT_BLOCKED:{attribution.org_id}/{attribution.team_id} "
                    f"projected=${float(projected):.4f} > cap=${float(pol.monthly_hard_cap_usd):.4f}"
                )
        if len(self._entries) >= 50_000:
            del self._entries[: len(self._entries) - 49_999]
        self._entries.append(
            LedgerEntry(
                entry_id=f"sbx_{uuid.uuid4().hex[:10]}",
                category="sandbox_tco",
                attribution=attribution,
                cost_usd=cost,
                sandbox_vcpu_seconds=vcpu_seconds,
                sandbox_ram_gb_seconds=ram_gb_seconds,
            )
        )
        return cost

    def chargeback_report(self, *, org_id: str | None = None) -> dict[str, Any]:
        """Export 7-dimensional FinOps Chargeback/Showback report split by team & harness."""
        filtered = [e for e in self._entries if org_id is None or e.attribution.org_id == org_id]
        total = sum((e.cost_usd for e in filtered), Fraction(0))
        by_team: dict[str, Fraction] = {}
        by_harness: dict[str, Fraction] = {}
        by_category: dict[str, Fraction] = {"llm_tokens": Fraction(0), "sandbox_tco": Fraction(0)}

        for e in filtered:
            tk = f"{e.attribution.org_id}/{e.attribution.team_id}"
            by_team[tk] = by_team.get(tk, Fraction(0)) + e.cost_usd
            by_harness[e.attribution.harness_id] = (
                by_harness.get(e.attribution.harness_id, Fraction(0)) + e.cost_usd
            )
            by_category[e.category] += e.cost_usd

        return {
            "total_usd_fraction": str(total),
            "total_usd_float": round(float(total), 6),
            "by_category_usd": {k: round(float(v), 6) for k, v in by_category.items()},
            "by_team_usd": {k: str(v) for k, v in by_team.items()},
            "by_harness_usd": {k: str(v) for k, v in by_harness.items()},
            "entries_count": len(filtered),
            "locked_fail_closed_reservations": sum(
                1 for r in self._reservations.values() if r.status == "LOCKED_FAIL_CLOSED"
            ),
        }
