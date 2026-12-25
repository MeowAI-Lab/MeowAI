"""Two-Phase Exact `Fraction` FinOps Ledger, Atomic Bounded Rate Limiter & DRF Fair Scheduler (Ch15/Ch17).

Consolidates the shared billing & throttling engine across all 7 Python templates:
1. Two-phase pessimistic `reserve_llm_budget()` -> `commit_llm_usage()` / `lock_reservation_fail_closed()`
   using Python exact `fractions.Fraction` (zero IEEE-754 float drift).
2. `UnpricedModelError` fail-closed on missing pricing.
3. Hard billing invariant: `reasoning_tokens <= output_tokens` AND `span_kind == "SERVER"` only.
4. Optional non-LLM Sandbox Compute TCO attribution (`charge_sandbox_tco`).
5. `AtomicBoundedRateLimiter` (zero busy-spin, LRU bounded fail-closed saturation).
6. `DrfFairScheduler` (Dominant Resource Fairness preventing noisy-neighbor starvation).
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Literal

from pydantic import BaseModel

from meowcore.crypto import utc_now_iso


class BudgetExceededError(RuntimeError):
    """Raised when a team or org reaches 100% hard USD budget ceiling."""


class UnpricedModelError(KeyError):
    """Fail-closed error raised when pricing is missing for a requested model."""


class BillingAttribution(BaseModel):
    org_id: str = "org-default"
    cost_center: str = "cc-engineering"
    team_id: str = "team-platform"
    project_id: str = "proj-core"
    user_id: str = "user-default"
    harness_id: str = "meow-service"
    model_id: str = "claude-sonnet-4-6"


@dataclass(frozen=True)
class ModelPricing:
    """Exact USD per 1M tokens."""

    input_per_1m: Fraction
    cache_write_per_1m: Fraction
    cache_read_per_1m: Fraction
    output_per_1m: Fraction


DEFAULT_MODEL_PRICING: dict[str, ModelPricing] = {
    "claude-sonnet-4-6": ModelPricing(Fraction(3), Fraction(375, 100), Fraction(3, 10), Fraction(15)),
    "claude-sonnet-4-20250514": ModelPricing(Fraction(3), Fraction(375, 100), Fraction(3, 10), Fraction(15)),
    "claude-3-5-haiku-20241022": ModelPricing(Fraction(8, 10), Fraction(1), Fraction(8, 100), Fraction(4)),
    "gpt-4o-mini": ModelPricing(Fraction(15, 100), Fraction(15, 100), Fraction(75, 1000), Fraction(6, 10)),
    "gpt-4o": ModelPricing(Fraction(25, 10), Fraction(25, 10), Fraction(125, 100), Fraction(10)),
    "gpt-4.1-mini": ModelPricing(Fraction(4, 10), Fraction(4, 10), Fraction(1, 10), Fraction(16, 10)),
    "gpt-4.1": ModelPricing(Fraction(2), Fraction(2), Fraction(5, 10), Fraction(8)),
    "gpt-5-mini": ModelPricing(Fraction(25, 100), Fraction(25, 100), Fraction(25, 1000), Fraction(2)),
    "gpt-5": ModelPricing(Fraction(125, 100), Fraction(125, 100), Fraction(125, 1000), Fraction(10)),
    "gpt-5.5": ModelPricing(Fraction(25, 10), Fraction(25, 10), Fraction(25, 100), Fraction(10)),
    "gemini-2.5-pro": ModelPricing(Fraction(125, 100), Fraction(125, 100), Fraction(31, 100), Fraction(10)),
    "gemini-2.5-flash": ModelPricing(Fraction(15, 100), Fraction(15, 100), Fraction(4, 100), Fraction(60, 100)),
    "meowharness-native": ModelPricing(Fraction(1), Fraction(1), Fraction(1, 10), Fraction(4)),
    "meowflow-graph": ModelPricing(Fraction(1), Fraction(1), Fraction(1, 10), Fraction(4)),
    "scripted-offline-v1": ModelPricing(Fraction(5, 10), Fraction(5, 10), Fraction(5, 100), Fraction(2)),
}

SANDBOX_VCPU_PER_SECOND_USD = Fraction(15, 1_000_000)
SANDBOX_RAM_GB_PER_SECOND_USD = Fraction(4, 1_000_000)
SANDBOX_EGRESS_PER_GB_USD = Fraction(9, 100)


@dataclass
class TeamBudgetPolicy:
    org_id: str
    team_id: str
    monthly_hard_cap_usd: Fraction
    soft_warn_ratio: Fraction = Fraction(4, 5)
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
    """Two-phase exact Fraction USD ledger unifying LLM token + Sandbox compute TCO billing."""

    def __init__(
        self,
        pricing: dict[str, ModelPricing] | None = None,
        *,
        max_entries: int = 50_000,
        max_reservations: int = 20_000,
        max_dedup_tokens: int = 50_000,
    ) -> None:
        self.pricing = dict(pricing or DEFAULT_MODEL_PRICING)
        self._lock = threading.Lock()
        self._max_entries = max(64, int(max_entries))
        self._max_reservations = max(64, int(max_reservations))
        self._max_dedup_tokens = max(64, int(max_dedup_tokens))
        self._team_policies: dict[tuple[str, str], TeamBudgetPolicy] = {}
        self._reservations: OrderedDict[str, QuotaReservation] = OrderedDict()
        self._entries: deque[LedgerEntry] = deque(maxlen=self._max_entries)
        self._dedup_tokens: OrderedDict[str, Fraction] = OrderedDict()

    def set_team_budget(self, policy: TeamBudgetPolicy) -> None:
        with self._lock:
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
        with self._lock:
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

            if len(self._reservations) >= self._max_reservations:
                # Evict oldest terminal reservations first
                for rid in list(self._reservations.keys()):
                    if self._reservations[rid].status in ("COMMITTED", "RELEASED"):
                        self._reservations.pop(rid, None)
                        if len(self._reservations) < self._max_reservations:
                            break
                if len(self._reservations) >= self._max_reservations:
                    self._reservations.popitem(last=False)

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
        with self._lock:
            res = self._reservations.get(reservation_id)
            if res is None:
                raise KeyError(f"Unknown reservation_id: {reservation_id}")
            if span_kind.upper() != "SERVER":
                return Fraction(0)
            if res.status in ("COMMITTED", "RELEASED"):
                return res.actual_usd
            if res.dedup_token in self._dedup_tokens:
                prior_actual = self._dedup_tokens[res.dedup_token]
                res.actual_usd = prior_actual
                res.status = "RELEASED"
                return prior_actual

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
            if len(self._dedup_tokens) >= self._max_dedup_tokens:
                self._dedup_tokens.popitem(last=False)
            self._dedup_tokens[res.dedup_token] = actual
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

    def release_reservation(self, reservation_id: str) -> bool:
        """Release an unused `RESERVED` quota hold so failed pre-dispatch calls don't leak budget."""
        with self._lock:
            res = self._reservations.get(reservation_id)
            if res is not None and res.status == "RESERVED":
                res.status = "RELEASED"
                return True
            return False

    def lock_reservation_fail_closed(self, reservation_id: str) -> None:
        with self._lock:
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
        vcpu_ms = int(round(max(0.0, vcpu_seconds) * 1000))
        ram_ms = int(round(max(0.0, ram_gb_seconds) * 1000))
        egress_mb = int(round(max(0.0, egress_gb) * 1024))
        cost = (
            Fraction(vcpu_ms, 1000) * SANDBOX_VCPU_PER_SECOND_USD
            + Fraction(ram_ms, 1000) * SANDBOX_RAM_GB_PER_SECOND_USD
            + Fraction(egress_mb, 1024) * SANDBOX_EGRESS_PER_GB_USD
        )
        with self._lock:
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
        with self._lock:
            filtered = [e for e in self._entries if org_id is None or e.attribution.org_id == org_id]
            locked_count = sum(
                1 for r in self._reservations.values() if r.status == "LOCKED_FAIL_CLOSED"
            )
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
            "locked_fail_closed_reservations": locked_count,
        }


@dataclass(frozen=True)
class RateLimitVerdict:
    allowed: bool
    retry_after_seconds: float
    remaining: int
    reason: str


class AtomicBoundedRateLimiter:
    """Thread-safe bounded atomic sliding-window rate limiter (zero busy-spin, zero Fail-Open)."""

    def __init__(
        self,
        *,
        max_requests_per_minute: int = 60,
        max_tracked_keys: int = 10_000,
    ) -> None:
        self.max_requests_per_minute = max(1, max_requests_per_minute)
        self.max_tracked_keys = max(16, max_tracked_keys)
        self._lock = threading.Lock()
        self._windows: OrderedDict[str, deque[float]] = OrderedDict()

    def check_and_consume(self, key: str, *, now_ts: float | None = None) -> RateLimitVerdict:
        now = time.monotonic() if now_ts is None else now_ts
        cutoff = now - 60.0
        norm_key = key.strip().lower()

        with self._lock:
            dq = self._windows.get(norm_key)
            if dq is None:
                if len(self._windows) >= self.max_tracked_keys:
                    oldest_key, oldest_dq = next(iter(self._windows.items()))
                    while oldest_dq and oldest_dq[0] <= cutoff:
                        oldest_dq.popleft()
                    if oldest_dq:
                        return RateLimitVerdict(
                            allowed=False,
                            retry_after_seconds=5.0,
                            remaining=0,
                            reason="RATE_LIMIT_TABLE_SATURATED_FAIL_CLOSED",
                        )
                    self._windows.pop(oldest_key, None)
                dq = deque()
                self._windows[norm_key] = dq
            else:
                self._windows.move_to_end(norm_key)

            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= self.max_requests_per_minute:
                retry_after = max(0.1, round((dq[0] + 60.0) - now, 2))
                return RateLimitVerdict(
                    allowed=False,
                    retry_after_seconds=retry_after,
                    remaining=0,
                    reason="RPM_LIMIT_EXCEEDED",
                )

            dq.append(now)
            return RateLimitVerdict(
                allowed=True,
                retry_after_seconds=0.0,
                remaining=self.max_requests_per_minute - len(dq),
                reason="OK",
            )


@dataclass
class TenantResourceUsage:
    vcpus_used: float = 0.0
    ram_gb_used: float = 0.0
    active_sessions: int = 0


class DrfFairScheduler:
    """Dominant Resource Fairness (DRF) scheduler preventing noisy-neighbor starvation."""

    def __init__(
        self,
        *,
        total_vcpus: float = 64.0,
        total_ram_gb: float = 256.0,
        max_dominant_share_per_tenant: float = 0.5,
    ) -> None:
        if total_vcpus <= 0 or total_ram_gb <= 0:
            raise ValueError("DRF scheduler requires positive total_vcpus and total_ram_gb")
        if max_dominant_share_per_tenant <= 0:
            raise ValueError("DRF scheduler requires positive max_dominant_share_per_tenant")
        self.total_vcpus = float(total_vcpus)
        self.total_ram_gb = float(total_ram_gb)
        self.max_dominant_share_per_tenant = float(max_dominant_share_per_tenant)
        self._lock = threading.Lock()
        self._usage: dict[str, TenantResourceUsage] = {}

    def dominant_share(self, tenant_key: str) -> float:
        with self._lock:
            u = self._usage.get(tenant_key)
            if u is None:
                return 0.0
            return max(u.vcpus_used / self.total_vcpus, u.ram_gb_used / self.total_ram_gb)

    def admit_sandbox(self, tenant_key: str, *, vcpus: float = 2.0, ram_gb: float = 4.0) -> tuple[bool, float]:
        req_vcpus = max(0.0, float(vcpus))
        req_ram = max(0.0, float(ram_gb))
        with self._lock:
            existing = self._usage.get(tenant_key)
            cur_vcpus = existing.vcpus_used if existing is not None else 0.0
            cur_ram = existing.ram_gb_used if existing is not None else 0.0
            projected_share = max(
                (cur_vcpus + req_vcpus) / self.total_vcpus,
                (cur_ram + req_ram) / self.total_ram_gb,
            )
            if projected_share > self.max_dominant_share_per_tenant:
                return False, round(projected_share, 4)
            u = existing if existing is not None else TenantResourceUsage()
            u.vcpus_used += req_vcpus
            u.ram_gb_used += req_ram
            u.active_sessions += 1
            self._usage[tenant_key] = u
            return True, round(projected_share, 4)

    def release_sandbox(self, tenant_key: str, *, vcpus: float = 2.0, ram_gb: float = 4.0) -> None:
        with self._lock:
            u = self._usage.get(tenant_key)
            if u is None:
                return
            u.vcpus_used = max(0.0, u.vcpus_used - max(0.0, float(vcpus)))
            u.ram_gb_used = max(0.0, u.ram_gb_used - max(0.0, float(ram_gb)))
            u.active_sessions = max(0, u.active_sessions - 1)
            if u.active_sessions == 0:
                self._usage.pop(tenant_key, None)
