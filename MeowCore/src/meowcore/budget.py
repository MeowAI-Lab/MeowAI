"""M1: Four-Dimensional Per-Run Budget Controller, Dual-Bucket Rate Limiter & Loop Detector.

Strictly decoupled from single-turn API `max_tokens`/`timeout`:
- Enforces `max_steps`, `max_total_tokens`, exact `Fraction` `max_cost_usd`, and `max_wall_seconds`.
- Pessimistic `reserve()` + Fail-Closed `block_fail_closed()` (never refunds uncertain/timed-out holds).
- Enforces `reasoning_tokens <= output_tokens`, supports `ServiceTier` (`standard`/`batch`/`flex`)
  discounts and `billed_model_id` max-cost settlement.
- `LoopDetector` catches consecutive identical repeats, `A-B-A-B` alternating loops, and error streaks.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections import deque
from dataclasses import dataclass
from enum import StrEnum
from fractions import Fraction
from typing import Any

from meowcore.billing import (
    DEFAULT_MODEL_PRICING,
    BudgetExceededError,
    ModelPricing,
    UnpricedModelError,
)


class LoopDetectedError(RuntimeError):
    """Raised when an agent enters a repetitive or alternating tool-call loop."""


class ServiceTier(StrEnum):
    STANDARD = "standard"
    BATCH = "batch"
    FLEX = "flex"


SERVICE_TIER_MULTIPLIERS: dict[ServiceTier, Fraction] = {
    ServiceTier.STANDARD: Fraction(1),
    ServiceTier.BATCH: Fraction(1, 2),
    ServiceTier.FLEX: Fraction(1, 2),
}


@dataclass(frozen=True)
class RunBudgetLimits:
    max_steps: int = 20
    max_total_tokens: int = 200_000
    max_cost_usd: Fraction = Fraction(5)
    max_wall_seconds: float = 300.0
    wrap_up_ratio: float = 0.90


@dataclass
class RunReservation:
    reservation_id: str
    model_id: str
    reserved_usd: Fraction
    status: str = "RESERVED"  # RESERVED | SETTLED | LOCKED_FAIL_CLOSED


class RunBudgetController:
    """Four-dimensional per-run hard budget controller with exact Fraction accounting."""

    def __init__(
        self,
        limits: RunBudgetLimits | None = None,
        *,
        pricing: dict[str, ModelPricing] | None = None,
        clock: Any = None,
    ) -> None:
        self.limits = limits or RunBudgetLimits()
        self._pricing: dict[str, ModelPricing] = dict(pricing or DEFAULT_MODEL_PRICING)
        self._clock = clock or time.monotonic
        self._started_at: float = float(self._clock())
        self.steps: int = 0
        self.total_tokens: int = 0
        self.spent_usd: Fraction = Fraction(0)
        self.locked_usd: Fraction = Fraction(0)
        self._active_reservations: dict[str, RunReservation] = {}
        self._res_seq: int = 0
        self._blocked: bool = False

    @property
    def elapsed_seconds(self) -> float:
        return max(0.0, float(self._clock()) - self._started_at)

    @property
    def committed_and_held_usd(self) -> Fraction:
        active = sum((r.reserved_usd for r in self._active_reservations.values()), Fraction(0))
        return self.spent_usd + self.locked_usd + active

    @property
    def is_blocked(self) -> bool:
        return self._blocked

    def check_pre_step(self) -> None:
        if self._blocked:
            raise BudgetExceededError("RUN_BUDGET_FAIL_CLOSED_BLOCKED")
        if self.steps >= self.limits.max_steps:
            raise BudgetExceededError(f"MAX_STEPS_EXCEEDED:{self.steps}/{self.limits.max_steps}")
        if self.total_tokens >= self.limits.max_total_tokens:
            raise BudgetExceededError(
                f"MAX_TOTAL_TOKENS_EXCEEDED:{self.total_tokens}/{self.limits.max_total_tokens}"
            )
        if self.elapsed_seconds >= self.limits.max_wall_seconds:
            raise BudgetExceededError(
                f"MAX_WALL_SECONDS_EXCEEDED:{self.elapsed_seconds:.1f}/{self.limits.max_wall_seconds}"
            )
        if self.committed_and_held_usd >= self.limits.max_cost_usd:
            raise BudgetExceededError(
                f"MAX_COST_USD_EXCEEDED:{float(self.committed_and_held_usd):.6f}/{float(self.limits.max_cost_usd):.6f}"
            )

    def is_in_wrap_up_window(self) -> bool:
        """True when >= wrap_up_ratio of steps or cost is consumed, signaling `tool_choice='none'` wrap-up."""
        if self.limits.max_steps > 0 and (self.steps / self.limits.max_steps) >= self.limits.wrap_up_ratio:
            return True
        if self.limits.max_cost_usd > 0:
            cost_ratio = float(self.committed_and_held_usd / self.limits.max_cost_usd)
            if cost_ratio >= self.limits.wrap_up_ratio:
                return True
        return False

    def compute_cost(
        self,
        *,
        model_id: str,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
        reasoning_tokens: int = 0,
        service_tier: ServiceTier = ServiceTier.STANDARD,
    ) -> Fraction:
        if reasoning_tokens > output_tokens:
            raise ValueError(
                f"BILLING_INVARIANT_VIOLATION: reasoning_tokens ({reasoning_tokens}) > output_tokens ({output_tokens})"
            )
        price = self._pricing.get(model_id)
        if price is None:
            raise UnpricedModelError(f"UNPRICED_MODEL_FAIL_CLOSED:{model_id}")
        raw = (
            Fraction(max(0, input_tokens), 1_000_000) * price.input_per_1m
            + Fraction(max(0, cache_write_tokens), 1_000_000) * price.cache_write_per_1m
            + Fraction(max(0, cache_read_tokens), 1_000_000) * price.cache_read_per_1m
            + Fraction(max(0, output_tokens), 1_000_000) * price.output_per_1m
        )
        return raw * SERVICE_TIER_MULTIPLIERS[service_tier]

    def reserve(
        self,
        *,
        model_id: str,
        estimated_input_tokens: int,
        max_output_tokens: int,
        service_tier: ServiceTier = ServiceTier.STANDARD,
    ) -> RunReservation:
        self.check_pre_step()
        worst_usd = self.compute_cost(
            model_id=model_id,
            input_tokens=estimated_input_tokens,
            output_tokens=max_output_tokens,
            service_tier=service_tier,
        )
        if self.committed_and_held_usd + worst_usd > self.limits.max_cost_usd:
            raise BudgetExceededError(
                f"RESERVE_EXCEEDS_RUN_CAP:{float(self.committed_and_held_usd + worst_usd):.6f}"
                f">{float(self.limits.max_cost_usd):.6f}"
            )
        self._res_seq += 1
        res = RunReservation(
            reservation_id=f"rres_{self._res_seq}",
            model_id=model_id,
            reserved_usd=worst_usd,
        )
        self._active_reservations[res.reservation_id] = res
        return res

    def settle(
        self,
        reservation: RunReservation,
        *,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
        reasoning_tokens: int = 0,
        billed_model_id: str | None = None,
        service_tier: ServiceTier = ServiceTier.STANDARD,
        increment_step: bool = True,
    ) -> Fraction:
        """Settle a reservation using `max(requested_model_cost, billed_model_cost)`."""
        self._active_reservations.pop(reservation.reservation_id, None)
        req_cost = self.compute_cost(
            model_id=reservation.model_id,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_read_tokens=cache_read_tokens,
            cache_write_tokens=cache_write_tokens,
            reasoning_tokens=reasoning_tokens,
            service_tier=service_tier,
        )
        actual = req_cost
        if billed_model_id and billed_model_id != reservation.model_id:
            billed_cost = self.compute_cost(
                model_id=billed_model_id,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cache_read_tokens=cache_read_tokens,
                cache_write_tokens=cache_write_tokens,
                reasoning_tokens=reasoning_tokens,
                service_tier=service_tier,
            )
            actual = max(req_cost, billed_cost)
        reservation.status = "SETTLED"
        self.spent_usd += actual
        self.total_tokens += max(0, input_tokens) + max(0, cache_read_tokens) + max(0, output_tokens)
        if increment_step:
            self.steps += 1
        return actual

    def block_fail_closed(self, reservation: RunReservation | None = None) -> None:
        """Lock held budget permanently without refunding on timeout/unknown interruption."""
        self._blocked = True
        if reservation is not None:
            held = self._active_reservations.pop(reservation.reservation_id, None)
            if held is not None:
                held.status = "LOCKED_FAIL_CLOSED"
                self.locked_usd += held.reserved_usd
        else:
            for held in list(self._active_reservations.values()):
                held.status = "LOCKED_FAIL_CLOSED"
                self.locked_usd += held.reserved_usd
            self._active_reservations.clear()


class DualBucketRateLimiter:
    """Async RPM + TPM dual-bucket token rate limiter with post-call delta refund."""

    def __init__(self, *, rpm: int = 60, tpm: int = 120_000, clock: Any = None) -> None:
        self.rpm = max(1, rpm)
        self.tpm = max(1, tpm)
        self._clock = clock or time.monotonic
        self._req_tokens: float = float(self.rpm)
        self._tok_tokens: float = float(self.tpm)
        self._last_refill: float = float(self._clock())
        self._lock = asyncio.Lock()

    def _refill(self) -> None:
        now = float(self._clock())
        elapsed = max(0.0, now - self._last_refill)
        self._last_refill = now
        self._req_tokens = min(float(self.rpm), self._req_tokens + elapsed * (self.rpm / 60.0))
        self._tok_tokens = min(float(self.tpm), self._tok_tokens + elapsed * (self.tpm / 60.0))

    async def try_acquire(self, estimated_tokens: int) -> bool:
        async with self._lock:
            self._refill()
            need = float(max(1, estimated_tokens))
            if self._req_tokens >= 1.0 and self._tok_tokens >= need:
                self._req_tokens -= 1.0
                self._tok_tokens -= need
                return True
            return False

    async def refund_delta(self, *, estimated_tokens: int, actual_tokens: int) -> None:
        delta = max(0, estimated_tokens - actual_tokens)
        if delta <= 0:
            return
        async with self._lock:
            self._refill()
            self._tok_tokens = min(float(self.tpm), self._tok_tokens + float(delta))


@dataclass
class LoopCheckOutcome:
    loop_detected: bool
    soft_warning: str | None = None
    reason: str = ""
    signature: str = ""


class LoopDetector:
    """Detects consecutive identical calls, A-B-A-B alternating loops, and repeated tool error streaks."""

    def __init__(
        self,
        *,
        soft_repeat: int = 3,
        hard_repeat: int = 5,
        max_error_streak: int = 6,
        window_size: int = 12,
    ) -> None:
        self.soft_repeat = max(2, soft_repeat)
        self.hard_repeat = max(self.soft_repeat + 1, hard_repeat)
        self.max_error_streak = max(2, max_error_streak)
        self._recent: deque[str] = deque(maxlen=max(6, window_size))
        self._failed_calls: dict[str, int] = {}
        self._error_streak: int = 0
        self._consecutive_same: int = 0
        self._last_sig: str | None = None

    @staticmethod
    def fingerprint(tool_name: str, args: dict[str, Any]) -> str:
        canonical = json.dumps(
            {"tool": tool_name, "args": args},
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    def record(self, tool_name: str, args: dict[str, Any], *, failed: bool = False) -> LoopCheckOutcome:
        sig = self.fingerprint(tool_name, args)
        self._recent.append(sig)
        if sig == self._last_sig:
            self._consecutive_same += 1
        else:
            self._last_sig = sig
            self._consecutive_same = 1

        if failed:
            self._error_streak += 1
            self._failed_calls[sig] = self._failed_calls.get(sig, 0) + 1
        else:
            self._error_streak = 0

        if self._consecutive_same >= self.hard_repeat:
            return LoopCheckOutcome(
                loop_detected=True,
                reason=f"LOOP_DETECTED_CONSECUTIVE:{tool_name}:{self._consecutive_same}",
                signature=sig,
            )

        # Detect A-B-A-B alternating loop across last 4 calls
        if len(self._recent) >= 4:
            r = list(self._recent)
            if r[-1] == r[-3] and r[-2] == r[-4] and r[-1] != r[-2]:
                # Check if 3 full alternating pairs (6 calls) or 2 pairs
                if len(r) >= 6 and r[-3] == r[-5] and r[-4] == r[-6]:
                    return LoopCheckOutcome(
                        loop_detected=True,
                        reason=f"LOOP_DETECTED_ALTERNATING:{tool_name}",
                        signature=sig,
                    )
                return LoopCheckOutcome(
                    loop_detected=False,
                    soft_warning=(
                        f"[LOOP_WARNING] Alternating repetitive calls detected involving `{tool_name}`. "
                        "Change strategy or verify assumptions before retrying."
                    ),
                    signature=sig,
                )

        if self._error_streak >= self.max_error_streak:
            return LoopCheckOutcome(
                loop_detected=True,
                reason=f"LOOP_DETECTED_ERROR_STREAK:{self._error_streak}",
                signature=sig,
            )

        if self._consecutive_same >= self.soft_repeat:
            return LoopCheckOutcome(
                loop_detected=False,
                soft_warning=(
                    f"[LOOP_WARNING] Tool `{tool_name}` called {self._consecutive_same} times with identical "
                    "arguments. Adjust arguments or approach."
                ),
                signature=sig,
            )

        return LoopCheckOutcome(loop_detected=False, signature=sig)

    @property
    def failed_call_counts(self) -> dict[str, int]:
        return dict(self._failed_calls)
