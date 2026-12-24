"""Per-Run Exact Fraction Fail-Closed Hard Budget Controller (Ch 17 / Ch 22).

Five mandatory production invariants enforced in code:
1. Exact `fractions.Fraction` arithmetic — zero floating-point drift.
2. Async lock-protected Worst-Case Pre-Reservation BEFORE every model call.
3. Underlying SDK clients MUST use `max_retries=0` (all retries pass through budget).
4. `usage.output_tokens` ALREADY includes `reasoning_tokens` — NEVER add them twice.
5. Fail-Closed on timeout, exception, or `status != "completed"`: call `block()` to
   permanently lock the run WITHOUT refunding the worst-case reservation (upstream
   may have already billed the partial/timed-out request).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from fractions import Fraction
from uuid import uuid4

from meowrag.domain.errors import BudgetBlockedError, BudgetExceededError
from meowrag.domain.models import LLMRequest, LLMResponse, TokenUsage
from meowrag.domain.protocols import ModelProvider

ONE_MILLION = Fraction(1_000_000)


@dataclass(frozen=True, slots=True)
class ModelPricing:
    """Exact per-million-token USD pricing using Fraction."""

    input_per_million: Fraction
    output_per_million: Fraction
    cache_read_per_million: Fraction = Fraction(0)
    cache_creation_per_million: Fraction = Fraction(0)

    def worst_case_cost(self, estimated_input_tokens: int, max_output_tokens: int) -> Fraction:
        if estimated_input_tokens < 0 or max_output_tokens < 0:
            raise ValueError("Token counts must be non-negative.")
        return (
            Fraction(estimated_input_tokens) * self.input_per_million / ONE_MILLION
            + Fraction(max_output_tokens) * self.output_per_million / ONE_MILLION
        )

    def actual_cost(self, usage: TokenUsage) -> Fraction:
        """Compute exact actual cost.

        CRITICAL: Uses `usage.billable_output_tokens` (`output_tokens`), NEVER
        `output_tokens + reasoning_tokens`!
        """
        return (
            Fraction(usage.input_tokens) * self.input_per_million / ONE_MILLION
            + Fraction(usage.cache_read_input_tokens) * self.cache_read_per_million / ONE_MILLION
            + Fraction(usage.cache_creation_input_tokens)
            * self.cache_creation_per_million
            / ONE_MILLION
            + Fraction(usage.billable_output_tokens) * self.output_per_million / ONE_MILLION
        )


DEFAULT_MOCK_PRICING = ModelPricing(
    input_per_million=Fraction("3.00"),
    output_per_million=Fraction("15.00"),
    cache_read_per_million=Fraction("0.30"),
    cache_creation_per_million=Fraction("3.75"),
)


@dataclass(frozen=True, slots=True)
class BudgetReservation:
    reservation_id: str
    amount: Fraction
    model_id: str


def _estimate_cjk_aware_tokens(text: str) -> int:
    if not text:
        return 0
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = len(text) - cjk
    return max(1, int(cjk * 1.5 + other * 0.35))


def estimate_request_input_tokens(request: LLMRequest) -> int:
    """Conservative offline CJK-aware token estimator including tool calls & thinking blocks."""
    total = 64
    for m in request.messages:
        total += _estimate_cjk_aware_tokens(m.content) + 4
        for tc in m.tool_calls:
            total += _estimate_cjk_aware_tokens(tc.name) + _estimate_cjk_aware_tokens(str(tc.arguments))
        for tb in m.thinking_blocks:
            total += _estimate_cjk_aware_tokens(str(tb))
    for t in request.tools:
        total += _estimate_cjk_aware_tokens(t.description) + _estimate_cjk_aware_tokens(str(t.input_schema))
    return max(16, total)


class RunBudgetController:
    """Thread/task-safe Per-Run Fail-Closed budget controller."""

    def __init__(
        self,
        *,
        limit_usd: Fraction | str = Fraction("0.25"),
        soft_warn_ratio: Fraction | str = Fraction("0.80"),
        pricing_by_model: dict[str, ModelPricing] | None = None,
        default_pricing: ModelPricing = DEFAULT_MOCK_PRICING,
    ) -> None:
        self._limit = Fraction(limit_usd)
        if self._limit <= 0:
            raise ValueError("Budget limit_usd must be positive.")
        self._soft_warn_ratio = Fraction(soft_warn_ratio)
        self._pricing_by_model = dict(pricing_by_model or {})
        self._default_pricing = default_pricing

        self._lock = asyncio.Lock()
        self._spent: Fraction = Fraction(0)
        self._reserved: Fraction = Fraction(0)
        self._active_reservations: dict[str, BudgetReservation] = {}
        self._blocked: bool = False
        self._block_reason: str | None = None

    @property
    def limit(self) -> Fraction:
        return self._limit

    @property
    def spent(self) -> Fraction:
        return self._spent

    @property
    def reserved(self) -> Fraction:
        return self._reserved

    @property
    def committed(self) -> Fraction:
        return self._spent + self._reserved

    @property
    def remaining(self) -> Fraction:
        return max(Fraction(0), self._limit - self.committed)

    @property
    def utilization_ratio(self) -> Fraction:
        return self.committed / self._limit

    @property
    def is_soft_warning(self) -> bool:
        return self.utilization_ratio >= self._soft_warn_ratio

    @property
    def is_blocked(self) -> bool:
        return self._blocked

    @property
    def block_reason(self) -> str | None:
        return self._block_reason

    def pricing_for(self, model_id: str) -> ModelPricing:
        return self._pricing_by_model.get(model_id, self._default_pricing)

    async def reserve(
        self,
        *,
        model_id: str,
        estimated_input_tokens: int,
        max_output_tokens: int,
    ) -> BudgetReservation:
        """Atomically pre-reserve worst-case cost before dispatching a model call."""
        pricing = self.pricing_for(model_id)
        worst_case = pricing.worst_case_cost(estimated_input_tokens, max_output_tokens)

        async with self._lock:
            if self._blocked:
                raise BudgetBlockedError(
                    f"Run budget is permanently blocked ({self._block_reason or 'unknown'})."
                )
            if self.committed + worst_case > self._limit:
                raise BudgetExceededError(
                    f"Worst-case call cost {worst_case} exceeds remaining budget {self.remaining} "
                    f"(limit={self._limit}, committed={self.committed})."
                )
            res = BudgetReservation(
                reservation_id=f"res_{uuid4().hex[:10]}",
                amount=worst_case,
                model_id=model_id,
            )
            self._reserved += worst_case
            self._active_reservations[res.reservation_id] = res
            return res

    async def settle(self, reservation: BudgetReservation, usage: TokenUsage) -> Fraction:
        """Settle exact actual cost for a completed response, refunding unused delta."""
        pricing = self.pricing_for(reservation.model_id)
        actual = pricing.actual_cost(usage)

        async with self._lock:
            if reservation.reservation_id not in self._active_reservations:
                raise ValueError(f"Unknown or already settled reservation: {reservation.reservation_id}")
            del self._active_reservations[reservation.reservation_id]
            self._reserved -= reservation.amount
            self._spent += actual
            return actual

    async def block(self, reason: str, *, active_reservation: BudgetReservation | None = None) -> None:
        """Fail-Closed lock: permanently block future calls WITHOUT refunding pre-reserved cost."""
        async with self._lock:
            self._blocked = True
            self._block_reason = reason
            if active_reservation and active_reservation.reservation_id in self._active_reservations:
                # Commit the worst-case reservation as non-refundable spent cost.
                del self._active_reservations[active_reservation.reservation_id]
                self._reserved -= active_reservation.amount
                self._spent += active_reservation.amount

    async def execute_guarded(
        self,
        provider: ModelProvider,
        request: LLMRequest,
    ) -> LLMResponse:
        """Run a provider call under strict pre-reservation + Fail-Closed error handling."""
        estimated_in = estimate_request_input_tokens(request)
        reservation = await self.reserve(
            model_id=request.model_id,
            estimated_input_tokens=estimated_in,
            max_output_tokens=request.max_output_tokens,
        )
        try:
            response = await provider.generate(request)
        except asyncio.CancelledError:
            await self.block("cancelled_fail_closed", active_reservation=reservation)
            raise
        except BaseException as exc:
            await self.block(f"upstream_exception:{type(exc).__name__}", active_reservation=reservation)
            raise

        if response.status != "completed":
            await self.block(f"incomplete_status:{response.status}", active_reservation=reservation)
            raise BudgetBlockedError(
                f"Model call finished with non-completed status '{response.status}'; "
                "budget permanently locked without refund."
            )

        await self.settle(reservation, response.usage)
        return response
