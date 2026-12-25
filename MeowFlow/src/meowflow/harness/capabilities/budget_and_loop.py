"""Slot 2: Exact Fraction 5-Window USD Hard Budget Controller & Doom-Loop Circuit Breaker."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any

from meowcore.adapters import validate_pinned_model_id
from meowcore.budget import LoopDetector as _CoreLoopDetector

from meowflow.domain.errors import (
    ApprovalRequiredError,
    BudgetExceededError,
    LoopDetectedError,
    UnpricedModelError,
)
from meowflow.domain.models import ModelResponse, StopReason, ToolResult, UsageMetrics
from meowflow.domain.ports import ClockPort, SystemClock, sha256_hex
from meowflow.harness.bus import BaseCapability, ModelCallNext
from meowflow.harness.context import ModelRequest, RunContext, ToolExecutionRequest

ONE_MILLION = Fraction(1_000_000)


@dataclass(frozen=True, slots=True)
class ModelPrice:
    """Exact rational (Fraction) USD per-1M token pricing."""

    input_per_m: Fraction
    output_per_m: Fraction
    cache_read_per_m: Fraction
    cache_write_per_m: Fraction
    batch_discount: Fraction = Fraction(1, 2)

    def calculate_cost(self, usage: UsageMetrics, *, is_batch: bool = False) -> Fraction:
        """Exact cost calculation NEVER double-counting reasoning_tokens inside output_tokens."""
        if usage.reasoning_tokens > usage.output_tokens:
            raise ValueError("reasoning_tokens cannot exceed output_tokens")
        cost = (
            Fraction(usage.input_tokens) * self.input_per_m
            + Fraction(usage.cache_read_tokens) * self.cache_read_per_m
            + Fraction(usage.cache_write_tokens) * self.cache_write_per_m
            + Fraction(usage.output_tokens) * self.output_per_m
        ) / ONE_MILLION
        if is_batch:
            cost *= self.batch_discount
        return cost

    def worst_case_cost(
        self,
        *,
        estimated_input_tokens: int,
        max_output_tokens: int,
        is_batch: bool = False,
    ) -> Fraction:
        cost = (
            Fraction(max(0, estimated_input_tokens)) * self.input_per_m
            + Fraction(max(0, max_output_tokens)) * self.output_per_m
        ) / ONE_MILLION
        if is_batch:
            cost *= self.batch_discount
        return cost


class ModelPricingRegistry:
    """Fail-closed pricing table raising UnpricedModelError for unregistered models."""

    def __init__(self, prices: dict[str, ModelPrice] | None = None) -> None:
        self._prices: dict[str, ModelPrice] = dict(prices or {})

    def register(self, model: str, price: ModelPrice) -> None:
        validate_pinned_model_id(model)
        self._prices[model] = price

    def get(self, model: str) -> ModelPrice:
        price = self._prices.get(model)
        if price is None:
            raise UnpricedModelError(model)
        return price

    @classmethod
    def default(cls) -> ModelPricingRegistry:
        frontier = ModelPrice(
            input_per_m=Fraction(3, 1),
            output_per_m=Fraction(15, 1),
            cache_read_per_m=Fraction(3, 10),
            cache_write_per_m=Fraction(15, 4),
        )
        small = ModelPrice(
            input_per_m=Fraction(1, 4),
            output_per_m=Fraction(1, 1),
            cache_read_per_m=Fraction(1, 40),
            cache_write_per_m=Fraction(5, 16),
        )
        return cls(
            {
                "frontier-default": frontier,
                "mock-frontier": frontier,
                "fallback-frontier": frontier,
                "small-default": small,
                "mock-small": small,
                "system1-jev": ModelPrice(
                    input_per_m=Fraction(42, 1000),
                    output_per_m=Fraction(0, 1),
                    cache_read_per_m=Fraction(42, 1000),
                    cache_write_per_m=Fraction(42, 1000),
                ),
            }
        )


@dataclass(frozen=True, slots=True)
class BudgetWindowLimits:
    """5-window exact USD caps (None = unlimited for that window)."""

    run_usd: Fraction | None = Fraction(1, 1)
    session_usd: Fraction | None = Fraction(5, 1)
    day_usd: Fraction | None = Fraction(50, 1)
    month_usd: Fraction | None = Fraction(500, 1)
    total_usd: Fraction | None = None


@dataclass(slots=True)
class PendingReservation:
    reservation_id: str
    model: str
    reserved_usd: Fraction
    window_keys: dict[str, str]
    settled: bool = False
    locked_on_failure: bool = False


class FiveWindowBudgetStore:
    """Atomic 5-window USD ledger (run/session/day/month/total) + auxiliary LLM cost ledger."""

    def __init__(self, limits: BudgetWindowLimits | None = None) -> None:
        self.limits = limits or BudgetWindowLimits()
        self._lock = asyncio.Lock()
        self._spent: dict[str, Fraction] = {}
        self._held: dict[str, Fraction] = {}
        self._reservations: dict[str, PendingReservation] = {}
        self.auxiliary_spent_usd: Fraction = Fraction(0)

    def _window_cap(self, window: str) -> Fraction | None:
        caps: dict[str, Fraction | None] = {
            "run": self.limits.run_usd,
            "session": self.limits.session_usd,
            "day": self.limits.day_usd,
            "month": self.limits.month_usd,
            "total": self.limits.total_usd,
        }
        return caps[window]

    def total_committed_plus_held(self, scoped_key: str) -> Fraction:
        return self._spent.get(scoped_key, Fraction(0)) + self._held.get(scoped_key, Fraction(0))

    async def reserve(
        self,
        *,
        reservation_id: str,
        model: str,
        amount_usd: Fraction,
        window_keys: dict[str, str],
    ) -> PendingReservation:
        async with self._lock:
            for window_name, scoped_key in window_keys.items():
                cap = self._window_cap(window_name)
                if cap is not None and (self.total_committed_plus_held(scoped_key) + amount_usd) > cap:
                    raise BudgetExceededError(
                        f"Budget window '{window_name}' ({scoped_key}) would exceed cap "
                        f"${float(cap):.4f} USD (requested hold ${float(amount_usd):.4f})",
                        error_code=f"BUDGET_{window_name.upper()}_EXCEEDED",
                    )
            for scoped_key in window_keys.values():
                self._held[scoped_key] = self._held.get(scoped_key, Fraction(0)) + amount_usd
            res = PendingReservation(
                reservation_id=reservation_id,
                model=model,
                reserved_usd=amount_usd,
                window_keys=dict(window_keys),
            )
            self._reservations[reservation_id] = res
            return res

    async def settle(self, *, reservation_id: str, actual_usd: Fraction) -> Fraction:
        async with self._lock:
            res = self._reservations[reservation_id]
            if res.settled or res.locked_on_failure:
                return actual_usd
            for scoped_key in res.window_keys.values():
                self._held[scoped_key] = max(
                    Fraction(0),
                    self._held.get(scoped_key, Fraction(0)) - res.reserved_usd,
                )
                self._spent[scoped_key] = self._spent.get(scoped_key, Fraction(0)) + actual_usd
            res.settled = True
            return actual_usd

    async def lock_hold_fail_closed(self, *, reservation_id: str) -> Fraction:
        """Retain the pending worst-case hold permanently on timeout/error/incomplete response."""
        async with self._lock:
            res = self._reservations.get(reservation_id)
            if res is None or res.settled:
                return Fraction(0)
            res.locked_on_failure = True
            return res.reserved_usd

    async def record_auxiliary_cost(self, amount_usd: Fraction) -> None:
        async with self._lock:
            self.auxiliary_spent_usd += amount_usd

    def spent_usd(self, scoped_key: str) -> Fraction:
        return self._spent.get(scoped_key, Fraction(0))

    def held_usd(self, scoped_key: str) -> Fraction:
        return self._held.get(scoped_key, Fraction(0))


class PerRunBudgetController:
    """Fail-closed exact USD + 4D engine budget controller (steps / tokens / USD / wall seconds)."""

    def __init__(
        self,
        *,
        pricing: ModelPricingRegistry | None = None,
        store: FiveWindowBudgetStore | None = None,
        clock: ClockPort | None = None,
        max_steps: int = 5,
        max_total_tokens: int = 120_000,
        max_cost_usd: Fraction = Fraction(1, 1),
        max_wall_seconds: float = 120.0,
        wrap_up_ratio: Fraction = Fraction(9, 10),
    ) -> None:
        self.pricing = pricing or ModelPricingRegistry.default()
        self.store = store or FiveWindowBudgetStore(BudgetWindowLimits(run_usd=max_cost_usd))
        self._clock = clock or SystemClock()
        self.max_steps = max_steps
        self.max_total_tokens = max_total_tokens
        self.max_cost_usd = max_cost_usd
        self.max_wall_seconds = max_wall_seconds
        self.wrap_up_ratio = wrap_up_ratio
        self._started_at: float = self._clock.monotonic_seconds()
        self.blocked: bool = False
        self.block_reason: str = ""
        self.steps_used: int = 0
        self.tokens_used: int = 0
        self.settled_usd: Fraction = Fraction(0)
        self.locked_hold_usd: Fraction = Fraction(0)

    def _window_keys(self, ctx: RunContext[Any]) -> dict[str, str]:
        today = ctx.env.clock.now_utc().strftime("%Y-%m-%d")
        month = ctx.env.clock.now_utc().strftime("%Y-%m")
        tenant = ctx.principal.tenant_id
        return {
            "run": f"run:{ctx.run_id}",
            "session": f"session:{ctx.thread_id}",
            "day": f"day:{tenant}:{today}",
            "month": f"month:{tenant}:{month}",
            "total": f"total:{tenant}",
        }

    def check_4d_limits(self) -> None:
        if self.blocked:
            raise BudgetExceededError(f"Budget controller locked fail-closed: {self.block_reason}")
        if self.steps_used >= self.max_steps:
            raise BudgetExceededError(
                f"Step budget exhausted ({self.steps_used}/{self.max_steps})",
                error_code="MAX_STEPS_EXCEEDED",
            )
        if self.tokens_used >= self.max_total_tokens:
            raise BudgetExceededError(
                f"Total token budget exhausted ({self.tokens_used}/{self.max_total_tokens})",
                error_code="MAX_TOKENS_EXCEEDED",
            )
        elapsed = self._clock.monotonic_seconds() - self._started_at
        if elapsed > self.max_wall_seconds:
            raise BudgetExceededError(
                f"Wall-clock budget exceeded ({elapsed:.2f}s > {self.max_wall_seconds:.2f}s)",
                error_code="MAX_WALL_SECONDS_EXCEEDED",
            )
        if (self.settled_usd + self.locked_hold_usd) >= self.max_cost_usd:
            raise BudgetExceededError(
                f"Run USD budget exhausted (${float(self.settled_usd + self.locked_hold_usd):.4f} >= ${float(self.max_cost_usd):.4f})",
                error_code="MAX_COST_USD_EXCEEDED",
            )

    def is_in_wrap_up_window(self) -> bool:
        cost_ratio = (
            (self.settled_usd + self.locked_hold_usd) / self.max_cost_usd
            if self.max_cost_usd > 0
            else Fraction(1)
        )
        step_ratio = Fraction(self.steps_used, max(1, self.max_steps))
        return cost_ratio >= self.wrap_up_ratio or step_ratio >= self.wrap_up_ratio

    async def pre_call_reserve(
        self,
        *,
        ctx: RunContext[Any],
        model: str,
        estimated_input_tokens: int,
        max_output_tokens: int,
        is_batch: bool = False,
    ) -> PendingReservation:
        self.check_4d_limits()
        price = self.pricing.get(model)
        worst = price.worst_case_cost(
            estimated_input_tokens=estimated_input_tokens,
            max_output_tokens=max_output_tokens,
            is_batch=is_batch,
        )
        res_id = ctx.env.id_gen.next_id("res")
        return await self.store.reserve(
            reservation_id=res_id,
            model=model,
            amount_usd=worst,
            window_keys=self._window_keys(ctx),
        )

    async def post_call_settle(
        self,
        *,
        reservation: PendingReservation,
        usage: UsageMetrics,
        is_batch: bool = False,
        billed_model: str | None = None,
    ) -> Fraction:
        req_price = self.pricing.get(reservation.model)
        actual = req_price.calculate_cost(usage, is_batch=is_batch)
        if billed_model and billed_model != reservation.model:
            billed_price = self.pricing.get(billed_model)
            actual = max(actual, billed_price.calculate_cost(usage, is_batch=is_batch))
        await self.store.settle(reservation_id=reservation.reservation_id, actual_usd=actual)
        self.steps_used += 1
        self.tokens_used += usage.total_tokens
        self.settled_usd += actual
        return actual

    async def block_fail_closed(self, *, reservation: PendingReservation, reason: str) -> None:
        """Lock budget controller and RETAIN pending worst-case hold on failure/timeout."""
        held = await self.store.lock_hold_fail_closed(reservation_id=reservation.reservation_id)
        self.locked_hold_usd += held
        self.blocked = True
        self.block_reason = reason


@dataclass(slots=True)
class DoomLoopDetector:
    """Detects identical & A-B-A-B alternating tool loops (via `meowcore.budget`), mistake streaks & stalls."""

    soft_repeat_threshold: int = 3
    hard_repeat_threshold: int = 5
    mistake_hitl_threshold: int = 6
    _last_signature: str | None = None
    _repeat_count: int = 0
    _consecutive_errors: int = 0
    _stalled_text_turns: int = 0
    _core: _CoreLoopDetector = field(init=False, repr=False)
    soft_warnings: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._core = _CoreLoopDetector(
            soft_repeat=self.soft_repeat_threshold,
            hard_repeat=self.hard_repeat_threshold,
            max_error_streak=self.mistake_hitl_threshold + 100,
        )

    def observe_tool_call(self, *, tool_name: str, arguments: dict[str, Any], is_error: bool) -> str | None:
        signature = sha256_hex({"tool": tool_name, "arguments": arguments})
        if signature == self._last_signature:
            self._repeat_count += 1
        else:
            self._last_signature = signature
            self._repeat_count = 1

        if is_error:
            self._consecutive_errors += 1
        else:
            self._consecutive_errors = 0

        core_outcome = self._core.record(tool_name, arguments, failed=is_error)
        if core_outcome.loop_detected or self._repeat_count >= self.hard_repeat_threshold:
            raise LoopDetectedError(
                f"Doom-loop breaker tripped ({core_outcome.reason or 'identical_repeat'}): "
                f"tool '{tool_name}' repeated without progress."
            )
        if self._consecutive_errors >= self.mistake_hitl_threshold:
            raise ApprovalRequiredError(
                f"Tool error streak reached {self._consecutive_errors}; human intervention required.",
                ticket_id=f"mistake_streak_{tool_name}",
                action_digest=signature,
            )
        if core_outcome.soft_warning is not None or self._repeat_count >= self.soft_repeat_threshold:
            warning = core_outcome.soft_warning or (
                f"Warning: tool '{tool_name}' repeated {self._repeat_count} times with identical "
                "arguments. Change strategy or summarize findings."
            )
            self.soft_warnings.append(warning)
            return warning
        return None

    def observe_model_turn(self, *, has_tools: bool, text: str) -> bool:
        """Flag intent_without_action when model emits empty or promise-only text repeatedly."""
        if has_tools:
            self._stalled_text_turns = 0
            return False
        lowered = text.strip().lower()
        if not lowered or any(
            marker in lowered for marker in ("i will next", "next i'll", "接下来我将")
        ):
            self._stalled_text_turns += 1
            return self._stalled_text_turns >= 2
        self._stalled_text_turns = 0
        return False


class ExactBudgetAndLoopGuardCapability(BaseCapability):
    """Slot 2: Pre-call Fraction reservation, Fail-Closed hold lock, WrapUp & Doom-Loop Guard."""

    capability_id = "budget_and_loop"
    runs_after = ("observability",)
    runs_before = (
        "security_guardrails",
        "context_compaction",
        "gateway_resilience",
        "policy_authz",
        "verifier_gate",
    )

    def __init__(
        self,
        *,
        controller: PerRunBudgetController | None = None,
        loop_detector: DoomLoopDetector | None = None,
    ) -> None:
        self.controller = controller or PerRunBudgetController()
        self.loop_detector = loop_detector or DoomLoopDetector()

    async def on_before_model_request(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
    ) -> ModelRequest:
        self.controller.check_4d_limits()
        if ctx.options.wrap_up_on_limit and self.controller.is_in_wrap_up_window():
            request.tool_choice = "none"
            ctx.emit_event("budget_wrap_up_activated", {"steps_used": self.controller.steps_used})
        return request

    async def wrap_model_call(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
        call_next: ModelCallNext,
    ) -> ModelResponse:
        # Include tool schemas and CJK-safe char divisor in worst-case input estimation
        tools_chars = sum(len(t.name) + len(t.description) + len(str(t.input_schema)) for t in request.tools)
        total_chars = tools_chars + sum(len(m.content) for m in request.messages)
        est_input = max(1, total_chars // 2)
        reservation = await self.controller.pre_call_reserve(
            ctx=ctx,
            model=request.model,
            estimated_input_tokens=est_input,
            max_output_tokens=request.max_tokens,
            is_batch=bool(request.metadata.get("is_batch", False)),
        )
        try:
            response = await call_next(ctx, request)
            if response.stop_reason in (StopReason.ABORTED, StopReason.BUDGET_EXCEEDED):
                await self.controller.block_fail_closed(
                    reservation=reservation,
                    reason=f"Incomplete response stop_reason={response.stop_reason}",
                )
                return response

            actual = await self.controller.post_call_settle(
                reservation=reservation,
                usage=response.usage,
                is_batch=bool(request.metadata.get("is_batch", False)),
                billed_model=response.model or request.model,
            )
            ctx.metadata["last_model_cost_usd"] = str(actual)
        except BaseException as exc:
            await self.controller.block_fail_closed(
                reservation=reservation,
                reason=f"Provider call failed ({type(exc).__name__}): {exc}",
            )
            raise

        ctx.emit_event(
            "budget_settled",
            {
                "model": response.model or request.model,
                "actual_usd": str(actual),
                "total_settled_usd": str(self.controller.settled_usd),
            },
        )
        return response

    async def on_after_tool_result(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
        result: ToolResult,
    ) -> ToolResult:
        warning = self.loop_detector.observe_tool_call(
            tool_name=tool_req.call.name,
            arguments=tool_req.call.arguments,
            is_error=result.is_error or not result.envelope.ok,
        )
        if warning is not None:
            ctx.emit_event("doom_loop_soft_warning", {"warning": warning})
        return result
