"""Vehicle 7: Exact Fraction 5-Window USD Budget, Doom-Loop, 4-Layer Resilience & 7-Tier Router."""

from __future__ import annotations

import asyncio
import copy
import json
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from fractions import Fraction
from typing import Any

from meowcore.budget import LoopDetector as _CoreLoopDetector
from meowcore.resilience import (
    ThreeStateCircuitBreaker as _CoreThreeStateCircuitBreaker,
)
from meowcore.resilience import (
    clean_options_for_fallback as _core_clean_options_for_fallback,
)
from meowcore.tool_validation import (
    has_unterminated_json_string as _core_has_unterminated_json_string,
)

from meowharness.domain.errors import (
    ApprovalRequiredError,
    BudgetExceededError,
    CircuitOpenError,
    ErrorClass,
    LoopDetectedError,
    MeowHarnessError,
    TransientInfraError,
    UnpricedModelError,
)
from meowharness.domain.models import Message, ModelResponse, StopReason, UsageMetrics
from meowharness.domain.ports import ClockPort, RngPort, SystemClock, SystemRng, sha256_hex

ONE_MILLION = Fraction(1_000_000)


@dataclass(frozen=True, slots=True)
class ModelPrice:
    input_per_m: Fraction
    output_per_m: Fraction
    cache_read_per_m: Fraction
    cache_write_per_m: Fraction
    batch_discount: Fraction = Fraction(1, 2)

    def calculate_cost(self, usage: UsageMetrics, *, is_batch: bool = False) -> Fraction:
        """Exact rational USD cost NEVER double-counting reasoning_tokens inside output_tokens."""
        if usage.reasoning_tokens > usage.output_tokens:
            raise ValueError("reasoning_tokens cannot exceed output_tokens")
        cost = (
            Fraction(usage.input_tokens) * self.input_per_m
            + Fraction(usage.cache_read_tokens) * self.cache_read_per_m
            + Fraction(usage.cache_write_tokens) * self.cache_write_per_m
            + Fraction(usage.output_tokens) * self.output_per_m
        ) / ONE_MILLION
        return cost * self.batch_discount if is_batch else cost

    def worst_case_cost(self, *, estimated_input_tokens: int, max_output_tokens: int) -> Fraction:
        return (
            Fraction(max(0, estimated_input_tokens)) * self.input_per_m
            + Fraction(max(0, max_output_tokens)) * self.output_per_m
        ) / ONE_MILLION


class ModelPricingRegistry:
    def __init__(self, prices: dict[str, ModelPrice] | None = None) -> None:
        self._prices = dict(prices or {})

    def get(self, model: str) -> ModelPrice:
        if model not in self._prices:
            raise UnpricedModelError(model)
        return self._prices[model]

    @classmethod
    def default(cls) -> ModelPricingRegistry:
        frontier = ModelPrice(Fraction(3, 1), Fraction(15, 1), Fraction(3, 10), Fraction(15, 4))
        small = ModelPrice(Fraction(1, 4), Fraction(1, 1), Fraction(1, 40), Fraction(5, 16))
        return cls(
            {
                "frontier-default": frontier,
                "plan-reasoner": frontier,
                "act-coder": frontier,
                "fallback-frontier": frontier,
                "small-default": small,
                "gpt-4o": frontier,
                "gpt-4o-mini": small,
                "gpt-4.1": frontier,
                "gpt-4.1-mini": small,
                "o1": frontier,
                "o3": frontier,
                "o3-mini": small,
                "claude-sonnet": frontier,
                "claude-haiku": small,
                "claude-3-5-sonnet": frontier,
                "claude-3-7-sonnet": frontier,
                "system1-jev": ModelPrice(Fraction(42, 1000), Fraction(0, 1), Fraction(42, 1000), Fraction(42, 1000)),
            }
        )


@dataclass(frozen=True, slots=True)
class BudgetWindowLimits:
    run_usd: Fraction | None = Fraction(2, 1)
    session_usd: Fraction | None = Fraction(10, 1)
    day_usd: Fraction | None = Fraction(50, 1)
    month_usd: Fraction | None = Fraction(500, 1)
    total_usd: Fraction | None = None


@dataclass(slots=True)
class BudgetReservation:
    reservation_id: str
    model: str
    reserved_usd: Fraction
    window_keys: dict[str, str]
    settled: bool = False
    locked_on_failure: bool = False


class PerRunBudgetController:
    """Fail-Closed 5-window Fraction USD + 4D engine limits (steps/tokens/USD/wall_seconds) + WrapUp."""

    def __init__(
        self,
        *,
        pricing: ModelPricingRegistry | None = None,
        limits: BudgetWindowLimits | None = None,
        clock: ClockPort | None = None,
        max_steps: int = 12,
        max_total_tokens: int = 200_000,
        max_wall_seconds: float = 180.0,
        shared_spent: dict[str, Fraction] | None = None,
        shared_held: dict[str, Fraction] | None = None,
        shared_lock: asyncio.Lock | None = None,
    ) -> None:
        self.pricing = pricing or ModelPricingRegistry.default()
        self.limits = limits or BudgetWindowLimits()
        self._clock = clock or SystemClock()
        self._lock = shared_lock or asyncio.Lock()
        self._started = self._clock.monotonic_seconds()
        self._spent: dict[str, Fraction] = shared_spent if shared_spent is not None else {}
        self._held: dict[str, Fraction] = shared_held if shared_held is not None else {}
        self.blocked = False
        self.block_reason = ""
        self.steps_used = 0
        self.tokens_used = 0
        self.settled_usd = Fraction(0)
        self.locked_hold_usd = Fraction(0)
        self.auxiliary_usd = Fraction(0)
        self.max_steps = max_steps
        self.max_total_tokens = max_total_tokens
        self.max_wall_seconds = max_wall_seconds

    def spawn_run_controller(self) -> PerRunBudgetController:
        """Create a per-run budget controller that shares session/day/month/total windows with parent."""
        return PerRunBudgetController(
            pricing=self.pricing,
            limits=self.limits,
            clock=self._clock,
            max_steps=self.max_steps,
            max_total_tokens=self.max_total_tokens,
            max_wall_seconds=self.max_wall_seconds,
            shared_spent=self._spent,
            shared_held=self._held,
            shared_lock=self._lock,
        )

    def _cap(self, win: str) -> Fraction | None:
        return {
            "run": self.limits.run_usd,
            "session": self.limits.session_usd,
            "day": self.limits.day_usd,
            "month": self.limits.month_usd,
            "total": self.limits.total_usd,
        }[win]

    def check_4d(self) -> None:
        if self.blocked:
            raise BudgetExceededError(f"Budget locked fail-closed: {self.block_reason}")
        if self.steps_used >= self.max_steps:
            raise BudgetExceededError("max_steps exceeded", error_code="MAX_STEPS")
        if self.tokens_used >= self.max_total_tokens:
            raise BudgetExceededError("max_total_tokens exceeded", error_code="MAX_TOKENS")
        if (self._clock.monotonic_seconds() - self._started) > self.max_wall_seconds:
            raise BudgetExceededError("max_wall_seconds exceeded", error_code="MAX_WALL")

    def is_in_wrap_up_window(self) -> bool:
        step_ratio = Fraction(self.steps_used, max(1, self.max_steps))
        on_final_step = self.max_steps >= 2 and self.steps_used >= (self.max_steps - 1)
        cap = self.limits.run_usd
        cost_ratio = ((self.settled_usd + self.locked_hold_usd) / cap) if (cap and cap > 0) else Fraction(0)
        return on_final_step or step_ratio >= Fraction(9, 10) or cost_ratio >= Fraction(9, 10)

    async def reserve(
        self,
        *,
        reservation_id: str,
        model: str,
        estimated_input_tokens: int,
        max_output_tokens: int,
        window_keys: dict[str, str],
    ) -> BudgetReservation:
        worst = self.pricing.get(model).worst_case_cost(
            estimated_input_tokens=estimated_input_tokens,
            max_output_tokens=max_output_tokens,
        )
        async with self._lock:
            self.check_4d()
            for win, key in window_keys.items():
                cap = self._cap(win)
                used = self._spent.get(key, Fraction(0)) + self._held.get(key, Fraction(0))
                if cap is not None and (used + worst) > cap:
                    raise BudgetExceededError(
                        f"Window '{win}' cap exceeded (requested hold ${float(worst):.4f})",
                        error_code=f"BUDGET_{win.upper()}_EXCEEDED",
                    )
            for key in window_keys.values():
                self._held[key] = self._held.get(key, Fraction(0)) + worst
            return BudgetReservation(reservation_id, model, worst, dict(window_keys))

    async def settle(self, res: BudgetReservation, usage: UsageMetrics, *, actual_model: str | None = None) -> Fraction:
        pricing_model = actual_model if (actual_model and actual_model in self.pricing._prices) else res.model
        actual = self.pricing.get(pricing_model).calculate_cost(usage)
        async with self._lock:
            if res.settled or res.locked_on_failure:
                return actual
            for key in res.window_keys.values():
                self._held[key] = max(Fraction(0), self._held.get(key, Fraction(0)) - res.reserved_usd)
                self._spent[key] = self._spent.get(key, Fraction(0)) + actual
            res.settled = True
            self.steps_used += 1
            self.tokens_used += usage.total_tokens
            self.settled_usd += actual
            return actual

    async def block_fail_closed(self, res: BudgetReservation, reason: str) -> None:
        """Retain worst-case hold permanently on failure/timeout (idempotent against double-lock)."""
        async with self._lock:
            if not res.settled and not res.locked_on_failure:
                res.locked_on_failure = True
                self.locked_hold_usd += res.reserved_usd
            self.blocked = True
            self.block_reason = reason


@dataclass(slots=True)
class DoomLoopDetector:
    """Identical & A-B-A-B alternating tool-loop detector backed by `meowcore.budget.LoopDetector`."""

    soft_repeat: int = 3
    hard_repeat: int = 5
    mistake_hitl: int = 6
    _last_sig: str | None = None
    _repeats: int = 0
    _err_streak: int = 0
    _core: _CoreLoopDetector = field(init=False, repr=False)
    soft_warnings: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._core = _CoreLoopDetector(
            soft_repeat=self.soft_repeat,
            hard_repeat=self.hard_repeat,
            max_error_streak=self.mistake_hitl + 100,
        )

    def observe_tool(self, *, tool_name: str, arguments: dict[str, Any], is_error: bool) -> str | None:
        sig = sha256_hex({"tool": tool_name, "arguments": arguments})
        if sig == self._last_sig:
            self._repeats += 1
        else:
            self._last_sig = sig
            self._repeats = 1
        self._err_streak = (self._err_streak + 1) if is_error else 0

        core_res = self._core.record(tool_name, arguments, failed=is_error)
        if core_res.loop_detected or self._repeats >= self.hard_repeat:
            raise LoopDetectedError(
                f"Tool '{tool_name}' loop detected ({core_res.reason or 'identical_repeat'})."
            )
        if self._err_streak >= self.mistake_hitl:
            raise ApprovalRequiredError(
                f"Consecutive tool error streak reached {self._err_streak}.",
                ticket_id=f"err_streak_{tool_name}",
                action_digest=sig,
            )
        if core_res.soft_warning is not None or self._repeats >= self.soft_repeat:
            warn = core_res.soft_warning or (
                f"Soft loop warning: '{tool_name}' repeated {self._repeats}x. Change strategy."
            )
            self.soft_warnings.append(warn)
            return warn
        return None


class ModelSlot(StrEnum):
    LLM = "llm"
    EMBEDDING = "embedding"
    RERANK = "rerank"
    STT = "stt"
    TTS = "tts"


class ModelSlotRegistry:
    def __init__(self) -> None:
        self._slots: dict[ModelSlot, tuple[str, str, bool]] = {}

    def bind(self, slot: ModelSlot, provider: str, model: str, *, is_reasoning: bool = False) -> None:
        if slot == ModelSlot.EMBEDDING and is_reasoning:
            raise ValueError(f"Reasoning model '{model}' cannot be bound to EMBEDDING slot")
        self._slots[slot] = (provider, model, is_reasoning)

    def get(self, slot: ModelSlot) -> tuple[str, str]:
        p, m, _ = self._slots[slot]
        return p, m


def has_unterminated_string(text: str) -> bool:
    return _core_has_unterminated_json_string(text)


def safe_json_repair(text: str) -> dict[str, Any]:
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.IGNORECASE | re.DOTALL)
    if has_unterminated_string(cleaned):
        raise ValueError("Refusing repair on truncated JSON with unterminated string literal")
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        fixed = re.sub(r'(?<!\\)\\(?!["\\/bfnrtu])', r"\\\\", cleaned)
        parsed = json.loads(fixed)
    if not isinstance(parsed, dict):
        raise ValueError("Expected JSON object")
    return parsed


_VENDOR_CACHE_KEYS = frozenset(
    {"cache_control", "cache_breakpoints", "cache_point_indices", "ttl_order", "prompt_cache_key", "prompt_cache_retention", "single_chunk_filler"}
)


def clean_for_cross_provider_fallback(
    *,
    messages: Sequence[Message],
    provider_options: dict[str, Any],
    target_provider: str,
) -> tuple[list[Message], dict[str, Any]]:
    """Strip incompatible cache headers & foreign encrypted reasoning blocks via `meowcore.resilience`."""
    core_opts, _ = _core_clean_options_for_fallback(copy.deepcopy(provider_options))
    opts = {k: v for k, v in core_opts.items() if k not in _VENDOR_CACHE_KEYS}
    clean_msgs = [
        m.model_copy(
            update={
                "reasoning_blocks": tuple(
                    rb for rb in m.reasoning_blocks if rb.provider == target_provider and not rb.redacted
                )
            }
        )
        if m.reasoning_blocks
        else m
        for m in messages
    ]
    return clean_msgs, opts


class SevenTierRouter:
    """7-tier router with System-1 fast path and classifier conflict gate (<0.15 -> human_review)."""

    def route(
        self,
        *,
        query: str,
        override: str | None = None,
        classifier_scores: Sequence[tuple[str, float]] | None = None,
    ) -> tuple[str, bool]:
        if override:
            return override, False
        if re.match(r"^(?:ping|status|health)\b", query.strip(), flags=re.IGNORECASE):
            return "small-default", False
        if classifier_scores:
            ranked = sorted(classifier_scores, key=lambda x: x[1], reverse=True)
            top1_lbl, top1 = ranked[0]
            top2 = ranked[1][1] if len(ranked) > 1 else 0.0
            if top1 < 0.40 or (top1 - top2) < 0.15:
                return "frontier-default", True
            if top1_lbl in ("faq", "lookup"):
                return "system1-jev", False
        return "frontier-default", False


@dataclass(slots=True)
class ToolCircuitBreaker:
    """Per-tool circuit breaker delegating state transitions to `meowcore.resilience.ThreeStateCircuitBreaker`."""

    threshold: int = 3
    cooldown_seconds: float = 300.0
    clock: ClockPort = field(default_factory=SystemClock)
    _breakers: dict[str, _CoreThreeStateCircuitBreaker] = field(default_factory=dict)
    _open_until: dict[str, float] = field(default_factory=dict)

    def _for(self, tool_name: str) -> _CoreThreeStateCircuitBreaker:
        b = self._breakers.get(tool_name)
        if b is None:
            b = _CoreThreeStateCircuitBreaker(
                failure_threshold=self.threshold,
                cooldown_seconds=self.cooldown_seconds,
                clock=self.clock.monotonic_seconds,
            )
            self._breakers[tool_name] = b
        return b

    def assert_closed(self, tool_name: str) -> None:
        if not self._for(tool_name).allow_request():
            rem = max(0.0, self._open_until.get(tool_name, 0.0) - self.clock.monotonic_seconds())
            raise CircuitOpenError(tool_name, rem)

    def record(self, tool_name: str, *, failed: bool) -> bool:
        b = self._for(tool_name)
        if not failed:
            b.record_success()
            self._open_until.pop(tool_name, None)
            return False
        st = b.record_failure()
        if st.value == "open":
            self._open_until[tool_name] = self.clock.monotonic_seconds() + self.cooldown_seconds
            return True
        return False


CONTINUATION_PROMPT = (
    "<system-reminder>Your previous response hit the max_tokens output limit. "
    "Continue strictly from where you stopped without repeating prior text.</system-reminder>"
)


class GatewayResilienceEngine:
    """4-layer nested fault recovery: transient backoff, 2x 5xx/529 & REFUSAL failover, reactive_compact, 2-stage MAX_TOKENS."""

    def __init__(
        self,
        *,
        max_retries: int = 3,
        base_delay_seconds: float = 0.0,
        fallback_provider: str = "openai",
        fallback_model: str = "fallback-frontier",
        max_continuations: int = 2,
        rng: RngPort | None = None,
    ) -> None:
        self.max_retries = max_retries
        self.base_delay_seconds = base_delay_seconds
        self.fallback_provider = fallback_provider
        self.fallback_model = fallback_model
        self.max_continuations = max(0, max_continuations)
        self._rng = rng or SystemRng()

    async def execute_with_recovery(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        provider_options: dict[str, Any],
        max_tokens: int,
        call_fn: Callable[[str, list[Message], dict[str, Any], int], Awaitable[ModelResponse]],
        on_retry_reserve: Callable[[str, int], Awaitable[None]] | None = None,
        on_prompt_too_long: Callable[[list[Message]], list[Message]] | None = None,
    ) -> ModelResponse:
        attempts = 0
        streak_5xx = 0
        used_fallback = False
        used_reactive_compact = False
        escalated_max = False
        continuations_used = 0
        accumulated_text = ""
        cur_model = model
        cur_msgs = list(messages)
        cur_opts = copy.deepcopy(provider_options)
        cur_max = max_tokens
        prior_usage: UsageMetrics | None = None

        while True:
            try:
                resp = await call_fn(cur_model, cur_msgs, cur_opts, cur_max)
            except TransientInfraError as exc:
                # 1. Single emergency reactive_compact retry on prompt_too_long / HTTP 413
                low_err = str(exc).lower()
                is_ptl = exc.status_code == 413 or "prompt_too_long" in low_err or "context_length" in low_err
                if is_ptl and not used_reactive_compact and on_prompt_too_long is not None:
                    used_reactive_compact = True
                    cur_msgs = on_prompt_too_long(cur_msgs)
                    if on_retry_reserve is not None:
                        await on_retry_reserve(cur_model, cur_max)
                    continue

                attempts += 1
                is_5xx = exc.status_code is not None and exc.status_code >= 500
                streak_5xx = (streak_5xx + 1) if is_5xx else 0
                if streak_5xx >= 2 and not used_fallback:
                    cur_msgs, cur_opts = clean_for_cross_provider_fallback(
                        messages=messages,
                        provider_options=provider_options,
                        target_provider=self.fallback_provider,
                    )
                    cur_model = self.fallback_model
                    used_fallback = True
                    if on_retry_reserve is not None:
                        await on_retry_reserve(cur_model, cur_max)
                    continue
                if attempts > self.max_retries:
                    raise
                delay = (
                    min(exc.retry_after_seconds, 32.0)
                    if exc.retry_after_seconds is not None
                    else min(self.base_delay_seconds * (2 ** (attempts - 1)), 32.0) * self._rng.random()
                )
                if delay > 0:
                    await asyncio.sleep(delay)
                continue
            except MeowHarnessError as exc:
                if exc.error_class in (ErrorClass.TERMINAL_BUSINESS, ErrorClass.FATAL_SECURITY):
                    raise
                raise

            if prior_usage is not None:
                combined_usage = UsageMetrics(
                    input_tokens=prior_usage.input_tokens + resp.usage.input_tokens,
                    output_tokens=prior_usage.output_tokens + resp.usage.output_tokens,
                    reasoning_tokens=prior_usage.reasoning_tokens + resp.usage.reasoning_tokens,
                    cache_read_tokens=prior_usage.cache_read_tokens + resp.usage.cache_read_tokens,
                    cache_write_tokens=prior_usage.cache_write_tokens + resp.usage.cache_write_tokens,
                    iterations=prior_usage.iterations + resp.usage.iterations,
                )
                resp = resp.model_copy(update={"usage": combined_usage})

            if resp.stop_reason == StopReason.REFUSAL:
                if not used_fallback and self.fallback_model:
                    cur_msgs, cur_opts = clean_for_cross_provider_fallback(
                        messages=messages,
                        provider_options=provider_options,
                        target_provider=self.fallback_provider,
                    )
                    cur_model = self.fallback_model
                    used_fallback = True
                    prior_usage = resp.usage
                    if on_retry_reserve is not None:
                        await on_retry_reserve(cur_model, cur_max)
                    continue
                return resp

            if resp.stop_reason == StopReason.MAX_TOKENS:
                # Stage 1: escalate max_tokens up to 16,384 once
                if not escalated_max and cur_max < 16_384:
                    escalated_max = True
                    prior_usage = resp.usage
                    cur_max = min(cur_max * 2, 16_384)
                    if on_retry_reserve is not None:
                        await on_retry_reserve(cur_model, cur_max)
                    continue
                # Stage 2: bounded CONTINUATION_PROMPT stitches long output when already at ceiling
                if continuations_used < self.max_continuations:
                    continuations_used += 1
                    accumulated_text += resp.message.content
                    prior_usage = resp.usage
                    cur_msgs = [
                        *cur_msgs,
                        resp.message,
                        Message(
                            message_id=f"cont_{continuations_used}",
                            role="user",
                            content=CONTINUATION_PROMPT,
                        ),
                    ]
                    if on_retry_reserve is not None:
                        await on_retry_reserve(cur_model, cur_max)
                    continue

            if accumulated_text:
                resp = resp.model_copy(
                    update={
                        "message": resp.message.model_copy(
                            update={"content": accumulated_text + resp.message.content}
                        )
                    }
                )
            return resp
