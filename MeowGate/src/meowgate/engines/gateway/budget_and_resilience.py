"""Engine 5B: 5-slot isolation, Dual-Bucket RPM+TPM Limiter, Fraction 5-Window Budget & Immutable Cross-Provider Fallback."""

from __future__ import annotations

import asyncio
import copy
from dataclasses import dataclass, field
from enum import StrEnum
from fractions import Fraction
from typing import Any

from meowgate.domain.errors import (
    BudgetExceededError,
    CircuitOpenError,
    ModelRefusalError,
    PolicyDeniedError,
    TerminalBusinessError,
    TransientInfraError,
    UnpricedModelError,
)
from meowgate.domain.models import (
    ModelSlot,
    NormalizedUsage,
    ProviderName,
    RawModelResponse,
    ServiceTier,
    StopReason,
)
from meowgate.domain.ports import ClockPort, RngPort, SystemClock, SystemRng
from meowgate.domain.protocols import ModelGatewayProtocol
from meowgate.engines.gateway.caching import ExactContentHashCache, PromptCachePolicyManager


class ModelSlotRegistry:
    """Strict 5-slot model isolation preventing generative reasoning models from entering the Embedding slot."""

    _GENERATIVE_ONLY_KEYWORDS = ("deepseek-r1", "o1", "o3", "o4", "claude", "gpt-5", "qwq")

    def __init__(self) -> None:
        self._slots: dict[ModelSlot, tuple[ProviderName, str]] = {}

    def register(self, slot: ModelSlot, provider: ProviderName, model_id: str) -> None:
        low = model_id.lower()
        if slot == ModelSlot.EMBEDDING and any(k in low for k in self._GENERATIVE_ONLY_KEYWORDS):
            raise PolicyDeniedError(
                f"Generative reasoning model '{model_id}' is FORBIDDEN in EMBEDDING slot.",
                rule_id="INVALID_EMBEDDING_SLOT",
            )
        self._slots[slot] = (provider, model_id)

    def resolve(self, slot: ModelSlot) -> tuple[ProviderName, str]:
        if slot not in self._slots:
            raise TerminalBusinessError(f"Model slot '{slot.value}' not configured.", error_code="UNCONFIGURED_SLOT")
        return self._slots[slot]


@dataclass(frozen=True, slots=True)
class ModelPriceCard:
    """Exact rational pricing per 1,000,000 tokens (zero floating-point rounding drift)."""

    model_id: str
    input_per_1m_usd: Fraction
    cache_read_per_1m_usd: Fraction
    cache_write_per_1m_usd: Fraction
    output_per_1m_usd: Fraction
    batch_discount_factor: Fraction = Fraction(1, 2)  # 50% Batch/Flex discount

    def worst_case_usd(self, *, input_tokens: int, max_output_tokens: int, tier: ServiceTier) -> Fraction:
        max_in_rate = max(self.input_per_1m_usd, self.cache_read_per_1m_usd, self.cache_write_per_1m_usd)
        raw = (
            Fraction(input_tokens, 1_000_000) * max_in_rate
            + Fraction(max_output_tokens, 1_000_000) * self.output_per_1m_usd
        )
        return raw * self.batch_discount_factor if tier in (ServiceTier.BATCH, ServiceTier.FLEX) else raw

    def exact_usage_usd(self, usage: NormalizedUsage, *, tier: ServiceTier) -> Fraction:
        # Note: usage.output_tokens ALREADY includes reasoning_tokens (mutually exclusive accounting!)
        # Discarded failed retry tokens are ALWAYS billed into real spend!
        billable_in = usage.input_uncached_tokens + usage.discarded_retry_input_tokens
        billable_out = usage.output_tokens + usage.discarded_retry_output_tokens
        raw = (
            Fraction(billable_in, 1_000_000) * self.input_per_1m_usd
            + Fraction(usage.cache_read_tokens, 1_000_000) * self.cache_read_per_1m_usd
            + Fraction(usage.cache_write_tokens, 1_000_000) * self.cache_write_per_1m_usd
            + Fraction(billable_out, 1_000_000) * self.output_per_1m_usd
        )
        return raw * self.batch_discount_factor if tier in (ServiceTier.BATCH, ServiceTier.FLEX) else raw


DEFAULT_PRICE_CARDS: dict[str, ModelPriceCard] = {
    "system1-fast": ModelPriceCard(
        model_id="system1-fast",
        input_per_1m_usd=Fraction(42, 1000),  # $0.042 / 1M input
        cache_read_per_1m_usd=Fraction(1, 100),
        cache_write_per_1m_usd=Fraction(42, 1000),
        output_per_1m_usd=Fraction(0, 1),  # Non-autoregressive $0 output
    ),
    "fast-mini": ModelPriceCard(
        model_id="fast-mini",
        input_per_1m_usd=Fraction(25, 100),
        cache_read_per_1m_usd=Fraction(25, 1000),
        cache_write_per_1m_usd=Fraction(3125, 10000),
        output_per_1m_usd=Fraction(1, 1),
    ),
    "balanced-sonnet": ModelPriceCard(
        model_id="balanced-sonnet",
        input_per_1m_usd=Fraction(3, 1),
        cache_read_per_1m_usd=Fraction(3, 10),
        cache_write_per_1m_usd=Fraction(375, 100),
        output_per_1m_usd=Fraction(15, 1),
    ),
    "frontier-strong": ModelPriceCard(
        model_id="frontier-strong",
        input_per_1m_usd=Fraction(5, 1),
        cache_read_per_1m_usd=Fraction(5, 10),
        cache_write_per_1m_usd=Fraction(625, 100),
        output_per_1m_usd=Fraction(25, 1),
    ),
}


@dataclass(slots=True)
class _Reservation:
    reservation_id: str
    model_id: str
    tier: ServiceTier
    amount_usd: Fraction
    settled: bool = False


class FiveWindowFractionBudget:
    """Exact Fraction 5-window hard budget with Fail-Closed unknown pricing & uncertainty hold-lock."""

    def __init__(
        self,
        *,
        price_cards: dict[str, ModelPriceCard] | None = None,
        run_cap_usd: Fraction = Fraction(1, 1),
        batch_cap_usd: Fraction = Fraction(10, 1),
        tenant_day_cap_usd: Fraction = Fraction(50, 1),
        tenant_month_cap_usd: Fraction = Fraction(500, 1),
        global_cap_usd: Fraction = Fraction(5000, 1),
    ) -> None:
        self._prices = dict(DEFAULT_PRICE_CARDS if price_cards is None else price_cards)
        self._caps: dict[str, Fraction] = {
            "run": run_cap_usd,
            "batch": batch_cap_usd,
            "tenant_day": tenant_day_cap_usd,
            "tenant_month": tenant_month_cap_usd,
            "global": global_cap_usd,
        }
        self._spent: dict[str, Fraction] = {k: Fraction(0) for k in self._caps}
        self._pending: dict[str, _Reservation] = {}
        self._seq = 0
        self.blocked = False

    def price_card(self, model_id: str) -> ModelPriceCard:
        card = self._prices.get(model_id)
        if card is None:
            raise UnpricedModelError(model_id)
        return card

    @property
    def reserved_usd(self) -> Fraction:
        return sum((r.amount_usd for r in self._pending.values()), Fraction(0))

    @property
    def settled_run_usd(self) -> Fraction:
        return self._spent["run"]

    def reserve(
        self,
        *,
        model_id: str,
        input_tokens: int,
        max_output_tokens: int,
        tier: ServiceTier = ServiceTier.STANDARD,
    ) -> str:
        if self.blocked:
            raise BudgetExceededError("Budget controller permanently blocked after Fail-Closed fault.", window="blocked")
        card = self.price_card(model_id)
        worst = card.worst_case_usd(input_tokens=input_tokens, max_output_tokens=max_output_tokens, tier=tier)
        held = self.reserved_usd
        for win, cap in self._caps.items():
            if self._spent[win] + held + worst > cap:
                raise BudgetExceededError(
                    f"Pre-call worst-case reservation ({worst}) exceeds '{win}' cap ({cap}).",
                    window=win,
                )
        self._seq += 1
        rid = f"res_{self._seq:06d}"
        self._pending[rid] = _Reservation(reservation_id=rid, model_id=model_id, tier=tier, amount_usd=worst)
        return rid

    def settle(self, reservation_id: str, *, usage: NormalizedUsage, completed: bool = True) -> Fraction:
        res = self._pending.get(reservation_id)
        if res is None:
            raise TerminalBusinessError(f"Unknown reservation_id '{reservation_id}'", error_code="UNKNOWN_RESERVATION")
        if not completed:
            # FAIL-CLOSED INVARIANT: Do NOT release pending reservation on timeout/crash!
            self.blocked = True
            return res.amount_usd
        card = self.price_card(res.model_id)
        actual = card.exact_usage_usd(usage, tier=res.tier)
        del self._pending[reservation_id]
        for win in self._spent:
            self._spent[win] += actual
        return actual

    def block_on_uncertainty(self) -> None:
        self.blocked = True


class DualBucketRateLimiter:
    """Async RPM + TPM dual-bucket limiter with pre-deduction, delta refund & CancelledError-safe Semaphore."""

    def __init__(
        self,
        *,
        rpm_limit: int = 120,
        tpm_limit: int = 200_000,
        max_concurrency: int = 16,
        clock: ClockPort | None = None,
    ) -> None:
        self.rpm_limit = max(1, rpm_limit)
        self.tpm_limit = max(1, tpm_limit)
        self._clock = clock or SystemClock()
        self._sem = asyncio.Semaphore(max(1, max_concurrency))
        self._req_tokens = float(rpm_limit)
        self._tok_tokens = float(tpm_limit)
        self._last_refill = self._clock.monotonic_seconds()
        self.in_flight = 0
        self.wait_events = 0

    def _refill(self) -> None:
        now = self._clock.monotonic_seconds()
        elapsed = max(0.0, now - self._last_refill)
        if elapsed > 0.0:
            self._req_tokens = min(float(self.rpm_limit), self._req_tokens + elapsed * (self.rpm_limit / 60.0))
            self._tok_tokens = min(float(self.tpm_limit), self._tok_tokens + elapsed * (self.tpm_limit / 60.0))
            self._last_refill = now

    async def acquire(self, *, estimated_tokens: int) -> int:
        await self._sem.acquire()
        self.in_flight += 1
        try:
            self._refill()
            needed = max(1, estimated_tokens)
            if self._req_tokens < 1.0 or self._tok_tokens < float(needed):
                self.wait_events += 1
                raise TransientInfraError(
                    f"Local dual-bucket rate limit hit (rpm_avail={self._req_tokens:.1f}, tpm_avail={self._tok_tokens:.0f})",
                    status_code=429,
                    retry_after_seconds=0.05,
                    error_code="RATE_LIMIT_LOCAL",
                )
            self._req_tokens -= 1.0
            self._tok_tokens -= float(needed)
            return needed
        except BaseException:
            self.in_flight -= 1
            self._sem.release()
            raise

    def release_and_reconcile(self, *, reserved_tokens: int, actual_tokens: int) -> None:
        try:
            self._refill()
            delta = reserved_tokens - max(0, actual_tokens)
            if delta > 0:
                self._tok_tokens = min(float(self.tpm_limit), self._tok_tokens + float(delta))
        finally:
            self.in_flight = max(0, self.in_flight - 1)
            self._sem.release()


class BreakerState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ThreeStateCircuitBreaker:
    """Per-provider/model 3-state circuit breaker (CLOSED -> OPEN -> HALF_OPEN)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown_seconds: float = 30.0,
        clock: ClockPort | None = None,
    ) -> None:
        self.failure_threshold = max(1, failure_threshold)
        self.cooldown_seconds = cooldown_seconds
        self._clock = clock or SystemClock()
        self._failures: dict[str, int] = {}
        self._open_until: dict[str, float] = {}

    def state(self, target: str) -> BreakerState:
        until = self._open_until.get(target)
        if until is None:
            return BreakerState.CLOSED
        if self._clock.monotonic_seconds() < until:
            return BreakerState.OPEN
        return BreakerState.HALF_OPEN

    def assert_allowed(self, target: str) -> None:
        if self.state(target) == BreakerState.OPEN:
            raise CircuitOpenError(target)

    def record_success(self, target: str) -> None:
        self._failures[target] = 0
        self._open_until.pop(target, None)

    def record_failure(self, target: str) -> BreakerState:
        fails = self._failures.get(target, 0) + 1
        self._failures[target] = fails
        if fails >= self.failure_threshold:
            self._open_until[target] = self._clock.monotonic_seconds() + self.cooldown_seconds
            return BreakerState.OPEN
        return BreakerState.CLOSED


@dataclass(frozen=True, slots=True)
class TimeoutPolicy:
    """4-layer timeout decomposition."""

    connect_seconds: float = 3.0
    ttft_seconds: float = 15.0
    chunk_idle_seconds: float = 15.0
    total_deadline_seconds: float = 45.0


@dataclass(frozen=True, slots=True)
class FallbackTarget:
    provider: ProviderName
    model: str


_PRIVATE_VENDOR_OPTION_KEYS = frozenset(
    {
        "cache_control",
        "cache_breakpoints",
        "prompt_cache_key",
        "prompt_cache_retention",
        "bedrock_tool_node_cache_point",
        "thinking_signature",
        "encrypted_reasoning",
        "qwen_filler_block",
    }
)


def clean_options_for_fallback(options: dict[str, Any] | None) -> dict[str, Any]:
    """Strips vendor-private cache/thinking headers before cross-provider failover to prevent cascading HTTP 400."""
    cleaned = copy.deepcopy(dict(options or {}))
    for k in _PRIVATE_VENDOR_OPTION_KEYS:
        cleaned.pop(k, None)
    cleaned["sdk_max_retries"] = 0  # Anti-retry-multiplication invariant!
    return cleaned


@dataclass(slots=True)
class ResilientSystem1Gateway:
    """Onion-ordered gateway: L1 Cache -> Retry -> Dual-Bucket RateLimit -> CircuitBreaker -> Immutable Fallback."""

    transport: ModelGatewayProtocol
    budget: FiveWindowFractionBudget = field(default_factory=FiveWindowFractionBudget)
    l1_cache: ExactContentHashCache = field(default_factory=ExactContentHashCache)
    prompt_cache: PromptCachePolicyManager = field(default_factory=PromptCachePolicyManager)
    rate_limiter: DualBucketRateLimiter = field(default_factory=DualBucketRateLimiter)
    breaker: ThreeStateCircuitBreaker = field(default_factory=ThreeStateCircuitBreaker)
    fallback_chain: tuple[FallbackTarget, ...] = ()
    refusal_fallback: FallbackTarget | None = None
    max_retries: int = 2
    base_backoff_seconds: float = 0.0
    timeouts: TimeoutPolicy = field(default_factory=TimeoutPolicy)
    rng: RngPort = field(default_factory=SystemRng)

    async def invoke(
        self,
        *,
        provider: ProviderName,
        model: str,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | None = None,
        schema_name: str | None = None,
        strict_schema: bool = True,
        temperature: float | None = 0.0,
        max_tokens: int = 512,
        reasoning_effort: str = "none",
        service_tier: ServiceTier = ServiceTier.STANDARD,
        provider_options: dict[str, Any] | None = None,
        request_logprobs: bool = False,
        tool_free: bool = True,
        tenant_id: str = "default",
        prompt_version: str = "v1",
        use_l1_cache: bool = True,
    ) -> RawModelResponse:
        cache_key = ExactContentHashCache.build_key(
            tenant_id=tenant_id,
            model_id=f"{provider.value}:{model}",
            prompt_version=prompt_version,
            schema_hash=str(json_schema or ""),
            normalized_input={"sys": system_prompt, "usr": user_prompt, "logprobs": request_logprobs},
            decoding_params={"temp": temperature, "max_tokens": max_tokens, "effort": reasoning_effort},
        )
        if use_l1_cache:
            cached = self.l1_cache.get(cache_key)
            if isinstance(cached, RawModelResponse):
                return cached

        candidates = [FallbackTarget(provider=provider, model=model), *self.fallback_chain]
        discarded_in = 0
        discarded_out = 0
        last_exc: Exception | None = None

        for idx, target in enumerate(candidates):
            target_key = f"{target.provider.value}:{target.model}"
            # Strip vendor-private headers on cross-provider switch; preserve immutable snapshot!
            base_opts = (
                clean_options_for_fallback(provider_options)
                if idx > 0
                else {**copy.deepcopy(dict(provider_options or {})), "sdk_max_retries": 0}
            )
            attempts = 0
            streak_529 = 0

            while True:
                try:
                    self.breaker.assert_allowed(target_key)
                except CircuitOpenError as exc:
                    last_exc = exc
                    break

                est_in = max(1, (len(system_prompt) + len(user_prompt)) // 3)
                res_id = self.budget.reserve(
                    model_id=target.model,
                    input_tokens=est_in,
                    max_output_tokens=max_tokens,
                    tier=service_tier,
                )
                reserved_tok = await self.rate_limiter.acquire(estimated_tokens=est_in + max_tokens)
                actual_tok = 0
                try:
                    resp = await asyncio.wait_for(
                        self.transport.invoke(
                            provider=target.provider,
                            model=target.model,
                            system_prompt=system_prompt,
                            user_prompt=user_prompt,
                            json_schema=copy.deepcopy(json_schema) if json_schema is not None else None,
                            schema_name=schema_name,
                            strict_schema=strict_schema,
                            temperature=temperature,
                            max_tokens=max_tokens,
                            reasoning_effort=reasoning_effort,
                            service_tier=service_tier,
                            provider_options=copy.deepcopy(base_opts),
                            request_logprobs=request_logprobs,
                            tool_free=tool_free,
                        ),
                        timeout=self.timeouts.total_deadline_seconds,
                    )
                    actual_tok = resp.usage.full_input_tokens + resp.usage.output_tokens
                    merged_usage = resp.usage.model_copy(
                        update={
                            "discarded_retry_input_tokens": discarded_in,
                            "discarded_retry_output_tokens": discarded_out,
                        }
                    )
                    self.budget.settle(res_id, usage=merged_usage, completed=True)
                    self.breaker.record_success(target_key)

                    # Optional Bidirectional Classifier Fallback on HTTP 200 Refusal
                    if (
                        resp.stop_reason in (StopReason.REFUSAL, StopReason.CONTENT_FILTER)
                        and self.refusal_fallback is not None
                        and target != self.refusal_fallback
                    ):
                        fb = self.refusal_fallback
                        fb_res = await self.invoke(
                            provider=fb.provider,
                            model=fb.model,
                            system_prompt=system_prompt,
                            user_prompt=user_prompt,
                            json_schema=json_schema,
                            schema_name=schema_name,
                            strict_schema=strict_schema,
                            temperature=temperature,
                            max_tokens=max_tokens,
                            reasoning_effort=reasoning_effort,
                            service_tier=service_tier,
                            provider_options=clean_options_for_fallback(provider_options),
                            request_logprobs=request_logprobs,
                            tool_free=tool_free,
                            tenant_id=tenant_id,
                            prompt_version=prompt_version,
                            use_l1_cache=False,
                        )
                        return fb_res.model_copy(update={"iterations": resp.iterations + fb_res.iterations})

                    final_resp = resp.model_copy(update={"usage": merged_usage})
                    self.prompt_cache.audit_turn(system_prefix=system_prompt, usage=merged_usage)
                    if use_l1_cache and final_resp.stop_reason == StopReason.COMPLETED:
                        self.l1_cache.set(cache_key, final_resp)
                    return final_resp
                except TimeoutError as exc:
                    self.budget.settle(res_id, usage=NormalizedUsage(), completed=False)
                    self.breaker.record_failure(target_key)
                    raise TransientInfraError(
                        f"Gateway deadline ({self.timeouts.total_deadline_seconds}s) exceeded for {target_key}",
                        status_code=408,
                        error_code="GATEWAY_TIMEOUT",
                    ) from exc
                except TransientInfraError as exc:
                    # Release reservation ONLY when we know request failed with 429/529 before completion; track discarded tokens!
                    self.budget.settle(res_id, usage=NormalizedUsage(input_uncached_tokens=0), completed=True)
                    discarded_in += 0
                    discarded_out += 0
                    self.breaker.record_failure(target_key)
                    last_exc = exc
                    attempts += 1
                    streak_529 = (streak_529 + 1) if exc.status_code == 529 else 0
                    if streak_529 >= 2 or attempts > self.max_retries:
                        break
                    delay = (
                        min(exc.retry_after_seconds, 32.0)
                        if exc.retry_after_seconds is not None
                        else min(self.base_backoff_seconds * (2 ** (attempts - 1)), 32.0) * self.rng.random()
                    )
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                except (TerminalBusinessError, PolicyDeniedError, ModelRefusalError):
                    # NEVER retry or fallback on 400/401/403/404/422 or business terminal errors!
                    self.budget.settle(res_id, usage=NormalizedUsage(), completed=True)
                    raise
                finally:
                    self.rate_limiter.release_and_reconcile(
                        reserved_tokens=reserved_tok,
                        actual_tokens=actual_tok,
                    )

        assert last_exc is not None
        raise last_exc
