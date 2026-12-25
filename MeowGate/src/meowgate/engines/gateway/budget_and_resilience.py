"""Engine 5B: 5-slot isolation, Dual-Bucket RPM+TPM Limiter, Fraction 5-Window Budget & Immutable Cross-Provider Fallback."""

from __future__ import annotations

import asyncio
import copy
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any

from meowcore.adapters import validate_pinned_model_id
from meowcore.resilience import (
    BreakerState as BreakerState,
)
from meowcore.resilience import (
    ThreeStateCircuitBreaker as _CoreThreeStateCircuitBreaker,
)
from meowcore.resilience import (
    clean_options_for_fallback as _core_clean_options_for_fallback,
)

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
        validate_pinned_model_id(model_id)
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
        output_per_1m_usd=Fraction(15, 100),  # Non-zero output pricing ($0.15 / 1M)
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
    # Real production provider model price cards
    "gpt-4o-mini": ModelPriceCard(
        model_id="gpt-4o-mini",
        input_per_1m_usd=Fraction(15, 100),
        cache_read_per_1m_usd=Fraction(75, 1000),
        cache_write_per_1m_usd=Fraction(15, 100),
        output_per_1m_usd=Fraction(60, 100),
    ),
    "gpt-4o": ModelPriceCard(
        model_id="gpt-4o",
        input_per_1m_usd=Fraction(250, 100),
        cache_read_per_1m_usd=Fraction(125, 100),
        cache_write_per_1m_usd=Fraction(250, 100),
        output_per_1m_usd=Fraction(10, 1),
    ),
    "gpt-4.1-mini": ModelPriceCard(
        model_id="gpt-4.1-mini",
        input_per_1m_usd=Fraction(40, 100),
        cache_read_per_1m_usd=Fraction(10, 100),
        cache_write_per_1m_usd=Fraction(40, 100),
        output_per_1m_usd=Fraction(160, 100),
    ),
    "gpt-4.1": ModelPriceCard(
        model_id="gpt-4.1",
        input_per_1m_usd=Fraction(2, 1),
        cache_read_per_1m_usd=Fraction(50, 100),
        cache_write_per_1m_usd=Fraction(2, 1),
        output_per_1m_usd=Fraction(8, 1),
    ),
    "o3-mini": ModelPriceCard(
        model_id="o3-mini",
        input_per_1m_usd=Fraction(110, 100),
        cache_read_per_1m_usd=Fraction(55, 100),
        cache_write_per_1m_usd=Fraction(110, 100),
        output_per_1m_usd=Fraction(440, 100),
    ),
    "claude-3-5-haiku-20241022": ModelPriceCard(
        model_id="claude-3-5-haiku-20241022",
        input_per_1m_usd=Fraction(80, 100),
        cache_read_per_1m_usd=Fraction(8, 100),
        cache_write_per_1m_usd=Fraction(1, 1),
        output_per_1m_usd=Fraction(4, 1),
    ),
    "claude-sonnet-4-20250514": ModelPriceCard(
        model_id="claude-sonnet-4-20250514",
        input_per_1m_usd=Fraction(3, 1),
        cache_read_per_1m_usd=Fraction(30, 100),
        cache_write_per_1m_usd=Fraction(375, 100),
        output_per_1m_usd=Fraction(15, 1),
    ),
    "gemini-2.5-flash": ModelPriceCard(
        model_id="gemini-2.5-flash",
        input_per_1m_usd=Fraction(15, 100),
        cache_read_per_1m_usd=Fraction(375, 10000),
        cache_write_per_1m_usd=Fraction(15, 100),
        output_per_1m_usd=Fraction(60, 100),
    ),
    "gemini-2.5-pro": ModelPriceCard(
        model_id="gemini-2.5-pro",
        input_per_1m_usd=Fraction(125, 100),
        cache_read_per_1m_usd=Fraction(3125, 10000),
        cache_write_per_1m_usd=Fraction(125, 100),
        output_per_1m_usd=Fraction(10, 1),
    ),
}


@dataclass(slots=True)
class _Reservation:
    reservation_id: str
    model_id: str
    tier: ServiceTier
    amount_usd: Fraction
    tenant_id: str = "default"
    run_id: str = "default"
    batch_id: str = "default"
    created_mono: float = 0.0
    uncertain_until_mono: float | None = None
    settled: bool = False


class FiveWindowFractionBudget:
    """Exact Fraction 5-window hard budget scoped per (tenant_id, run_id) + calendar day/month with TTL holds."""

    def __init__(
        self,
        *,
        price_cards: dict[str, ModelPriceCard] | None = None,
        run_cap_usd: Fraction = Fraction(1, 1),
        batch_cap_usd: Fraction = Fraction(10, 1),
        tenant_day_cap_usd: Fraction = Fraction(50, 1),
        tenant_month_cap_usd: Fraction = Fraction(500, 1),
        global_cap_usd: Fraction = Fraction(5000, 1),
        uncertainty_hold_ttl_seconds: float = 300.0,
        clock: ClockPort | None = None,
    ) -> None:
        self._prices = dict(DEFAULT_PRICE_CARDS if price_cards is None else price_cards)
        self._caps: dict[str, Fraction] = {
            "run": run_cap_usd,
            "batch": batch_cap_usd,
            "tenant_day": tenant_day_cap_usd,
            "tenant_month": tenant_month_cap_usd,
            "global": global_cap_usd,
        }
        self._clock = clock or SystemClock()
        self._uncertainty_ttl = max(1.0, uncertainty_hold_ttl_seconds)
        self._spent_run: dict[tuple[str, str], Fraction] = {}
        self._spent_batch: dict[tuple[str, str], Fraction] = {}
        self._spent_tenant_day: dict[tuple[str, str], Fraction] = {}
        self._spent_tenant_month: dict[tuple[str, str], Fraction] = {}
        self._spent_global: Fraction = Fraction(0)
        self._pending: dict[str, _Reservation] = {}
        self._blocked_until: dict[tuple[str, str], float] = {}
        self._seq = 0

    def _day_bucket(self) -> str:
        return self._clock.now_utc().strftime("%Y-%m-%d")

    def _month_bucket(self) -> str:
        return self._clock.now_utc().strftime("%Y-%m")

    def _prune_expired(self) -> None:
        now = self._clock.monotonic_seconds()
        expired_blocks = [k for k, until in self._blocked_until.items() if now >= until]
        for k in expired_blocks:
            del self._blocked_until[k]
        expired_res = [
            rid
            for rid, r in self._pending.items()
            if r.uncertain_until_mono is not None and now >= r.uncertain_until_mono
        ]
        for rid in expired_res:
            # Expired uncertainty hold converts conservatively into settled spend so cap stays sound
            res = self._pending.pop(rid)
            self._record_spend(res.tenant_id, res.run_id, res.batch_id, res.amount_usd)

    def _record_spend(self, tenant_id: str, run_id: str, batch_id: str, amount: Fraction) -> None:
        rk = (tenant_id, run_id)
        bk = (tenant_id, batch_id)
        dk = (tenant_id, self._day_bucket())
        mk = (tenant_id, self._month_bucket())
        self._spent_run[rk] = self._spent_run.get(rk, Fraction(0)) + amount
        self._spent_batch[bk] = self._spent_batch.get(bk, Fraction(0)) + amount
        self._spent_tenant_day[dk] = self._spent_tenant_day.get(dk, Fraction(0)) + amount
        self._spent_tenant_month[mk] = self._spent_tenant_month.get(mk, Fraction(0)) + amount
        self._spent_global += amount

    def price_card(self, model_id: str) -> ModelPriceCard:
        card = self._prices.get(model_id)
        if card is None:
            raise UnpricedModelError(model_id)
        return card

    @property
    def blocked(self) -> bool:
        """Backward-compatible check: True if the default scope is currently in uncertainty hold."""
        return self.is_blocked(tenant_id="default", run_id="default")

    def is_blocked(self, *, tenant_id: str = "default", run_id: str = "default") -> bool:
        self._prune_expired()
        until = self._blocked_until.get((tenant_id, run_id))
        return until is not None and self._clock.monotonic_seconds() < until

    @property
    def reserved_usd(self) -> Fraction:
        self._prune_expired()
        return sum((r.amount_usd for r in self._pending.values()), Fraction(0))

    def _scope_reserved_usd(self, *, tenant_id: str, run_id: str | None = None, batch_id: str | None = None) -> Fraction:
        total = Fraction(0)
        for r in self._pending.values():
            if r.tenant_id != tenant_id:
                continue
            if run_id is not None and r.run_id != run_id:
                continue
            if batch_id is not None and r.batch_id != batch_id:
                continue
            total += r.amount_usd
        return total

    @property
    def settled_run_usd(self) -> Fraction:
        return self._spent_run.get(("default", "default"), Fraction(0))

    def get_settled_run_usd(self, *, tenant_id: str = "default", run_id: str = "default") -> Fraction:
        return self._spent_run.get((tenant_id, run_id), Fraction(0))

    def reserve(
        self,
        *,
        model_id: str,
        input_tokens: int,
        max_output_tokens: int,
        tier: ServiceTier = ServiceTier.STANDARD,
        tenant_id: str = "default",
        run_id: str = "default",
        batch_id: str = "default",
    ) -> str:
        self._prune_expired()
        if self.is_blocked(tenant_id=tenant_id, run_id=run_id):
            raise BudgetExceededError(
                f"Budget scope ({tenant_id}, {run_id}) temporarily held after Fail-Closed uncertainty fault.",
                window="blocked",
            )
        card = self.price_card(model_id)
        worst = card.worst_case_usd(input_tokens=input_tokens, max_output_tokens=max_output_tokens, tier=tier)
        checks = (
            ("run", self._spent_run.get((tenant_id, run_id), Fraction(0)) + self._scope_reserved_usd(tenant_id=tenant_id, run_id=run_id)),
            ("batch", self._spent_batch.get((tenant_id, batch_id), Fraction(0)) + self._scope_reserved_usd(tenant_id=tenant_id, batch_id=batch_id)),
            ("tenant_day", self._spent_tenant_day.get((tenant_id, self._day_bucket()), Fraction(0)) + self._scope_reserved_usd(tenant_id=tenant_id)),
            ("tenant_month", self._spent_tenant_month.get((tenant_id, self._month_bucket()), Fraction(0)) + self._scope_reserved_usd(tenant_id=tenant_id)),
            ("global", self._spent_global + self.reserved_usd),
        )
        for win, current in checks:
            cap = self._caps[win]
            if current + worst > cap:
                raise BudgetExceededError(
                    f"Pre-call worst-case reservation ({worst}) exceeds '{win}' cap ({cap}).",
                    window=win,
                )
        self._seq += 1
        rid = f"res_{self._seq:06d}"
        self._pending[rid] = _Reservation(
            reservation_id=rid,
            model_id=model_id,
            tier=tier,
            amount_usd=worst,
            tenant_id=tenant_id,
            run_id=run_id,
            batch_id=batch_id,
            created_mono=self._clock.monotonic_seconds(),
        )
        return rid

    def release_unused(self, reservation_id: str) -> None:
        """Release a reservation that never reached upstream dispatch (e.g. local 429)."""
        self._pending.pop(reservation_id, None)

    def settle(
        self,
        reservation_id: str,
        *,
        usage: NormalizedUsage,
        completed: bool = True,
        billed_model_id: str | None = None,
    ) -> Fraction:
        res = self._pending.get(reservation_id)
        if res is None:
            raise TerminalBusinessError(f"Unknown reservation_id '{reservation_id}'", error_code="UNKNOWN_RESERVATION")
        if not completed:
            # FAIL-CLOSED INVARIANT: Hold pending reservation with TTL on this (tenant_id, run_id) scope only!
            until = self._clock.monotonic_seconds() + self._uncertainty_ttl
            res.uncertain_until_mono = until
            self._blocked_until[(res.tenant_id, res.run_id)] = until
            return res.amount_usd
        req_card = self.price_card(res.model_id)
        actual = req_card.exact_usage_usd(usage, tier=res.tier)
        if billed_model_id and billed_model_id != res.model_id:
            # Fail closed if actual billed model is unpriced; take max(requested, billed) to never under-bill!
            billed_card = self.price_card(billed_model_id)
            billed_actual = billed_card.exact_usage_usd(usage, tier=res.tier)
            actual = max(actual, billed_actual)
        del self._pending[reservation_id]
        self._record_spend(res.tenant_id, res.run_id, res.batch_id, actual)
        return actual

    def block_on_uncertainty(self, *, tenant_id: str = "default", run_id: str = "default") -> None:
        self._blocked_until[(tenant_id, run_id)] = self._clock.monotonic_seconds() + self._uncertainty_ttl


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


class ThreeStateCircuitBreaker:
    """Per-provider/model 3-state circuit breaker delegating state machine to `meowcore.resilience`."""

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
        self._breakers: dict[str, _CoreThreeStateCircuitBreaker] = {}

    def _for(self, target: str) -> _CoreThreeStateCircuitBreaker:
        b = self._breakers.get(target)
        if b is None:
            b = _CoreThreeStateCircuitBreaker(
                failure_threshold=self.failure_threshold,
                cooldown_seconds=self.cooldown_seconds,
                clock=self._clock.monotonic_seconds,
            )
            self._breakers[target] = b
        return b

    def state(self, target: str) -> BreakerState:
        return self._for(target).state

    def assert_allowed(self, target: str) -> None:
        if self.state(target) == BreakerState.OPEN:
            raise CircuitOpenError(target)

    def record_success(self, target: str) -> None:
        self._for(target).record_success()

    def record_failure(self, target: str) -> BreakerState:
        return self._for(target).record_failure()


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
    """Strips vendor-private cache/thinking headers via `meowcore.resilience.clean_options_for_fallback`."""
    cleaned_core, _ = _core_clean_options_for_fallback(copy.deepcopy(dict(options or {})))
    for k in _PRIVATE_VENDOR_OPTION_KEYS:
        cleaned_core.pop(k, None)
    cleaned_core["sdk_max_retries"] = 0  # Anti-retry-multiplication invariant!
    return cleaned_core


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
        run_id: str = "default",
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
                # Acquire rate-limit permit BEFORE budget reservation so local 429 / cancel never leaks budget!
                try:
                    reserved_tok = await self.rate_limiter.acquire(estimated_tokens=est_in + max_tokens)
                except TransientInfraError as exc:
                    last_exc = exc
                    attempts += 1
                    if attempts > self.max_retries:
                        break
                    delay = min(exc.retry_after_seconds or 0.05, 5.0)
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue

                res_id: str | None = None
                actual_tok = 0
                dispatched = False
                need_refusal_fallback: tuple[FallbackTarget, RawModelResponse] | None = None
                try:
                    res_id = self.budget.reserve(
                        model_id=target.model,
                        input_tokens=est_in,
                        max_output_tokens=max_tokens,
                        tier=service_tier,
                        tenant_id=tenant_id,
                        run_id=run_id,
                    )
                    dispatched = True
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
                    self.budget.settle(
                        res_id,
                        usage=merged_usage,
                        completed=True,
                        billed_model_id=resp.model,
                    )
                    res_id = None
                    self.breaker.record_success(target_key)

                    # Optional Bidirectional Classifier Fallback on HTTP 200 Refusal:
                    # defer recursive invoke until AFTER finally releases rate_limiter semaphore!
                    if (
                        resp.stop_reason in (StopReason.REFUSAL, StopReason.CONTENT_FILTER)
                        and self.refusal_fallback is not None
                        and target != self.refusal_fallback
                    ):
                        need_refusal_fallback = (self.refusal_fallback, resp)
                    else:
                        final_resp = resp.model_copy(update={"usage": merged_usage})
                        self.prompt_cache.audit_turn(
                            system_prefix=system_prompt,
                            usage=merged_usage,
                            scope_key=f"{tenant_id}:{target_key}",
                        )
                        if use_l1_cache and final_resp.stop_reason == StopReason.COMPLETED:
                            self.l1_cache.set(cache_key, final_resp)
                        return final_resp
                except TimeoutError as exc:
                    if res_id is not None:
                        self.budget.settle(res_id, usage=NormalizedUsage(), completed=False)
                        res_id = None
                    self.breaker.record_failure(target_key)
                    raise TransientInfraError(
                        f"Gateway deadline ({self.timeouts.total_deadline_seconds}s) exceeded for {target_key}",
                        status_code=408,
                        error_code="GATEWAY_TIMEOUT",
                    ) from exc
                except TransientInfraError as exc:
                    if res_id is not None:
                        # Release reservation on pre-completion 429/529; track worst-case input on 502/503 mid-stream
                        if exc.status_code in (429, 529):
                            self.budget.release_unused(res_id)
                        else:
                            discarded_in += est_in
                            self.budget.settle(
                                res_id,
                                usage=NormalizedUsage(input_uncached_tokens=est_in),
                                completed=True,
                            )
                        res_id = None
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
                except ModelRefusalError:
                    # Upstream billed input tokens on refusal -> settle est_in instead of $0!
                    if res_id is not None:
                        self.budget.settle(
                            res_id,
                            usage=NormalizedUsage(input_uncached_tokens=est_in),
                            completed=True,
                        )
                        res_id = None
                    raise
                except (TerminalBusinessError, PolicyDeniedError, BudgetExceededError, UnpricedModelError):
                    if res_id is not None:
                        self.budget.release_unused(res_id)
                        res_id = None
                    raise
                except BaseException:
                    # Catch CancelledError / unexpected transport errors post-dispatch -> fail-closed hold!
                    if res_id is not None:
                        if dispatched:
                            self.budget.settle(res_id, usage=NormalizedUsage(), completed=False)
                        else:
                            self.budget.release_unused(res_id)
                        res_id = None
                    raise
                finally:
                    self.rate_limiter.release_and_reconcile(
                        reserved_tokens=reserved_tok,
                        actual_tokens=actual_tok,
                    )

                if need_refusal_fallback is not None:
                    fb, orig_resp = need_refusal_fallback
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
                        run_id=run_id,
                        prompt_version=prompt_version,
                        use_l1_cache=False,
                    )
                    return fb_res.model_copy(update={"iterations": orig_resp.iterations + fb_res.iterations})

        assert last_exc is not None
        raise last_exc
