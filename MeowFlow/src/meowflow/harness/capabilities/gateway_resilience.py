"""Slot 3: Retry, Cross-Provider Failover, 7-Tier Router, 5 Model Slots, Rate Limiter & Circuit Breaker."""

from __future__ import annotations

import asyncio
import copy
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from meowcore.resilience import (
    ThreeStateCircuitBreaker as _CoreThreeStateCircuitBreaker,
)
from meowcore.resilience import (
    clean_options_for_fallback as _core_clean_options_for_fallback,
)
from meowcore.tool_validation import (
    has_unterminated_json_string as _core_has_unterminated_json_string,
)

from meowflow.domain.errors import (
    CircuitOpenError,
    ErrorClass,
    MeowFlowError,
    TransientInfraError,
)
from meowflow.domain.models import Message, ModelResponse, StopReason, ToolResult
from meowflow.domain.ports import ClockPort, RngPort, SystemClock, SystemRng
from meowflow.harness.bus import BaseCapability, ModelCallNext, ToolCallNext
from meowflow.harness.context import ModelRequest, RunContext, ToolExecutionRequest


class ModelSlot(StrEnum):
    """5 strictly isolated model slots preventing cross-role misconfiguration."""

    LLM = "llm"
    EMBEDDING = "embedding"
    RERANK = "rerank"
    STT = "stt"
    TTS = "tts"


@dataclass(frozen=True, slots=True)
class ModelSlotEntry:
    slot: ModelSlot
    provider: str
    model: str
    is_reasoning_model: bool = False


class ModelSlotRegistry:
    """Enforces 5 isolated model slots (e.g., blocks reasoning models in Embedding slot)."""

    def __init__(self) -> None:
        self._slots: dict[ModelSlot, ModelSlotEntry] = {}

    def bind(self, entry: ModelSlotEntry) -> None:
        if entry.slot == ModelSlot.EMBEDDING and entry.is_reasoning_model:
            raise ValueError(
                f"Cannot bind reasoning model '{entry.model}' into EMBEDDING slot"
            )
        self._slots[entry.slot] = entry

    def get(self, slot: ModelSlot) -> ModelSlotEntry:
        if slot not in self._slots:
            raise KeyError(f"Model slot '{slot}' is not bound")
        return self._slots[slot]


def has_unterminated_string(text: str) -> bool:
    """Detect unterminated JSON string literals via `meowcore.tool_validation`."""
    return _core_has_unterminated_json_string(text)


def safe_json_repair(text: str) -> dict[str, Any]:
    """Repair lightly malformed JSON ONLY if strings are closed; refuses truncated partial JSON."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE | re.DOTALL)
    if has_unterminated_string(cleaned):
        raise ValueError("Refusing JSON repair on truncated output with unterminated string literal")
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        # Fix common single-backslash LaTeX escapes safely before re-parsing
        fixed = re.sub(r'(?<!\\)\\(?!["\\/bfnrtu])', r"\\\\", cleaned)
        parsed = json.loads(fixed)
    if not isinstance(parsed, dict):
        raise ValueError("Expected JSON object")
    return parsed


_PROVIDER_SPECIFIC_OPT_KEYS = frozenset(
    {
        "cache_control",
        "cache_breakpoints",
        "cache_point_indices",
        "ttl_order",
        "prompt_cache_key",
        "prompt_cache_retention",
        "single_chunk_filler",
    }
)


def strip_provider_specific_state_for_fallback(
    request: ModelRequest,
    *,
    target_provider: str,
    target_model: str,
) -> ModelRequest:
    """Return a clean copy with incompatible cache headers & foreign encrypted reasoning blocks stripped."""
    core_opts, _ = _core_clean_options_for_fallback(copy.deepcopy(request.provider_options))
    cleaned_opts = {
        k: v
        for k, v in core_opts.items()
        if k not in _PROVIDER_SPECIFIC_OPT_KEYS
    }
    cleaned_messages: list[Message] = []
    for msg in request.messages:
        if msg.reasoning_blocks:
            kept = tuple(
                rb
                for rb in msg.reasoning_blocks
                if rb.provider == target_provider and not rb.redacted
            )
            cleaned_messages.append(msg.model_copy(update={"reasoning_blocks": kept}))
        else:
            cleaned_messages.append(msg)
    return ModelRequest(
        model=target_model,
        provider=target_provider,
        messages=cleaned_messages,
        tools=request.tools,
        allowed_tools=request.allowed_tools,
        tool_choice=request.tool_choice,
        max_tokens=request.max_tokens,
        temperature=request.temperature,
        provider_options=cleaned_opts,
        metadata=copy.deepcopy(request.metadata),
    )


class DegradationLevel(StrEnum):
    """4-tier graceful degradation ladder."""

    L0_FRONTIER = "L0_FRONTIER"
    L1_SMALL = "L1_SMALL"
    L2_CACHE_FAQ = "L2_CACHE_FAQ"
    L3_STATIC_HUMAN = "L3_STATIC_HUMAN"


@dataclass(slots=True)
class RouteDecision:
    tier: str
    target_provider: str
    target_model: str
    requires_human_review: bool = False
    reason: str = ""


class SevenTierModelRouter:
    """7-tier chain-of-responsibility router with classifier conflict gate (<0.15 -> human_review)."""

    def __init__(
        self,
        *,
        small_model: tuple[str, str] = ("scripted", "small-default"),
        frontier_model: tuple[str, str] = ("scripted", "frontier-default"),
        system1_model: tuple[str, str] = ("scripted", "system1-jev"),
        conflict_margin_threshold: float = 0.15,
        min_confidence_threshold: float = 0.40,
    ) -> None:
        self.small_model = small_model
        self.frontier_model = frontier_model
        self.system1_model = system1_model
        self.conflict_margin_threshold = conflict_margin_threshold
        self.min_confidence_threshold = min_confidence_threshold

    def route(
        self,
        *,
        query: str,
        override: tuple[str, str] | None = None,
        classifier_scores: Sequence[tuple[str, float]] | None = None,
        degradation_level: DegradationLevel = DegradationLevel.L0_FRONTIER,
    ) -> RouteDecision:
        if override is not None:
            return RouteDecision(
                tier="override",
                target_provider=override[0],
                target_model=override[1],
                reason="Explicit caller override",
            )
        if degradation_level == DegradationLevel.L1_SMALL:
            return RouteDecision(
                tier="degraded_small",
                target_provider=self.small_model[0],
                target_model=self.small_model[1],
                reason="Active L1_SMALL degradation policy",
            )
        if degradation_level in (DegradationLevel.L2_CACHE_FAQ, DegradationLevel.L3_STATIC_HUMAN):
            return RouteDecision(
                tier=degradation_level.value.lower(),
                target_provider="static",
                target_model="fallback_human",
                requires_human_review=degradation_level == DegradationLevel.L3_STATIC_HUMAN,
                reason=f"Active {degradation_level.value} degradation policy",
            )

        # Tier 2: Fast regex/rule shortcut ($0)
        if re.match(r"^(?:ping|health|status)\b", query.strip(), flags=re.IGNORECASE):
            return RouteDecision(
                tier="regex_rule",
                target_provider=self.small_model[0],
                target_model=self.small_model[1],
                reason="Matched deterministic fast-path rule",
            )

        # Tier 4: Discriminative classifier + conflict & low-confidence gate
        if classifier_scores:
            ranked = sorted(classifier_scores, key=lambda x: x[1], reverse=True)
            top1_label, top1_score = ranked[0]
            top2_score = ranked[1][1] if len(ranked) > 1 else 0.0
            if top1_score < self.min_confidence_threshold or (
                (top1_score - top2_score) < self.conflict_margin_threshold
            ):
                return RouteDecision(
                    tier="classifier_conflict_gate",
                    target_provider=self.frontier_model[0],
                    target_model=self.frontier_model[1],
                    requires_human_review=True,
                    reason=(
                        f"Classifier ambiguous (top1={top1_score:.2f}, margin={top1_score - top2_score:.2f}); "
                        "escalated for review"
                    ),
                )
            if top1_label in ("faq", "simple_lookup"):
                return RouteDecision(
                    tier="system1_fast",
                    target_provider=self.system1_model[0],
                    target_model=self.system1_model[1],
                    reason=f"High-confidence simple intent '{top1_label}'",
                )

        if len(query) <= 60 and not any(
            kw in query for kw in ("审批", "折扣", "ROI", "故障", "补偿", "contract", "audit")
        ):
            return RouteDecision(
                tier="small_default",
                target_provider=self.small_model[0],
                target_model=self.small_model[1],
                reason="Short non-critical prompt routed to small tier",
            )
        return RouteDecision(
            tier="frontier_default",
            target_provider=self.frontier_model[0],
            target_model=self.frontier_model[1],
            reason="Complex reasoning / high-stakes workflow routed to frontier",
        )


@dataclass(slots=True)
class DualBucketRateLimiter:
    """Dual RPM + TPM limiter pre-deducting input+max_tokens and reconciling actual usage."""

    rpm_limit: int = 60
    tpm_limit: int = 200_000
    clock: ClockPort = field(default_factory=SystemClock)
    _window_start: float | None = None
    _used_requests: int = 0
    _used_tokens: int = 0

    def _maybe_reset_window(self) -> None:
        now = self.clock.monotonic_seconds()
        if self._window_start is None or (now - self._window_start) >= 60.0:
            self._window_start = now
            self._used_requests = 0
            self._used_tokens = 0

    def reserve(self, estimated_tokens: int) -> None:
        self._maybe_reset_window()
        if self._used_requests + 1 > self.rpm_limit:
            raise TransientInfraError(
                f"RPM limit reached ({self._used_requests}/{self.rpm_limit})",
                error_code="RPM_LIMIT",
                status_code=429,
                retry_after_seconds=1.0,
            )
        if self._used_tokens + estimated_tokens > self.tpm_limit:
            raise TransientInfraError(
                f"TPM limit reached ({self._used_tokens + estimated_tokens}/{self.tpm_limit})",
                error_code="TPM_LIMIT",
                status_code=429,
                retry_after_seconds=1.0,
            )
        self._used_requests += 1
        self._used_tokens += estimated_tokens

    def reconcile(self, *, estimated_tokens: int, actual_tokens: int) -> None:
        delta = actual_tokens - estimated_tokens
        self._used_tokens = max(0, self._used_tokens + delta)


class ToolCircuitBreaker:
    """3-state per-tool circuit breaker delegating to `meowcore.resilience.ThreeStateCircuitBreaker`."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown_seconds: float = 300.0,
        clock: ClockPort | None = None,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self._clock = clock or SystemClock()
        self._breakers: dict[str, _CoreThreeStateCircuitBreaker] = {}
        self._open_until: dict[str, float] = {}

    def _for(self, tool_name: str) -> _CoreThreeStateCircuitBreaker:
        b = self._breakers.get(tool_name)
        if b is None:
            b = _CoreThreeStateCircuitBreaker(
                failure_threshold=self.failure_threshold,
                cooldown_seconds=self.cooldown_seconds,
                clock=self._clock.monotonic_seconds,
            )
            self._breakers[tool_name] = b
        return b

    def assert_closed(self, tool_name: str) -> None:
        if not self._for(tool_name).allow_request():
            remaining = max(0.0, self._open_until.get(tool_name, 0.0) - self._clock.monotonic_seconds())
            raise CircuitOpenError(tool_name, remaining)

    def record_success(self, tool_name: str) -> None:
        self._for(tool_name).record_success()
        self._open_until.pop(tool_name, None)

    def record_failure(self, tool_name: str) -> bool:
        st = self._for(tool_name).record_failure()
        if st.value == "open":
            self._open_until[tool_name] = self._clock.monotonic_seconds() + self.cooldown_seconds
            return True
        return False


@dataclass(slots=True)
class RecoveryState:
    """Tracks per-call transient retry, 529 failover streak, and max_tokens escalations."""

    attempts: int = 0
    consecutive_529: int = 0
    max_tokens_escalations: int = 0
    used_fallback: bool = False


class ResilienceAndGatewayCapability(BaseCapability):
    """Slot 5: 3-way error triage, full-jitter backoff, cross-provider failover & tool circuit breaker."""

    capability_id = "gateway_resilience"
    runs_after = ("observability", "budget_and_loop", "security_guardrails", "context_compaction")
    runs_before = ("policy_authz", "verifier_gate")

    def __init__(
        self,
        *,
        max_transient_retries: int = 3,
        base_backoff_seconds: float = 0.5,
        max_backoff_seconds: float = 32.0,
        fallback_target: tuple[str, str] | None = ("fallback", "fallback-frontier"),
        router: SevenTierModelRouter | None = None,
        rate_limiter: DualBucketRateLimiter | None = None,
        circuit_breaker: ToolCircuitBreaker | None = None,
        rng: RngPort | None = None,
    ) -> None:
        self.max_transient_retries = max_transient_retries
        self.base_backoff_seconds = base_backoff_seconds
        self.max_backoff_seconds = max_backoff_seconds
        self.fallback_target = fallback_target
        self.router = router or SevenTierModelRouter()
        self.rate_limiter = rate_limiter or DualBucketRateLimiter()
        self.circuit_breaker = circuit_breaker or ToolCircuitBreaker()
        self._rng = rng or SystemRng()
        self.degradation_level: DegradationLevel = DegradationLevel.L0_FRONTIER

    def _compute_backoff(self, attempt: int, retry_after: float | None) -> float:
        if retry_after is not None and retry_after >= 0:
            return float(min(retry_after, self.max_backoff_seconds))
        cap = float(min(self.base_backoff_seconds * (2**attempt), self.max_backoff_seconds))
        return float(cap * self._rng.random())

    async def wrap_model_call(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
        call_next: ModelCallNext,
    ) -> ModelResponse:
        recovery = RecoveryState()
        # Keep pristine snapshot so cross-provider fallback rolls back in-place mutations!
        pristine = copy.deepcopy(request)
        active_req = request

        while True:
            est_tokens = (
                max(
                    1,
                    sum(len(m.content) for m in active_req.messages) // 3,
                )
                + active_req.max_tokens
            )
            try:
                self.rate_limiter.reserve(est_tokens)
                response = await call_next(ctx, active_req)
                self.rate_limiter.reconcile(
                    estimated_tokens=est_tokens,
                    actual_tokens=response.usage.total_tokens,
                )
            except TransientInfraError as exc:
                recovery.attempts += 1
                if exc.status_code == 529:
                    recovery.consecutive_529 += 1
                else:
                    recovery.consecutive_529 = 0

                if (
                    recovery.consecutive_529 >= 2
                    and self.fallback_target is not None
                    and not recovery.used_fallback
                ):
                    target_provider, target_model = self.fallback_target
                    active_req = strip_provider_specific_state_for_fallback(
                        pristine,
                        target_provider=target_provider,
                        target_model=target_model,
                    )
                    recovery.used_fallback = True
                    ctx.emit_event(
                        "model_failover_triggered",
                        {
                            "from_model": pristine.model,
                            "to_provider": target_provider,
                            "to_model": target_model,
                            "consecutive_529": recovery.consecutive_529,
                        },
                    )
                    continue

                if recovery.attempts > self.max_transient_retries:
                    raise

                delay = self._compute_backoff(recovery.attempts - 1, exc.retry_after_seconds)
                ctx.emit_event(
                    "transient_retry_scheduled",
                    {"attempt": recovery.attempts, "delay_s": round(delay, 4), "status": exc.status_code},
                )
                if delay > 0:
                    await asyncio.sleep(delay)
                continue
            except MeowFlowError as exc:
                # Never retry terminal business, 400/401/403, or fatal security errors
                if exc.error_class in (ErrorClass.TERMINAL_BUSINESS, ErrorClass.FATAL_SECURITY):
                    raise
                raise

            # Bidirectional failover on HTTP 200 content refusal (false-positive safety classifier)
            if response.stop_reason == StopReason.REFUSAL:
                if self.fallback_target is not None and not recovery.used_fallback:
                    target_provider, target_model = self.fallback_target
                    active_req = strip_provider_specific_state_for_fallback(
                        pristine,
                        target_provider=target_provider,
                        target_model=target_model,
                    )
                    recovery.used_fallback = True
                    ctx.emit_event(
                        "refusal_failover_triggered",
                        {
                            "from_model": pristine.model,
                            "to_provider": target_provider,
                            "to_model": target_model,
                        },
                    )
                    continue
                return response

            # 2-stage max_tokens escalation (1x ceiling bump)
            if response.stop_reason == StopReason.MAX_TOKENS and recovery.max_tokens_escalations < 1:
                recovery.max_tokens_escalations += 1
                active_req.max_tokens = min(active_req.max_tokens * 2, 16_384)
                ctx.emit_event("max_tokens_escalated", {"new_max_tokens": active_req.max_tokens})
                continue

            return response

    async def on_before_model_request(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
    ) -> ModelRequest:
        if ctx.metadata.get("enable_auto_route") and request.messages:
            last_user = next(
                (m.content for m in reversed(request.messages) if m.role == "user"),
                "",
            )
            decision = self.router.route(
                query=last_user,
                degradation_level=self.degradation_level,
            )
            ctx.metadata["route_decision"] = {
                "tier": decision.tier,
                "target_provider": decision.target_provider,
                "target_model": decision.target_model,
                "reason": decision.reason,
            }
        return request

    async def wrap_tool_execute(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
        call_next: ToolCallNext,
    ) -> ToolResult:
        tool_name = tool_req.call.name
        self.circuit_breaker.assert_closed(tool_name)
        max_tool_retries = int(tool_req.metadata.get("max_transient_retries", 0))
        attempt = 0
        while True:
            try:
                result = await call_next(ctx, tool_req)
                break
            except TransientInfraError as exc:
                if attempt >= max_tool_retries:
                    self.circuit_breaker.record_failure(tool_name)
                    raise
                attempt += 1
                delay = self._compute_backoff(attempt - 1, exc.retry_after_seconds)
                if delay > 0:
                    await asyncio.sleep(delay)
        if result.is_error or not result.envelope.ok:
            tripped = self.circuit_breaker.record_failure(tool_name)
            if tripped:
                ctx.emit_event("tool_circuit_opened", {"tool_name": tool_name})
        else:
            self.circuit_breaker.record_success(tool_name)
        return result
