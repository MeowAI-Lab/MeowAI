"""M2: Cross-Provider Model Resilience, Circuit Breaker, Model Slot Registry & Protocol Hygiene.

Shared by MeowGate, MeowFlow, and MeowHarness:
- `ThreeStateCircuitBreaker` (CLOSED / OPEN / HALF_OPEN)
- `TimeoutPolicy` (connect / read / write / total)
- `ModelSlotRegistry` (isolates EMBEDDING from generative slots)
- `clean_options_for_fallback()` (strips provider-private headers, foreign thinking/reasoning blocks,
  and unclosed tool_use blocks before cross-provider failover)
- `validate_tool_call_pairing()` (strict 1-to-1 `tool_use_id` <-> `tool_result` check)
- `BidirectionalFallbackPolicy` (429 full-jitter backoff, consecutive 529/5xx failover, HTTP 200 REFUSAL failover)
"""

from __future__ import annotations

import random
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class CircuitOpenError(RuntimeError):
    """Raised when a circuit breaker is OPEN and rejecting calls."""


class BreakerState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ThreeStateCircuitBreaker:
    """Three-state circuit breaker protecting model or tool endpoints."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown_seconds: float = 60.0,
        clock: Any = None,
    ) -> None:
        self.failure_threshold = max(1, failure_threshold)
        self.cooldown_seconds = max(0.0, cooldown_seconds)
        self._clock = clock or time.monotonic
        self._state: BreakerState = BreakerState.CLOSED
        self._failures: int = 0
        self._opened_at: float = 0.0

    @property
    def state(self) -> BreakerState:
        if (
            self._state == BreakerState.OPEN
            and (float(self._clock()) - self._opened_at) >= self.cooldown_seconds
        ):
            self._state = BreakerState.HALF_OPEN
        return self._state

    def allow_request(self) -> bool:
        return self.state != BreakerState.OPEN

    def assert_allowed(self, target: str = "endpoint") -> None:
        if not self.allow_request():
            raise CircuitOpenError(f"CIRCUIT_OPEN:{target}")

    def record_success(self) -> None:
        self._failures = 0
        self._state = BreakerState.CLOSED

    def record_failure(self) -> BreakerState:
        self._failures += 1
        if self._state == BreakerState.HALF_OPEN or self._failures >= self.failure_threshold:
            self._state = BreakerState.OPEN
            self._opened_at = float(self._clock())
        return self._state


@dataclass(frozen=True)
class TimeoutPolicy:
    connect_seconds: float = 10.0
    read_seconds: float = 60.0
    write_seconds: float = 15.0
    total_seconds: float = 90.0


class ModelSlot(StrEnum):
    FAST = "fast"
    STANDARD = "standard"
    REASONING = "reasoning"
    VISION = "vision"
    EMBEDDING = "embedding"


@dataclass(frozen=True)
class ModelSlotBinding:
    slot: ModelSlot
    provider: str
    model_id: str
    is_embedding_only: bool = False


class ModelSlotRegistry:
    """Strict slot-to-model isolation preventing generative models from leaking into embedding slots."""

    def __init__(self) -> None:
        self._bindings: dict[ModelSlot, ModelSlotBinding] = {}

    def register(self, binding: ModelSlotBinding) -> None:
        if binding.slot == ModelSlot.EMBEDDING and not binding.is_embedding_only:
            raise ValueError(f"GENERATIVE_MODEL_FORBIDDEN_IN_EMBEDDING_SLOT:{binding.model_id}")
        if binding.slot != ModelSlot.EMBEDDING and binding.is_embedding_only:
            raise ValueError(f"EMBEDDING_MODEL_FORBIDDEN_IN_GENERATIVE_SLOT:{binding.model_id}")
        self._bindings[binding.slot] = binding

    def get(self, slot: ModelSlot) -> ModelSlotBinding:
        if slot not in self._bindings:
            raise KeyError(f"MODEL_SLOT_UNREGISTERED:{slot.value}")
        return self._bindings[slot]


_VOLATILE_FALLBACK_KEYS = frozenset(
    {
        "cache_control",
        "cache-control",
        "anthropic-beta",
        "x-session-affinity",
        "x-openai-organization",
        "thinking_signature",
        "encrypted_reasoning",
        "thought_signature",
        "prompt_cache_key",
    }
)


def clean_options_for_fallback(
    options: dict[str, Any],
    *,
    messages: Sequence[dict[str, Any]] | None = None,
    target_provider: str = "",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Strip vendor-private options, foreign reasoning blocks, and unclosed tool_use blocks before failover."""
    cleaned_opts = {k: v for k, v in options.items() if k.lower() not in _VOLATILE_FALLBACK_KEYS}
    cleaned_msgs: list[dict[str, Any]] = []
    target_low = target_provider.strip().lower()
    for raw in messages or []:
        msg = dict(raw)
        # Strip foreign reasoning blocks
        if "reasoning_blocks" in msg and isinstance(msg["reasoning_blocks"], list):
            kept_blocks = [
                b
                for b in msg["reasoning_blocks"]
                if isinstance(b, dict)
                and (not target_low or str(b.get("provider", "")).lower() == target_low)
            ]
            if kept_blocks:
                msg["reasoning_blocks"] = kept_blocks
            else:
                msg.pop("reasoning_blocks", None)
        msg.pop("thought_signature", None)
        msg.pop("thinking_signature", None)
        # Drop malformed/unclosed tool_calls on fallback
        if "tool_calls" in msg and isinstance(msg["tool_calls"], list):
            valid_tcs = [
                tc
                for tc in msg["tool_calls"]
                if isinstance(tc, dict) and not tc.get("malformed_json", False)
            ]
            if valid_tcs:
                msg["tool_calls"] = valid_tcs
            else:
                msg.pop("tool_calls", None)
        cleaned_msgs.append(msg)
    return cleaned_opts, cleaned_msgs


def validate_tool_call_pairing(messages: Sequence[dict[str, Any]]) -> tuple[bool, list[str]]:
    """Verify strict 1-to-1 pairing between assistant `tool_calls` IDs and `tool` result `tool_call_id`s."""
    pending: set[str] = set()
    errors: list[str] = []
    for idx, msg in enumerate(messages):
        role = str(msg.get("role", ""))
        if role == "assistant":
            if pending:
                errors.append(f"msg[{idx}]:unclosed_tool_calls:{sorted(pending)}")
                pending.clear()
            for tc in msg.get("tool_calls") or []:
                if isinstance(tc, dict):
                    cid = str(tc.get("id") or tc.get("call_id") or "")
                    if cid:
                        pending.add(cid)
        elif role == "tool":
            cid = str(msg.get("tool_call_id") or msg.get("call_id") or "")
            if cid in pending:
                pending.remove(cid)
            else:
                errors.append(f"msg[{idx}]:orphan_tool_result:{cid}")
        elif role == "user" and pending:
            errors.append(f"msg[{idx}]:user_interrupts_pending_tool_calls:{sorted(pending)}")
            pending.clear()
    if pending:
        errors.append(f"tail:unclosed_tool_calls:{sorted(pending)}")
    return (len(errors) == 0), errors


@dataclass(frozen=True)
class FallbackDecision:
    action: str  # "retry" | "fallback" | "abort"
    backoff_seconds: float = 0.0
    reason: str = ""


@dataclass
class BidirectionalFallbackPolicy:
    """Handles 429 jitter backoff, consecutive 529/5xx failover, and HTTP 200 `refusal` failover."""

    max_retries_429: int = 3
    failover_529_streak: int = 2
    base_backoff_seconds: float = 0.5
    max_backoff_seconds: float = 8.0
    _streak_5xx: int = field(default=0, init=False)

    def reset(self) -> None:
        self._streak_5xx = 0

    def decide_on_status(
        self,
        *,
        status_code: int | None = None,
        stop_reason: str | None = None,
        attempt: int = 0,
        rng: Any = None,
    ) -> FallbackDecision:
        if stop_reason == "refusal":
            self._streak_5xx = 0
            return FallbackDecision(action="fallback", reason="HTTP_200_REFUSAL_BIDIRECTIONAL_FALLBACK")
        if status_code == 429:
            self._streak_5xx = 0
            if attempt < self.max_retries_429:
                r = rng or random
                cap = min(self.max_backoff_seconds, self.base_backoff_seconds * (2**attempt))
                delay = float(r.uniform(0.0, cap))
                return FallbackDecision(action="retry", backoff_seconds=round(delay, 4), reason="HTTP_429_BACKOFF")
            return FallbackDecision(action="fallback", reason="HTTP_429_EXHAUSTED")
        if status_code is not None and status_code >= 500:
            self._streak_5xx += 1
            if self._streak_5xx >= self.failover_529_streak:
                return FallbackDecision(
                    action="fallback",
                    reason=f"HTTP_{status_code}_STREAK_{self._streak_5xx}_FAILOVER",
                )
            r = rng or random
            cap = min(self.max_backoff_seconds, self.base_backoff_seconds * (2**attempt))
            return FallbackDecision(
                action="retry",
                backoff_seconds=round(float(r.uniform(0.0, cap)), 4),
                reason=f"HTTP_{status_code}_RETRY",
            )
        return FallbackDecision(action="abort", reason=f"TERMINAL_STATUS:{status_code}")
