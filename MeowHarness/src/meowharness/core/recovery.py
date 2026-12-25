"""Recovery helpers and reactive compaction glue for the minimal PureHarnessLoop."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from meowharness.domain.models import Message, UsageMetrics
from meowharness.vehicles.context.compaction import ContextCompactionEngine


@dataclass(slots=True)
class RecoveryState:
    """Tracks per-run recovery telemetry (reactive compactions, context rot streak)."""

    reactive_compactions: int = 0
    same_failure_streak: int = 0
    context_rot_triggered: bool = False


def add_usage(a: UsageMetrics, b: UsageMetrics) -> UsageMetrics:
    return UsageMetrics(
        input_tokens=a.input_tokens + b.input_tokens,
        output_tokens=a.output_tokens + b.output_tokens,
        reasoning_tokens=a.reasoning_tokens + b.reasoning_tokens,
        cache_read_tokens=a.cache_read_tokens + b.cache_read_tokens,
        cache_write_tokens=a.cache_write_tokens + b.cache_write_tokens,
        iterations=a.iterations + b.iterations,
    )


def reactive_emergency_compact(
    compaction: ContextCompactionEngine,
    messages: Sequence[Message],
    *,
    summary_id: str,
) -> list[Message]:
    """Single-shot emergency compaction on `prompt_too_long` / HTTP 413 preserving system & latest user turn."""
    return compaction.compact_history_sidecar(messages, summary_id=f"reactive_{summary_id}")
