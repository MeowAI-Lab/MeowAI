"""Macro Evals Failure Trace Clustering & 4-Layer Root-Cause Feedback Loop (Ch 16 / Ch 17)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from meowrag.evals.metrics import classify_failure_root_cause, evaluate_keep_revert_ratchet


def summarize_macro_failures(failed_traces: list[dict[str, Any]]) -> dict[str, Any]:
    """Cluster failed traces into the 4 actionable engineering layers with impact scores."""
    counts: Counter[str] = Counter()
    examples: dict[str, list[str]] = {}
    for trace in failed_traces:
        layer = classify_failure_root_cause(trace)
        counts[layer] += 1
        examples.setdefault(layer, [])
        if len(examples[layer]) < 3:
            examples[layer].append(str(trace.get("run_id", "unknown")))

    total = max(1, len(failed_traces))
    ranked = [
        {
            "layer": layer,
            "count": cnt,
            "impact_score": round(cnt / total, 4),
            "sample_runs": examples.get(layer, []),
        }
        for layer, cnt in counts.most_common()
    ]
    return {
        "total_failures": len(failed_traces),
        "ranked_root_causes": ranked,
    }


__all__ = ["summarize_macro_failures", "evaluate_keep_revert_ratchet"]
