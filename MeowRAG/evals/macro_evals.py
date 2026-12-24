"""Macro Evals Failure Trace Clustering & 4-Layer / P01-P12 Root-Cause Feedback Loop (Ch 16 / Stage 7)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from meowrag.evals.diagnostics import classify_failure_p01_p12
from meowrag.evals.metrics import classify_failure_root_cause, evaluate_keep_revert_ratchet


def summarize_macro_failures(failed_traces: list[dict[str, Any]]) -> dict[str, Any]:
    """Cluster failed traces into the 4 actionable engineering layers AND P01-P12 fault codes."""
    counts: Counter[str] = Counter()
    examples: dict[str, list[str]] = {}
    fault_counts: Counter[str] = Counter()
    fault_meta: dict[str, dict[str, Any]] = {}

    for trace in failed_traces:
        run_id = str(trace.get("run_id", "unknown"))
        layer = classify_failure_root_cause(trace)
        counts[layer] += 1
        examples.setdefault(layer, [])
        if len(examples[layer]) < 3:
            examples[layer].append(run_id)

        diag = classify_failure_p01_p12(trace)
        fault_counts[diag.code] += 1
        if diag.code not in fault_meta:
            fault_meta[diag.code] = {
                "code": diag.code,
                "title": diag.title,
                "severity": diag.severity,
                "engineering_layer": diag.engineering_layer,
                "minimal_structural_fix": diag.minimal_structural_fix,
                "sample_runs": [],
            }
        if len(fault_meta[diag.code]["sample_runs"]) < 3:
            fault_meta[diag.code]["sample_runs"].append(run_id)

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
    fault_matrix = [
        {
            **fault_meta[code],
            "count": cnt,
            "impact_score": round(cnt / total, 4),
        }
        for code, cnt in fault_counts.most_common()
    ]
    return {
        "total_failures": len(failed_traces),
        "ranked_root_causes": ranked,
        "fault_matrix_p01_p12": fault_matrix,
    }


__all__ = ["summarize_macro_failures", "evaluate_keep_revert_ratchet"]
