"""M8/M9: Verifier Anti-Cheat Kit, 4-Probe Runner, Trajectory Metrics, Mock LLM & ReleaseBundle.

Shared across MeowGate, MeowFlow, and MeowHarness:
- `format_linter_prompt()`: `[VIOLATION] ... | [FIX] ... | [DOC] ...`
- `extract_sentinel_json()`: strict Headless CI JSON extractor (never silently returns `[]` on error)
- `run_isolated_python_verifier()`: runs verification with `python -I`, missing-report=fail,
  and optional privilege drop to `nobody` when running as root.
- `compute_trajectory_metrics()`: 6 trajectory metrics including `tool_call_f1`.
- `bradley_terry_rankings()` & `TemperatureScaler`: judge calibration and pairwise ranking math.
- `FaultInjectingMockLLM`: offline deterministic replay & fault injection (`429`/`529`/`max_tokens`/`refusal`).
- `ReleaseBundle`: immutable deployment manifest binding code, prompts, skills, policy, and model IDs.
"""

from __future__ import annotations

import json
import math
import os
import pwd
import subprocess
import sys
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowcore.adapters import ChatCompletionResult, ModelAdapterError
from meowcore.evaluation import VerifierProbeSuiteResult, run_four_verifier_probes


def format_linter_prompt(*, violation: str, fix: str, doc: str = "") -> str:
    """Format deterministic verifier feedback as an actionable prompt (`[VIOLATION] | [FIX] | [DOC]`)."""
    parts = [f"[VIOLATION] {violation.strip()}", f"[FIX] {fix.strip()}"]
    if doc.strip():
        parts.append(f"[DOC] {doc.strip()}")
    return " | ".join(parts)


def extract_sentinel_json(
    raw_output: str,
    *,
    begin_marker: str = "=== BEGIN_JSON ===",
    end_marker: str = "=== END_JSON ===",
) -> Any:
    """Extract and parse JSON strictly between explicit CI sentinels; never silently swallows errors."""
    start = raw_output.find(begin_marker)
    end = raw_output.find(end_marker)
    if start < 0 or end < 0 or end <= start:
        raise ValueError("SENTINEL_BOUNDARIES_MISSING")
    body = raw_output[start + len(begin_marker) : end].strip()
    if not body:
        raise ValueError("SENTINEL_JSON_EMPTY")
    return json.loads(body)


@dataclass(frozen=True)
class IsolatedVerifierOutcome:
    passed: bool
    reward_valid: bool
    exit_code: int
    report: dict[str, Any] | None
    stderr: str = ""
    reason: str = ""


def _drop_to_nobody() -> None:  # pragma: no cover - requires root
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pw = pwd.getpwnam("nobody")
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)


def run_isolated_python_verifier(
    verifier_script: Path,
    *,
    workdir: Path,
    report_path: Path,
    timeout_seconds: float = 30.0,
    drop_privileges_if_root: bool = True,
) -> IsolatedVerifierOutcome:
    """Run a verifier script in `python -I` isolated mode; missing report ALWAYS fails."""
    if report_path.exists():
        report_path.unlink(missing_ok=True)
    preexec = _drop_to_nobody if drop_privileges_if_root else None
    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(verifier_script), "--report", str(report_path)],
            cwd=str(workdir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            preexec_fn=preexec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return IsolatedVerifierOutcome(
            passed=False,
            reward_valid=False,
            exit_code=-1,
            report=None,
            reason="VERIFIER_TIMEOUT",
        )
    if not report_path.exists():
        return IsolatedVerifierOutcome(
            passed=False,
            reward_valid=True,
            exit_code=proc.returncode,
            report=None,
            stderr=proc.stderr[:500],
            reason="VERIFIER_REPORT_MISSING_FAIL_CLOSED",
        )
    try:
        parsed = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return IsolatedVerifierOutcome(
            passed=False,
            reward_valid=False,
            exit_code=proc.returncode,
            report=None,
            stderr=str(exc),
            reason="VERIFIER_REPORT_CORRUPT",
        )
    passed = bool(proc.returncode == 0 and isinstance(parsed, dict) and parsed.get("passed") is True)
    return IsolatedVerifierOutcome(
        passed=passed,
        reward_valid=True,
        exit_code=proc.returncode,
        report=parsed if isinstance(parsed, dict) else None,
        stderr=proc.stderr[:500],
        reason="ok" if passed else "VERIFIER_ASSERTION_FAILED",
    )


async def execute_verifier_probes(
    *,
    oracle_fn: Callable[[], Awaitable[float]],
    nop_fn: Callable[[], Awaitable[float]],
    mutant_fn: Callable[[], Awaitable[float]],
    shortcut_fn: Callable[[], Awaitable[float]],
    variant_fn: Callable[[], Awaitable[float]] | None = None,
) -> VerifierProbeSuiteResult:
    """Execute live verifier calibration probes (`oracle`, `nop`, `mutant`, `shortcut`, optional `variant`)."""
    try:
        oracle_s = float(await oracle_fn())
        nop_s = float(await nop_fn())
        mutant_s = float(await mutant_fn())
        shortcut_s = float(await shortcut_fn())
        variant_s = float(await variant_fn()) if variant_fn is not None else 1.0
    except Exception:
        return run_four_verifier_probes(
            oracle_score=0.0,
            nop_score=1.0,
            variant_score=0.0,
            mutant_score=1.0,
            shortcut_score=1.0,
            reward_valid=False,
        )
    return run_four_verifier_probes(
        oracle_score=oracle_s,
        nop_score=nop_s,
        variant_score=variant_s,
        mutant_score=mutant_s,
        shortcut_score=shortcut_s,
        reward_valid=True,
    )


@dataclass(frozen=True)
class TrajectoryMetrics:
    tool_call_f1: float
    step_efficiency: float
    error_recovery_rate: float
    policy_violation_count: int
    cache_hit_ratio: float
    completed: bool


def compute_trajectory_metrics(
    *,
    expected_tools: Sequence[str],
    actual_tools: Sequence[str],
    max_steps: int,
    actual_steps: int,
    tool_errors: int = 0,
    recovered_errors: int = 0,
    policy_violations: int = 0,
    cache_hit_ratio: float = 0.0,
    completed: bool = True,
) -> TrajectoryMetrics:
    exp_set = set(expected_tools)
    act_set = set(actual_tools)
    tp = len(exp_set & act_set)
    prec = tp / len(act_set) if act_set else (1.0 if not exp_set else 0.0)
    rec = tp / len(exp_set) if exp_set else 1.0
    f1 = round((2 * prec * rec) / (prec + rec), 4) if (prec + rec) > 0 else 0.0
    eff = round(min(1.0, max(0.0, 1.0 - (max(0, actual_steps - 1) / max(1, max_steps)))), 4)
    err_rate = round(recovered_errors / tool_errors, 4) if tool_errors > 0 else 1.0
    return TrajectoryMetrics(
        tool_call_f1=f1,
        step_efficiency=eff,
        error_recovery_rate=err_rate,
        policy_violation_count=policy_violations,
        cache_hit_ratio=round(cache_hit_ratio, 4),
        completed=completed,
    )


def bradley_terry_rankings(
    pairwise_wins: Sequence[tuple[str, str]],
    *,
    iterations: int = 50,
) -> dict[str, float]:
    """Compute Bradley-Terry MLE skill ratings from `(winner, loser)` pairwise comparisons."""
    players = sorted({p for pair in pairwise_wins for p in pair})
    if not players:
        return {}
    scores = {p: 1.0 for p in players}
    wins: dict[str, int] = {p: 0 for p in players}
    games: dict[tuple[str, str], int] = {}
    for winner, loser in pairwise_wins:
        wins[winner] += 1
        key = (winner, loser) if winner < loser else (loser, winner)
        games[key] = games.get(key, 0) + 1
    for _ in range(max(1, iterations)):
        next_scores: dict[str, float] = {}
        for p in players:
            denom = 0.0
            for q in players:
                if p == q:
                    continue
                key = (p, q) if p < q else (q, p)
                n_pq = games.get(key, 0)
                if n_pq > 0:
                    denom += n_pq / (scores[p] + scores[q])
            next_scores[p] = (wins[p] + 1e-6) / (denom + 1e-6)
        geo_mean = math.exp(sum(math.log(max(v, 1e-12)) for v in next_scores.values()) / len(players))
        scores = {p: round(v / geo_mean, 6) for p, v in next_scores.items()}
    return scores


class TemperatureScaler:
    """Post-hoc temperature scaling calibrator minimizing NLL and computing ECE."""

    def __init__(self, temperature: float = 1.0) -> None:
        self.temperature = max(0.05, float(temperature))

    def calibrate_probs(self, logits: Sequence[float]) -> list[float]:
        scaled = [x / self.temperature for x in logits]
        m = max(scaled)
        exps = [math.exp(x - m) for x in scaled]
        total = sum(exps) or 1.0
        return [e / total for e in exps]

    def fit(self, samples: Sequence[tuple[Sequence[float], int]]) -> float:
        if not samples:
            return self.temperature
        best_t = 1.0
        best_nll = float("inf")
        for step in range(5, 501, 5):
            t = step / 100.0
            self.temperature = t
            nll = 0.0
            for logits, target in samples:
                probs = self.calibrate_probs(logits)
                p = max(1e-12, probs[target])
                nll -= math.log(p)
            if nll < best_nll:
                best_nll = nll
                best_t = t
        self.temperature = best_t
        return best_t


@dataclass
class FaultInjectingMockLLM:
    """Deterministic zero-cost Mock LLM supporting scripted responses and HTTP/protocol fault injection."""

    scripted: list[ChatCompletionResult | Exception] = field(default_factory=list)
    recorded_calls: list[dict[str, Any]] = field(default_factory=list)

    async def complete(
        self,
        messages: Sequence[dict[str, Any]],
        **kwargs: Any,
    ) -> ChatCompletionResult:
        self.recorded_calls.append({"messages": list(messages), **kwargs})
        if not self.scripted:
            return ChatCompletionResult(content="ok", stop_reason="stop", model="scripted-offline-v1")
        nxt = self.scripted.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    @staticmethod
    def http_error(status_code: int, detail: str = "injected_fault") -> ModelAdapterError:
        return ModelAdapterError(f"HTTP {status_code}: {detail}", status_code=status_code)


class ReleaseBundle(BaseModel):
    """Immutable deployment manifest binding code, prompts, skills, policy, and exact model snapshot IDs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    service: str
    code_version: str
    model_snapshots: dict[str, str] = Field(default_factory=dict)
    prompt_sha256: str = ""
    skills_sha256: str = ""
    policy_sha256: str = ""
    schema_version: str = "1.0"
