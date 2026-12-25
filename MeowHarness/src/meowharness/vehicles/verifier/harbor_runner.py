"""Vehicle 6B: Harbor Separate-Verifier Runner (`python -I` / `nobody` / missing-report=fail) & Multi-Stage Stop Verifier."""

from __future__ import annotations

import ast
import inspect
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

from meowcore.verifier_kit import (
    IsolatedVerifierOutcome,
    format_linter_prompt,
    run_isolated_python_verifier,
)

from meowharness.domain.models import Message, VerifierStatus
from meowharness.domain.protocols import VerifierResult
from meowharness.vehicles.verifier.mandatory_verifier import HarborIsolatedVerifier

__all__ = ["HarborIsolatedVerifier", "IsolatedVerifierOutcome", "MultiStageStopVerifier", "run_isolated_python_verifier"]


class MultiStageStopVerifier:
    """Built-in 3-stage Stop Verifier: Stage 1 Static AST/Lint -> Stage 2 Subsampled Fast Tests -> Stage 3 Optional Tool-Free /goal Judge."""

    def __init__(
        self,
        *,
        workspace_root: Path | None = None,
        fast_test_fn: Callable[[dict[str, Any]], Awaitable[tuple[bool, str]] | tuple[bool, str]] | None = None,
        goal_judge_fn: Callable[[str, Sequence[Message]], Awaitable[tuple[bool, str]] | tuple[bool, str]] | None = None,
        max_reflections: int = 3,
        require_only_when_mutated: bool = True,
    ) -> None:
        self._workspace_root = workspace_root.resolve() if workspace_root is not None else None
        self._fast_test_fn = fast_test_fn
        self._goal_judge_fn = goal_judge_fn
        self.max_reflections = max_reflections
        self.require_only_when_mutated = require_only_when_mutated
        self.attempts = 0

    def reset_for_run(self) -> None:
        self.attempts = 0

    def _run_static_syntax_check(self) -> tuple[bool, str]:
        if self._workspace_root is None or not self._workspace_root.exists():
            return True, "no_workspace_static_skip"
        for py_file in sorted(self._workspace_root.rglob("*.py")):
            if py_file.is_symlink() or ".venv" in py_file.parts or ".git" in py_file.parts:
                continue
            try:
                ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            except SyntaxError as exc:
                rel = py_file.relative_to(self._workspace_root).as_posix()
                return False, f"SyntaxError in {rel}:L{exc.lineno}: {exc.msg}"
        return True, "static_syntax_ok"

    async def verify(
        self,
        *,
        workspace_mutated: bool,
        messages: Sequence[Message],
        context: dict[str, Any],
    ) -> VerifierResult:
        if self.require_only_when_mutated and not workspace_mutated:
            return VerifierResult(
                status=VerifierStatus.ALLOW,
                passed=True,
                summary="Read-only turn; no workspace mutation to verify.",
            )
        self.attempts += 1
        # Stage 1: Fast deterministic static syntax check
        s_ok, s_msg = self._run_static_syntax_check()
        if not s_ok:
            return self._fail(stage="stage1_static", detail=s_msg, fix="Fix the Python syntax error and retry.")

        # Stage 2: Optional subsampled fast tests
        if self._fast_test_fn is not None:
            raw_t = self._fast_test_fn(dict(context))
            t_ok, t_msg = await raw_t if inspect.isawaitable(raw_t) else raw_t
            if not t_ok:
                return self._fail(stage="stage2_fast_test", detail=t_msg, fix="Fix the failing subsampled tests and re-run.")

        # Stage 3: Optional tool-free /goal judge
        if self._goal_judge_fn is not None:
            last_ans = next((m.content for m in reversed(messages) if m.role == "assistant"), "")
            raw_j = self._goal_judge_fn(last_ans, messages)
            j_ok, j_msg = await raw_j if inspect.isawaitable(raw_j) else raw_j
            if not j_ok:
                return self._fail(stage="stage3_goal_judge", detail=j_msg, fix="Address all unmet rubric goals.")

        return VerifierResult(
            status=VerifierStatus.ACHIEVED,
            passed=True,
            summary="Multi-stage Stop Verifier passed (static + tests + goal).",
            evidence={"attempts": self.attempts},
        )

    def _fail(self, *, stage: str, detail: str, fix: str) -> VerifierResult:
        if self.attempts > self.max_reflections:
            return VerifierResult(
                status=VerifierStatus.LIMIT,
                passed=False,
                summary=f"[{stage}] Reflection cap ({self.max_reflections}) exceeded: {detail}",
                evidence={"stage": stage, "attempts": self.attempts},
            )
        return VerifierResult(
            status=VerifierStatus.BLOCK,
            passed=False,
            summary=f"[{stage}] {detail}",
            feedback_prompt=format_linter_prompt(violation=f"[{stage}] {detail}", fix=fix),
            evidence={"stage": stage, "attempts": self.attempts},
        )
