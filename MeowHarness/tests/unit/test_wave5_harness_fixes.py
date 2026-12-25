"""Wave 5 refactor verification tests for MeowHarness."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest
from meowcore.verifier_kit import extract_sentinel_json

from meowharness.cli import main as cli_main
from meowharness.domain.models import (
    Message,
    ModelResponse,
    PermissionMode,
    PermissionTier,
    StopReason,
    UsageMetrics,
)
from meowharness.domain.protocols import ToolSpec
from meowharness.vehicles.governance.hooks_and_plan import PlanModeController
from meowharness.vehicles.resilience.budget_and_gateway import GatewayResilienceEngine
from meowharness.vehicles.subagents.team_and_worktree import WorktreeManager
from meowharness.vehicles.verifier.mandatory_verifier import HarborIsolatedVerifier


def test_cli_headless_sentinel_and_config_dir(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["run", "-p", "ping", "--config-dir", str(tmp_path / "cfg"), "--json-sentinel"])
    out = capsys.readouterr().out
    assert rc == 0
    parsed = extract_sentinel_json(out)
    assert parsed["status"] == "completed"


@pytest.mark.asyncio
async def test_gateway_refusal_bidirectional_fallback() -> None:
    eng = GatewayResilienceEngine(fallback_provider="backup", fallback_model="backup-m")
    called: list[str] = []

    async def _call(model: str, _msgs: list[Message], _opts: dict[str, Any], _mx: int) -> ModelResponse:
        called.append(model)
        if model == "primary-m":
            return ModelResponse(
                response_id="r1",
                message=Message(message_id="m1", role="assistant", content="refused"),
                stop_reason=StopReason.REFUSAL,
                usage=UsageMetrics(input_tokens=10, output_tokens=5),
                provider="primary",
                model=model,
            )
        return ModelResponse(
            response_id="r2",
            message=Message(message_id="m2", role="assistant", content="ok"),
            stop_reason=StopReason.COMPLETED,
            usage=UsageMetrics(input_tokens=10, output_tokens=5),
            provider="backup",
            model=model,
        )

    res = await eng.execute_with_recovery(
        model="primary-m",
        messages=[Message(message_id="u1", role="user", content="hi")],
        provider_options={},
        max_tokens=128,
        call_fn=_call,
    )
    assert called == ["primary-m", "backup-m"]
    assert res.stop_reason == StopReason.COMPLETED


def test_plan_mode_cache_safe_static_prefix_option() -> None:
    tools = (
        ToolSpec(name="read", description="r", permission_tier=PermissionTier.L0_READ, mutates_workspace=False),
        ToolSpec(name="edit", description="e", permission_tier=PermissionTier.L1_REVERSIBLE_WRITE, mutates_workspace=True),
    )
    strict = PlanModeController(initial_mode=PermissionMode.PLAN, preserve_static_tool_prefix=False)
    assert [t.name for t in strict.filter_tools_for_mode(tools)] == ["read"]
    cache_safe = PlanModeController(initial_mode=PermissionMode.PLAN, preserve_static_tool_prefix=True)
    assert [t.name for t in cache_safe.filter_tools_for_mode(tools)] == ["read", "edit"]


def test_real_git_worktree_lifecycle_and_harbor_isolated_verifier(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True)
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    mgr = WorktreeManager(tmp_path / "wts", repo_root=repo)
    binding = mgr.create_binding(thread_id="th1", branch="wt/th1")
    assert binding.is_git_worktree and binding.path.exists()
    assert mgr.remove_worktree(thread_id="th1", caller_is_host=True)

    v_script = tmp_path / "missing_report_verifier.py"
    v_script.write_text("print('exit 0 without writing report')\n", encoding="utf-8")
    hv = HarborIsolatedVerifier(verifier_script=v_script)
    outcome = hv.run_isolated(workdir=tmp_path, report_path=tmp_path / "rep.json")
    assert not outcome.passed and outcome.reason == "VERIFIER_REPORT_MISSING_FAIL_CLOSED"
