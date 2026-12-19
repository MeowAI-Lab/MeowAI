"""Cross-backend SandboxRuntimeProtocol conformance suite (OpenEnv 4 primitives + teardown)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from meowflow.domain import PolicyDeniedError, SandboxRuntimeProtocol
from meowflow.workspace import (
    HardenedDockerSandboxBackend,
    LocalOSSandboxBackend,
    MicroVMSandboxBackend,
    NoSandboxBackend,
    PendingStartJournal,
)


async def _mock_runner(
    argv: Sequence[str],
    env: dict[str, str],
    timeout_seconds: float,
) -> dict[str, Any]:
    del timeout_seconds
    return {"exit_code": 0, "stdout": "ok", "stderr": "", "argv": list(argv), "env": dict(env)}


@pytest.fixture(params=["no_sandbox", "local_os", "hardened_docker", "microvm_firecracker"])
def sandbox_backend(
    request: pytest.FixtureRequest,
    tmp_path: Path,
) -> SandboxRuntimeProtocol:
    kind = str(request.param)
    journal = PendingStartJournal(tmp_path / "pending")
    if kind == "no_sandbox":
        return NoSandboxBackend()
    if kind == "local_os":
        return LocalOSSandboxBackend(
            workspace_root=tmp_path / "ws",
            probe_fn=lambda: True,
            runner=_mock_runner,
        )
    if kind == "hardened_docker":
        return HardenedDockerSandboxBackend(
            sandbox_id="sb_contract_1",
            journal=journal,
            runner=_mock_runner,
        )
    return MicroVMSandboxBackend(
        provider="firecracker",
        journal=journal,
        runner=_mock_runner,
    )


@pytest.mark.contract
async def test_openenv_lifecycle_zero_secret_env_and_closed_guard(
    sandbox_backend: SandboxRuntimeProtocol,
) -> None:
    assert isinstance(sandbox_backend, SandboxRuntimeProtocol)

    reset_info = await sandbox_backend.reset()
    assert reset_info["status"] == "ready"

    step_out = await sandbox_backend.step({"type": "ping"})
    assert step_out["ok"] is True

    st = await sandbox_backend.state()
    assert st["closed"] is False
    assert st["steps"] == 1

    if sandbox_backend.backend_name == "no_sandbox":
        with pytest.raises(PolicyDeniedError, match="NOSANDBOX|disabled"):
            await sandbox_backend.exec_shell(["python3", "-c", "print(1)"])
    else:
        exec_out = await sandbox_backend.exec_shell(["python3", "-I", "-c", "print(1)"])
        assert exec_out["exit_code"] == 0
        # Zero host secrets leaked into sandbox env!
        env = exec_out["env"]
        assert set(env.keys()) == {"PATH", "LANG", "LC_ALL", "HOME"}

    await sandbox_backend.close()
    assert (await sandbox_backend.state())["closed"] is True
    with pytest.raises(RuntimeError, match="closed"):
        await sandbox_backend.step({"type": "after_close"})
