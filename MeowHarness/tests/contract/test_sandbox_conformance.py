"""Cross-backend SandboxRuntimeProtocol conformance suite (L0-L3 OpenEnv + zero-secret env)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from meowharness.domain import PolicyDeniedError, SandboxRuntimeProtocol
from meowharness.vehicles.workspace import (
    HardenedDockerSandboxBackend,
    LocalOSSandboxBackend,
    MicroVMSandboxBackend,
    NoSandboxBackend,
    PendingStartJournal,
)


async def _mock_runner(argv: Sequence[str], env: dict[str, str], limit_seconds: float) -> dict[str, Any]:
    del limit_seconds
    return {"exit_code": 0, "stdout": "ok", "stderr": "", "argv": list(argv), "env": dict(env)}


@pytest.fixture(params=["no_sandbox", "local_os", "hardened_docker", "microvm"])
def backend(request: pytest.FixtureRequest, tmp_path: Path) -> SandboxRuntimeProtocol:
    kind = str(request.param)
    j = PendingStartJournal(tmp_path / "pending")
    if kind == "no_sandbox":
        return NoSandboxBackend()
    if kind == "local_os":
        return LocalOSSandboxBackend(workspace_root=tmp_path / "ws", probe_fn=lambda: True, runner=_mock_runner)
    if kind == "hardened_docker":
        return HardenedDockerSandboxBackend(sandbox_id="c1", journal=j, runner=_mock_runner)
    return MicroVMSandboxBackend(provider="firecracker", journal=j, runner=_mock_runner)


@pytest.mark.contract
async def test_sandbox_openenv_conformance_and_zero_secret_env(backend: SandboxRuntimeProtocol) -> None:
    assert isinstance(backend, SandboxRuntimeProtocol)
    assert (await backend.reset())["status"] == "ready"
    assert (await backend.step({"op": "noop"}))["ok"] is True

    if backend.backend_name == "no_sandbox":
        with pytest.raises(PolicyDeniedError):
            await backend.exec_shell(["echo", "hi"])
    else:
        out = await backend.exec_shell(["python3", "-I", "-c", "print(1)"])
        assert out["exit_code"] == 0
        assert set(out["env"].keys()) == {"PATH", "LANG", "LC_ALL", "HOME"}

    await backend.close()
    assert (await backend.state())["closed"] is True
    with pytest.raises(RuntimeError, match="closed"):
        await backend.step({"op": "after_close"})
