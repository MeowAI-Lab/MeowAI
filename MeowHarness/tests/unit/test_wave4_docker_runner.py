"""Wave 4 P6 unit tests: real DockerCliSandboxRunner & env sandbox factory in MeowHarness."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from meowharness.domain.errors import PolicyDeniedError
from meowharness.vehicles.workspace import (
    DockerCliSandboxRunner,
    HardenedDockerSandboxBackend,
    LocalOSSandboxBackend,
    NoSandboxBackend,
    build_sandbox_from_env,
)


@pytest.mark.asyncio
async def test_p6_harness_docker_cli_runner_and_env_factory(tmp_path: Path) -> None:
    missing = DockerCliSandboxRunner(docker_bin="docker-missing", which_fn=lambda _: None)
    with pytest.raises(PolicyDeniedError) as exc_info:
        await missing(["docker", "run", "img", "echo"], {"PATH": "/usr/bin"}, 5.0)
    assert exc_info.value.error_code == "DOCKER_CLI_NOT_FOUND"

    py_runner = DockerCliSandboxRunner(docker_bin=sys.executable, which_fn=lambda _: sys.executable)
    res = await py_runner(
        [sys.executable, "-c", "print('harness_sandbox_ok')"],
        {"PATH": "/usr/bin"},
        5.0,
    )
    assert res["exit_code"] == 0
    assert "harness_sandbox_ok" in res["stdout"]

    docker_sbx = build_sandbox_from_env(workspace_root=tmp_path, sandbox_id="h1", mode="docker")
    assert isinstance(docker_sbx, HardenedDockerSandboxBackend)
    argv = docker_sbx.build_docker_argv(["ls"])
    assert "--cap-drop" in argv and "all" in argv
    assert f"{docker_sbx.workspace_mount}:/workspace:rw" in argv
    assert isinstance(build_sandbox_from_env(workspace_root=tmp_path, mode="local_os"), LocalOSSandboxBackend)
    assert isinstance(build_sandbox_from_env(workspace_root=tmp_path, mode="none"), NoSandboxBackend)
