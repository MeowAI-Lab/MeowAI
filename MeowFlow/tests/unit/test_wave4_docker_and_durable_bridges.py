"""Wave 4 P6 & P11 unit tests: DockerCliSandboxRunner, TemporalLiveRuntimeBridge, PsycopgDbosStore."""

from __future__ import annotations

import json
import sys
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from meowflow.domain.errors import PolicyDeniedError
from meowflow.graph.durable import (
    CheckpointRecord,
    PsycopgDbosStore,
    TemporalActivityPolicy,
    TemporalLiveRuntimeBridge,
    TemporalWorkerConfig,
)
from meowflow.workspace import (
    DockerCliSandboxRunner,
    HardenedDockerSandboxBackend,
    LocalOSSandboxBackend,
    NoSandboxBackend,
    build_sandbox_from_env,
)


@pytest.mark.asyncio
async def test_p6_docker_cli_runner_fail_closed_and_real_subprocess(tmp_path: Path) -> None:
    missing_runner = DockerCliSandboxRunner(docker_bin="docker-nonexistent", which_fn=lambda _: None)
    assert missing_runner.is_available() is False
    with pytest.raises(PolicyDeniedError) as exc_info:
        await missing_runner(["docker", "run", "img", "echo", "hi"], {"PATH": "/usr/bin"}, 5.0)
    assert exc_info.value.error_code == "DOCKER_CLI_NOT_FOUND"

    # Exercise real subprocess execution path using sys.executable as fake docker CLI
    py_runner = DockerCliSandboxRunner(docker_bin=sys.executable, which_fn=lambda _: sys.executable)
    assert py_runner.is_available() is True
    out = await py_runner(
        [sys.executable, "-c", "import sys; print('ok:' + str(len(sys.argv)))", "a", "b"],
        {"PATH": "/usr/bin"},
        5.0,
    )
    assert out["exit_code"] == 0
    assert out["timed_out"] is False
    assert "ok:3" in out["stdout"]

    sbx = build_sandbox_from_env(workspace_root=tmp_path, sandbox_id="s1", mode="docker")
    assert isinstance(sbx, HardenedDockerSandboxBackend)
    argv = sbx.build_docker_run_argv(["python", "--version"])
    assert "--read-only" in argv and "--network" in argv and "none" in argv
    assert f"{sbx.workspace_mount}:/workspace:rw" in argv
    assert isinstance(build_sandbox_from_env(workspace_root=tmp_path, mode="local_os"), LocalOSSandboxBackend)
    assert isinstance(build_sandbox_from_env(workspace_root=tmp_path, mode="none"), NoSandboxBackend)


@pytest.mark.asyncio
async def test_p11_temporal_bridge_config_and_psycopg_dbos_store() -> None:
    bridge = TemporalLiveRuntimeBridge(
        TemporalWorkerConfig(
            target_host="temporal.internal:7233",
            namespace="prod",
            task_queue="meow-q",
            activity_policy=TemporalActivityPolicy(start_to_close_seconds=45.0, max_attempts=4),
        )
    )
    kwargs = bridge.build_activity_timeout_kwargs()
    rp = kwargs["retry_policy"]
    max_att = rp["maximum_attempts"] if isinstance(rp, dict) else rp.maximum_attempts
    assert max_att == 4
    assert kwargs["start_to_close_timeout"].total_seconds() == 45.0

    executed_sql: list[tuple[str, tuple[Any, ...] | None]] = []
    saved_row: tuple[Any, ...] | None = None

    class _FakeCursor:
        rowcount: int = 1

        async def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
            nonlocal saved_row
            executed_sql.append((sql.strip(), params))
            if "INSERT INTO meowflow_checkpoints" in sql and params is not None:
                saved_row = (
                    params[1],
                    params[2],
                    params[3],
                    params[4],
                    json.loads(params[5]),
                    json.loads(params[6]),
                    params[7],
                    None,
                    params[9],
                    params[10],
                )

        async def fetchone(self) -> tuple[Any, ...] | None:
            return saved_row

    class _FakeConn:
        @asynccontextmanager
        async def transaction(self) -> Any:
            yield self

        @asynccontextmanager
        async def cursor(self) -> Any:
            yield _FakeCursor()

    class _FakePool:
        @asynccontextmanager
        async def connection(self) -> Any:
            yield _FakeConn()

        async def close(self) -> None:
            return None

    store = PsycopgDbosStore("postgresql://fake", tenant_id="t_acme", pool=_FakePool())
    await store.ensure_schema()
    rec = CheckpointRecord(
        thread_id="th_1",
        checkpoint_id="cp_1",
        step=2,
        state={"approved": True},
        next_nodes=("finish",),
        topology_hash="abc123",
        created_at_utc=datetime.now(UTC),
    )
    await store.save_checkpoint_record(rec)
    loaded = await store.load_latest_record(thread_id="th_1")
    assert loaded is not None
    assert loaded.checkpoint_id == "cp_1"
    assert loaded.state == {"approved": True}
    assert await store.record_outbox_once(
        idempotency_key="ik_1", action_digest="dig_1", result={"sent": True}
    )
    assert any("pg_advisory_xact_lock" in sql for sql, _ in executed_sql)
    assert any("app.current_tenant_id" in sql for sql, _ in executed_sql)
    await store.close()
