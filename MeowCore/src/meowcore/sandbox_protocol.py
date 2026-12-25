"""M6: Unified Workspace / Sandbox Protocol (OpenEnv 4 Primitives) & Hardening Templates.

Implements the "Sandbox as a Tool" zero-credential boundary:
- Host keeps Agent Loop, API keys, DB credentials, Hooks, and Approval state.
- Sandbox exposes a minimal zero-secret compute surface (`reset`, `step`, `state`, `close`,
  `read_file`, `write_file`, `apply_patch`, `exec`, `export_artifact`).
- Provides `MANDATORY_DOCKER_HARDENING_FLAGS`, `build_minimal_sandbox_env()`,
  `run_in_isolated_process_group()` (`start_new_session=True` + `os.killpg`),
  `ManagedSandboxSession` (`try...finally` guaranteed destroy), and `PendingStartJournal`.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

MANDATORY_DOCKER_HARDENING_FLAGS: tuple[str, ...] = (
    "--network",
    "none",
    "--cap-drop",
    "all",
    "--security-opt",
    "no-new-privileges",
    "--pids-limit",
    "64",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,size=64M",
)


def build_minimal_sandbox_env(*, workspace: str = "/workspace") -> dict[str, str]:
    """Zero-credential minimal environment ensuring host secrets never leak into sandboxes."""
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": workspace,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


@dataclass(frozen=True)
class SandboxExecResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    duration_ms: float = 0.0


@runtime_checkable
class SandboxProvider(Protocol):
    """Unified OpenEnv + Workspace sandbox protocol shared by MeowFlow and MeowHarness."""

    async def reset(self) -> dict[str, Any]: ...
    async def step(self, action: dict[str, Any]) -> tuple[dict[str, Any], float, bool]: ...
    async def state(self) -> dict[str, Any]: ...
    async def read_file(self, rel_path: str) -> str: ...
    async def write_file(self, rel_path: str, content: str) -> None: ...
    async def apply_patch(self, patch_text: str) -> dict[str, Any]: ...
    async def exec(
        self,
        command: str,
        *,
        timeout_seconds: float = 30.0,
        workdir: str | None = None,
    ) -> SandboxExecResult: ...
    async def export_artifact(self, rel_path: str) -> bytes: ...
    async def close(self) -> None: ...


class ManagedSandboxSession:
    """Async context manager guaranteeing `sandbox.close()` in `try...finally` to prevent zombie billing."""

    def __init__(self, provider: SandboxProvider) -> None:
        self.provider = provider
        self.closed = False

    async def __aenter__(self) -> SandboxProvider:
        await self.provider.reset()
        return self.provider

    async def __aexit__(self, *_exc: object) -> None:
        try:
            await self.provider.close()
        finally:
            self.closed = True


async def run_in_isolated_process_group(
    argv: list[str],
    *,
    cwd: Path | str,
    env: dict[str, str] | None = None,
    timeout_seconds: float = 30.0,
    max_output_bytes: int = 100_000,
) -> SandboxExecResult:
    """Execute a subprocess in its own POSIX session (`start_new_session=True`) and reap the full
    process group (`os.killpg` SIGTERM -> SIGKILL) on timeout to eliminate orphan leaks.
    """
    t0 = time.perf_counter()
    proc = await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(cwd),
        env=env if env is not None else build_minimal_sandbox_env(workspace=str(cwd)),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    timed_out = False
    try:
        raw_out, raw_err = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
    except TimeoutError:
        timed_out = True
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            await proc.wait()
        raw_out = b""
        raw_err = b"PROCESS_GROUP_TIMED_OUT"

    dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    out_s = raw_out[:max_output_bytes].decode("utf-8", errors="replace")
    err_s = raw_err[:max_output_bytes].decode("utf-8", errors="replace")
    return SandboxExecResult(
        exit_code=int(proc.returncode if proc.returncode is not None else -1),
        stdout=out_s,
        stderr=err_s,
        timed_out=timed_out,
        duration_ms=dur_ms,
    )


@dataclass
class PendingStartJournal:
    """Crash-safe orphan sandbox ledger recording container/VM IDs before start and removing on close."""

    path: Path
    _entries: dict[str, dict[str, Any]] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self._entries = {str(k): dict(v) for k, v in loaded.items() if isinstance(v, dict)}
            except (OSError, json.JSONDecodeError):
                self._entries = {}

    def _flush(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._entries, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def record_pending(self, sandbox_id: str, metadata: dict[str, Any] | None = None) -> None:
        self._entries[sandbox_id] = {"started_at": time.time(), **(metadata or {})}
        self._flush()

    def mark_cleaned(self, sandbox_id: str) -> None:
        if sandbox_id in self._entries:
            self._entries.pop(sandbox_id, None)
            self._flush()

    def pending_ids(self) -> list[str]:
        return sorted(self._entries.keys())
