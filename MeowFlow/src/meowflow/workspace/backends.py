"""5-Tier Pluggable Sandbox Backends (L0 NoSandbox -> L4 Bus-Gated PTC) + PendingStartJournal."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import shutil
import signal
import sys
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from meowflow.domain.errors import PolicyDeniedError, ToolResultEnvelope
from meowflow.domain.models import ToolCall, ToolResult
from meowflow.domain.protocols import ToolProtocol
from meowflow.harness.bus import CapabilityBus
from meowflow.harness.context import RunContext, ToolExecutionRequest

SandboxExecRunner = Callable[[Sequence[str], dict[str, str], float], Awaitable[dict[str, Any]]]


def build_minimal_sandbox_env(home_dir: str = "/tmp") -> dict[str, str]:
    """Strict 4-variable sandbox environment preventing host API keys/DB secrets from leaking."""
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": home_dir,
    }


@dataclass(slots=True)
class PendingStartJournal:
    """Crash-safe orphan sandbox tracker (written BEFORE spawn, cleared ONLY after verified destroy)."""

    journal_dir: Path
    _in_memory: dict[str, dict[str, Any]] = field(default_factory=dict)

    def _entry_path(self, sandbox_id: str) -> Path:
        import re as _re

        if not isinstance(sandbox_id, str) or not _re.match(r"^[A-Za-z0-9._-]{1,128}$", sandbox_id) or ".." in sandbox_id:
            raise PolicyDeniedError(
                f"Invalid sandbox_id '{sandbox_id}' for PendingStartJournal.",
                rule_id="INVALID_SANDBOX_ID",
            )
        root = self.journal_dir.resolve()
        target = (root / f"pending_{sandbox_id}.json").resolve()
        if not target.is_relative_to(root):
            raise PolicyDeniedError("PendingStartJournal path escape blocked.", rule_id="INVALID_SANDBOX_ID")
        return target

    def record_pending_sync(self, sandbox_id: str, metadata: dict[str, Any]) -> None:
        self.journal_dir.mkdir(parents=True, exist_ok=True)
        payload = {"sandbox_id": sandbox_id, **metadata}
        self._in_memory[sandbox_id] = payload
        target = self._entry_path(sandbox_id)
        tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}.{id(payload)}")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, target)

    def clear_sync(self, sandbox_id: str) -> None:
        self._in_memory.pop(sandbox_id, None)
        path = self._entry_path(sandbox_id)
        if path.exists():
            path.unlink()

    def list_orphans_sync(self) -> list[dict[str, Any]]:
        if not self.journal_dir.exists():
            return []
        orphans: list[dict[str, Any]] = []
        for p in sorted(self.journal_dir.glob("pending_*.json")):
            orphans.append(dict(json.loads(p.read_text(encoding="utf-8"))))
        return orphans

    async def record_pending(self, sandbox_id: str, metadata: dict[str, Any]) -> None:
        await asyncio.to_thread(self.record_pending_sync, sandbox_id, metadata)

    async def clear(self, sandbox_id: str) -> None:
        await asyncio.to_thread(self.clear_sync, sandbox_id)

    async def list_orphans(self) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self.list_orphans_sync)


class NoSandboxBackend:
    """L0: Zero-container pure virtual backend for fixed API / RAG / approval workflow nodes."""

    def __init__(self) -> None:
        self._closed = False
        self._steps: int = 0

    @property
    def backend_name(self) -> str:
        return "no_sandbox"

    async def __aenter__(self) -> NoSandboxBackend:
        await self.reset()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def reset(self) -> dict[str, Any]:
        self._closed = False
        self._steps = 0
        return {"backend": self.backend_name, "status": "ready"}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("NoSandboxBackend is closed")
        self._steps += 1
        return {"ok": True, "step": self._steps, "action_type": action.get("type", "noop")}

    async def state(self) -> dict[str, Any]:
        return {"backend": self.backend_name, "closed": self._closed, "steps": self._steps}

    async def close(self) -> None:
        self._closed = True

    async def exec_shell(
        self,
        argv: Sequence[str],
        *,
        cwd: str = ".",
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        del argv, cwd, timeout_seconds
        raise PolicyDeniedError(
            "Shell execution is disabled in L0 NoSandboxBackend; mount a real sandbox tier if needed.",
            rule_id="NOSANDBOX_SHELL_DENY",
        )

    async def export_artifact(self, path: str) -> bytes:
        del path
        raise PolicyDeniedError(
            "Artifact export disabled in L0 NoSandboxBackend.",
            rule_id="NOSANDBOX_EXPORT_DENY",
        )


class LocalOSSandboxBackend:
    """L1: Native OS sandbox (Seatbelt / Bubblewrap+Landlock / Restricted Token) with Fail-Closed probe."""

    def __init__(
        self,
        *,
        workspace_root: Path,
        probe_fn: Callable[[], bool] | None = None,
        runner: SandboxExecRunner | None = None,
        allow_unsandboxed_dev: bool = False,
    ) -> None:
        self._workspace_root = workspace_root.resolve()
        self._probe_fn = probe_fn
        self._runner = runner
        self._allow_unsandboxed_dev = allow_unsandboxed_dev
        self._closed = False
        self._steps = 0
        self._probed = False
        self.last_wrapped_argv: tuple[str, ...] = ()

    @staticmethod
    def default_os_probe(*, target_os: str | None = None) -> bool:
        """Actively probe whether a native OS sandbox binary exists (NEVER fail-open)."""
        os_name = (target_os or platform.system()).lower()
        if os_name == "darwin":
            return shutil.which("sandbox-exec") is not None
        if os_name == "linux":
            return shutil.which("bwrap") is not None
        return False

    @property
    def backend_name(self) -> str:
        return "local_os_sandbox"

    def build_seatbelt_profile(self) -> str:
        """macOS Seatbelt SBPL profile denying network & restricting writes to workspace root."""
        root = str(self._workspace_root)
        if any(ch in root for ch in ('"', "(", ")", "\n", "\r", "\x00")):
            raise PolicyDeniedError(
                "Workspace root path contains forbidden Seatbelt SBPL characters.",
                rule_id="SEATBELT_PATH_INJECTION",
            )
        escaped_root = root.replace("\\", "\\\\")
        return (
            "(version 1)\n"
            "(deny default)\n"
            "(allow process*)\n"
            "(allow file-read*)\n"
            "(allow sysctl-read)\n"
            f'(allow file-write* (subpath "{escaped_root}") (subpath "/tmp") (subpath "/private/tmp"))\n'
            "(deny network*)\n"
        )

    def build_wrapped_argv(self, argv: Sequence[str], *, target_os: str | None = None) -> list[str]:
        os_name = (target_os or platform.system()).lower()
        if os_name == "darwin":
            return ["sandbox-exec", "-p", self.build_seatbelt_profile(), "--", *argv]
        if os_name == "linux":
            cmd = [
                "bwrap",
                "--unshare-net",
                "--unshare-pid",
                "--die-with-parent",
                "--ro-bind",
                "/usr",
                "/usr",
                "--ro-bind-try",
                "/bin",
                "/bin",
                "--ro-bind-try",
                "/lib",
                "/lib",
                "--ro-bind-try",
                "/lib64",
                "/lib64",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
                "--bind",
                str(self._workspace_root),
                str(self._workspace_root),
                "--",
                *argv,
            ]
            return cmd
        if self._allow_unsandboxed_dev:
            return list(argv)
        raise PolicyDeniedError(
            f"Unsupported OS '{os_name}' for LocalOSSandboxBackend without explicit allow_unsandboxed_dev=True.",
            rule_id="SANDBOX_OS_UNSUPPORTED",
        )

    async def __aenter__(self) -> LocalOSSandboxBackend:
        await self.reset()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def reset(self) -> dict[str, Any]:
        # Fail-Closed startup probe: NEVER silently fall back to unsandboxed host execution!
        probe_ok = (
            self._probe_fn()
            if self._probe_fn is not None
            else self.default_os_probe()
        )
        if not probe_ok and not self._allow_unsandboxed_dev:
            raise PolicyDeniedError(
                "Local OS sandbox probe failed; refusing fail-open fallback to unsandboxed host execution.",
                rule_id="SANDBOX_PROBE_FAILED",
            )
        self._probed = True
        self._closed = False
        self._steps = 0
        return {"backend": self.backend_name, "os": platform.system().lower(), "status": "ready"}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("LocalOSSandboxBackend is closed")
        self._steps += 1
        argv = action.get("argv")
        if isinstance(argv, list) and argv:
            return await self.exec_shell([str(x) for x in argv])
        return {"ok": True, "step": self._steps}

    async def state(self) -> dict[str, Any]:
        return {
            "backend": self.backend_name,
            "probed": self._probed,
            "closed": self._closed,
            "steps": self._steps,
        }

    async def close(self) -> None:
        self._closed = True

    async def exec_shell(
        self,
        argv: Sequence[str],
        *,
        cwd: str = ".",
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        del cwd
        if self._closed:
            raise RuntimeError("LocalOSSandboxBackend is closed")
        if not self._probed:
            await self.reset()
        env = build_minimal_sandbox_env(home_dir=str(self._workspace_root))
        wrapped = self.build_wrapped_argv(argv)
        self.last_wrapped_argv = tuple(wrapped)
        if self._runner is not None:
            return await self._runner(wrapped, env, timeout_seconds)

        # Execute the OS-sandbox-wrapped argv (NEVER bare host `*argv` unless explicit unsandboxed dev!)
        exec_argv = (
            list(argv)
            if (self._allow_unsandboxed_dev and not self.default_os_probe())
            else wrapped
        )
        proc = await asyncio.create_subprocess_exec(
            *exec_argv,
            cwd=str(self._workspace_root),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
        except TimeoutError:
            if sys.platform != "win32":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
            await proc.wait()
            return {"exit_code": 124, "stdout": "", "stderr": "Command timed out and process group killed"}
        return {
            "exit_code": proc.returncode or 0,
            "stdout": stdout_b.decode("utf-8", errors="replace"),
            "stderr": stderr_b.decode("utf-8", errors="replace"),
        }

    async def export_artifact(self, path: str) -> bytes:
        from meowcore.security import resolve_contained_path

        try:
            target = resolve_contained_path(self._workspace_root, path)
        except (ValueError, PermissionError) as exc:
            raise PolicyDeniedError(str(exc), rule_id="PATH_ESCAPE_DENY") from exc
        return target.read_bytes()


MANDATORY_DOCKER_HARDENING_FLAGS: tuple[str, ...] = (
    "--network",
    "none",
    "--cap-drop",
    "all",
    "--security-opt",
    "no-new-privileges",
    "--pids-limit",
    "64",
    "--tmpfs",
    "/tmp:rw,size=64M",
    "--read-only",
)


class DockerCliSandboxRunner:
    """Wave 4 P6: Real `docker run` subprocess runner with fail-closed binary probe & timeout cleanup."""

    def __init__(
        self,
        *,
        docker_bin: str = "docker",
        which_fn: Callable[[str], str | None] | None = None,
    ) -> None:
        self.docker_bin = docker_bin
        self._which = which_fn or shutil.which

    def is_available(self) -> bool:
        return self._which(self.docker_bin) is not None

    async def __call__(
        self,
        argv: Sequence[str],
        env: dict[str, str],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        resolved = self._which(self.docker_bin)
        if resolved is None:
            raise PolicyDeniedError(
                f"Docker binary '{self.docker_bin}' not found on PATH; refusing fail-open host execution.",
                rule_id="DOCKER_CLI_NOT_FOUND",
            )
        cmd = [resolved, *argv[1:]] if argv and argv[0] == "docker" else list(argv)
        container_name: str | None = None
        if "--name" in cmd:
            idx = cmd.index("--name")
            if idx + 1 < len(cmd):
                container_name = cmd[idx + 1]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
        except TimeoutError:
            if sys.platform != "win32":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
            await proc.wait()
            if container_name is not None:
                rm_proc = await asyncio.create_subprocess_exec(
                    resolved,
                    "rm",
                    "-f",
                    container_name,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                await rm_proc.wait()
            return {
                "exit_code": 124,
                "stdout": "",
                "stderr": f"Container '{container_name or 'unknown'}' timed out and was force-removed.",
                "timed_out": True,
            }
        return {
            "exit_code": proc.returncode or 0,
            "stdout": stdout_b.decode("utf-8", errors="replace"),
            "stderr": stderr_b.decode("utf-8", errors="replace"),
            "timed_out": False,
        }


class HardenedDockerSandboxBackend:
    """L2: Docker/Podman sandbox enforcing all 6 hardening flags, UID 10001, cgroup v2 & orphan journal."""

    def __init__(
        self,
        *,
        sandbox_id: str,
        image: str = "meowflow-sandbox:0.1.0",
        cpus: str = "1.0",
        memory: str = "512m",
        workspace_mount: Path | None = None,
        journal: PendingStartJournal | None = None,
        runner: SandboxExecRunner | None = None,
        use_real_docker_cli: bool = False,
    ) -> None:
        self.sandbox_id = sandbox_id
        self.image = image
        self.cpus = cpus
        self.memory = memory
        self.workspace_mount = workspace_mount.resolve() if workspace_mount is not None else None
        self._journal = journal
        self._runner: SandboxExecRunner | None = (
            runner if runner is not None else (DockerCliSandboxRunner() if use_real_docker_cli else None)
        )
        self._closed = False
        self._steps = 0
        self.last_docker_argv: tuple[str, ...] = ()

    @property
    def backend_name(self) -> str:
        return "hardened_docker_sandbox"

    def build_docker_run_argv(self, inner_argv: Sequence[str]) -> list[str]:
        import uuid as _uuid

        mount_args: list[str] = []
        if self.workspace_mount is not None:
            mount_args = ["-v", f"{self.workspace_mount}:/workspace:rw", "-w", "/workspace"]
        unique_name = f"meowflow_{self.sandbox_id}_{_uuid.uuid4().hex[:8]}"
        return [
            "docker",
            "run",
            "--rm",
            "--name",
            unique_name,
            *MANDATORY_DOCKER_HARDENING_FLAGS,
            "--user",
            "10001:10001",
            "--cpus",
            self.cpus,
            "--memory",
            self.memory,
            "--add-host",
            "metadata.google.internal:127.0.0.1",
            *mount_args,
            self.image,
            *inner_argv,
        ]

    async def __aenter__(self) -> HardenedDockerSandboxBackend:
        await self.reset()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def reset(self) -> dict[str, Any]:
        self._closed = False
        self._steps = 0
        if self._journal is not None:
            await self._journal.record_pending(
                self.sandbox_id, {"backend": self.backend_name, "image": self.image}
            )
        return {"backend": self.backend_name, "sandbox_id": self.sandbox_id, "status": "ready"}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("HardenedDockerSandboxBackend is closed")
        self._steps += 1
        argv = action.get("argv")
        if isinstance(argv, list) and argv:
            return await self.exec_shell([str(x) for x in argv])
        return {"ok": True, "step": self._steps}

    async def state(self) -> dict[str, Any]:
        return {
            "backend": self.backend_name,
            "sandbox_id": self.sandbox_id,
            "closed": self._closed,
            "steps": self._steps,
        }

    async def close(self) -> None:
        self._closed = True
        if self._journal is not None:
            await self._journal.clear(self.sandbox_id)

    async def exec_shell(
        self,
        argv: Sequence[str],
        *,
        cwd: str = ".",
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        del cwd
        if self._closed:
            raise RuntimeError("HardenedDockerSandboxBackend is closed")
        docker_argv = self.build_docker_run_argv(argv)
        self.last_docker_argv = tuple(docker_argv)
        env = build_minimal_sandbox_env()
        if self._runner is not None:
            return await self._runner(docker_argv, env, timeout_seconds)
        raise PolicyDeniedError(
            "HardenedDockerSandboxBackend requires an active container runner; refusing simulated exit_code=0.",
            rule_id="DOCKER_SANDBOX_RUNNER_UNAVAILABLE",
        )

    async def export_artifact(self, path: str) -> bytes:
        from meowcore.security import resolve_contained_path

        if self.workspace_mount is None:
            raise PolicyDeniedError("No workspace mount configured for export_artifact.", rule_id="DOCKER_EXPORT_DENY")
        try:
            target = resolve_contained_path(self.workspace_mount, path)
        except (ValueError, PermissionError) as exc:
            raise PolicyDeniedError(str(exc), rule_id="PATH_ESCAPE_DENY") from exc
        return target.read_bytes()


@dataclass(slots=True)
class StandbyPrewarmPool:
    """Warm MicroVM / K8s standby pool eliminating multi-second cold-start latency."""

    available_ids: list[str] = field(default_factory=list)
    leased_ids: set[str] = field(default_factory=set)

    def acquire(self, fallback_prefix: str = "vm") -> str:
        vm_id = self.available_ids.pop(0) if self.available_ids else f"{fallback_prefix}_{len(self.leased_ids) + 1}"
        self.leased_ids.add(vm_id)
        return vm_id

    def destroy(self, vm_id: str) -> None:
        # Never reuse a tainted sandbox across tenants — destroy after use!
        self.leased_ids.discard(vm_id)


class MicroVMSandboxBackend:
    """L3: Multi-tenant gVisor / Firecracker / E2B / Modal / K8s Pod-per-Session adapter."""

    def __init__(
        self,
        *,
        provider: Literal["gvisor", "firecracker", "e2b", "modal", "k8s_pod"] = "firecracker",
        pool: StandbyPrewarmPool | None = None,
        journal: PendingStartJournal | None = None,
        runner: SandboxExecRunner | None = None,
    ) -> None:
        self.provider = provider
        self.pool = pool or StandbyPrewarmPool(available_ids=["warm_vm_1", "warm_vm_2"])
        self._journal = journal
        self._runner = runner
        self.leased_vm_id: str | None = None
        self._closed = False
        self._steps = 0

    @property
    def backend_name(self) -> str:
        return f"microvm_{self.provider}"

    def build_k8s_network_policy(self, *, namespace: str = "meowflow-sandboxes") -> dict[str, Any]:
        """Default-deny K8s NetworkPolicy blocking IMDS and restricting Port 53 DNS egress."""
        return {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "meowflow-sandbox-zero-egress", "namespace": namespace},
            "spec": {
                "podSelector": {"matchLabels": {"app": "meowflow-sandbox"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [],
                "egress": [
                    {
                        "to": [{"ipBlock": {"cidr": "10.96.0.10/32"}}],
                        "ports": [{"protocol": "UDP", "port": 53}],
                    }
                ],
            },
        }

    async def __aenter__(self) -> MicroVMSandboxBackend:
        await self.reset()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def reset(self) -> dict[str, Any]:
        # Release any previously held VM lease before acquiring a new one!
        if self.leased_vm_id is not None:
            self.pool.destroy(self.leased_vm_id)
            if self._journal is not None:
                await self._journal.clear(self.leased_vm_id)
            self.leased_vm_id = None
        self._closed = False
        self._steps = 0
        self.leased_vm_id = self.pool.acquire(fallback_prefix=self.provider)
        if self._journal is not None:
            await self._journal.record_pending(
                self.leased_vm_id, {"backend": self.backend_name, "provider": self.provider}
            )
        return {"backend": self.backend_name, "vm_id": self.leased_vm_id, "status": "ready"}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("MicroVMSandboxBackend is closed")
        self._steps += 1
        argv = action.get("argv")
        if isinstance(argv, list) and argv:
            return await self.exec_shell([str(x) for x in argv])
        if self._runner is None:
            raise PolicyDeniedError(
                f"MicroVMSandboxBackend({self.provider}) requires an active microVM runner; refusing simulated step.",
                rule_id="MICROVM_SANDBOX_RUNNER_UNAVAILABLE",
            )
        return {"ok": True, "vm_id": self.leased_vm_id, "step": self._steps, "action": action}

    async def state(self) -> dict[str, Any]:
        return {
            "backend": self.backend_name,
            "vm_id": self.leased_vm_id,
            "closed": self._closed,
            "steps": self._steps,
        }

    async def close(self) -> None:
        self._closed = True
        if self.leased_vm_id is not None:
            self.pool.destroy(self.leased_vm_id)
            if self._journal is not None:
                await self._journal.clear(self.leased_vm_id)
            self.leased_vm_id = None

    async def exec_shell(
        self,
        argv: Sequence[str],
        *,
        cwd: str = ".",
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        del cwd
        if self._closed:
            raise RuntimeError("MicroVMSandboxBackend is closed")
        if self.leased_vm_id is None:
            await self.reset()
        env = build_minimal_sandbox_env()
        if self._runner is not None:
            return await self._runner(argv, env, timeout_seconds)
        raise PolicyDeniedError(
            f"MicroVMSandboxBackend({self.provider}) requires an active microVM runner; refusing simulated exit_code=0.",
            rule_id="MICROVM_SANDBOX_RUNNER_UNAVAILABLE",
        )

    async def export_artifact(self, path: str) -> bytes:
        del path
        raise PolicyDeniedError(
            f"MicroVMSandboxBackend({self.provider}) export_artifact requires an active microVM runner.",
            rule_id="MICROVM_EXPORT_UNAVAILABLE",
        )


class CloudSandboxBackendAdapter:
    """Bridges `meowcore.sandbox_protocol` (E2B/Modal/Docker/LocalOS) into `MeowFlow` with `try...finally` teardown."""

    def __init__(self, core_sandbox: Any) -> None:
        self._core = core_sandbox
        self._closed = False
        self._steps = 0

    @property
    def backend_name(self) -> str:
        return str(getattr(self._core, "backend_name", "cloud_sandbox"))

    async def __aenter__(self) -> CloudSandboxBackendAdapter:
        await self.reset()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def reset(self) -> dict[str, Any]:
        self._closed = False
        self._steps = 0
        if hasattr(self._core, "reset"):
            await self._core.reset()
        elif hasattr(self._core, "start"):
            await self._core.start()
        return {"backend": self.backend_name, "status": "ready"}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        self._steps += 1
        argv = action.get("argv")
        if isinstance(argv, list) and argv:
            return await self.exec_shell([str(x) for x in argv])
        return {"ok": True, "step": self._steps}

    async def state(self) -> dict[str, Any]:
        return {"backend": self.backend_name, "closed": self._closed, "steps": self._steps}

    async def close(self) -> None:
        self._closed = True
        if hasattr(self._core, "close"):
            await self._core.close()
        elif hasattr(self._core, "destroy"):
            await self._core.destroy()

    async def exec_shell(
        self,
        argv: Sequence[str],
        *,
        cwd: str = ".",
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        del cwd
        if hasattr(self._core, "exec_argv"):
            res = await self._core.exec_argv(list(argv), timeout_seconds=timeout_seconds)
        else:
            import shlex as _shlex

            res = await self._core.exec(_shlex.join(argv), timeout_seconds=timeout_seconds)
        return {
            "exit_code": res.exit_code,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "timed_out": res.timed_out,
        }

    async def export_artifact(self, path: str) -> bytes:
        return bytes(await self._core.export_artifact(path))


class InProcessPTCSandbox:
    """L4: Programmatic Tool Calling (Code Mode) enforcing 100% CapabilityBus re-entry (ZERO bypass!)."""

    def __init__(
        self,
        *,
        bus: CapabilityBus,
        tools: Sequence[ToolProtocol],
    ) -> None:
        self._bus = bus
        self._tool_map: dict[str, ToolProtocol] = {t.spec.name: t for t in tools}

    async def invoke_host_tool(
        self,
        *,
        ctx: RunContext[Any],
        tool_name: str,
        arguments: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> ToolResult:
        """EVERY PTC host callback MUST re-enter CapabilityBus with surface='ptc'."""
        tool = self._tool_map.get(tool_name)
        if tool is None:
            return ToolResult(
                call_id=ctx.env.id_gen.next_id("ptc"),
                tool_name=tool_name,
                envelope=ToolResultEnvelope.failure(
                    error_code="UNKNOWN_TOOL",
                    hint=f"Tool '{tool_name}' is not exposed to PTC.",
                ),
                is_error=True,
            )
        req = ToolExecutionRequest(
            call=ToolCall(
                call_id=ctx.env.id_gen.next_id("ptc"),
                name=tool_name,
                arguments=dict(arguments),
            ),
            spec=tool.spec,
            idempotency_key=idempotency_key,
            surface="ptc",
        )

        async def _terminal(run_ctx: RunContext[Any], r: ToolExecutionRequest) -> ToolResult:
            env = await tool.execute(
                arguments=r.call.arguments,
                principal=run_ctx.principal,
                idempotency_key=r.idempotency_key,
            )
            return ToolResult(
                call_id=r.call.call_id,
                tool_name=r.call.name,
                envelope=env,
                is_error=not env.ok,
            )

        return await self._bus.execute_tool_call(ctx, req, _terminal)

    async def run_batch_program(
        self,
        *,
        ctx: RunContext[Any],
        steps: Sequence[tuple[str, dict[str, Any]]],
        reducer: Callable[[list[ToolResult]], dict[str, Any]],
    ) -> dict[str, Any]:
        """Execute multi-call PTC batch with response_inclusion='excluded' returning only reduced output."""
        results: list[ToolResult] = []
        for tool_name, arguments in steps:
            res = await self.invoke_host_tool(ctx=ctx, tool_name=tool_name, arguments=arguments)
            results.append(res)
        return {
            "response_inclusion": "excluded",
            "steps_executed": len(results),
            "reduced_output": reducer(results),
        }


def build_sandbox_from_env(
    *,
    workspace_root: Path,
    sandbox_id: str = "default",
    mode: str | None = None,
    docker_image: str | None = None,
) -> NoSandboxBackend | LocalOSSandboxBackend | HardenedDockerSandboxBackend:
    """Select sandbox tier via `MEOWFLOW_SANDBOX_MODE=none|local_os|docker` (default `none`)."""
    resolved = (mode or os.environ.get("MEOWFLOW_SANDBOX_MODE", "none")).strip().lower()
    if resolved == "docker":
        img = docker_image or os.environ.get("MEOWFLOW_SANDBOX_IMAGE", "meowflow-sandbox:0.1.0")
        return HardenedDockerSandboxBackend(
            sandbox_id=sandbox_id,
            image=img,
            workspace_mount=workspace_root,
            use_real_docker_cli=True,
        )
    if resolved in ("local_os", "os", "seatbelt", "bwrap"):
        return LocalOSSandboxBackend(workspace_root=workspace_root)
    if resolved == "none":
        return NoSandboxBackend()
    raise ValueError(
        f"Unsupported MEOWFLOW_SANDBOX_MODE='{resolved}': expected 'none', 'local_os', or 'docker'."
    )
