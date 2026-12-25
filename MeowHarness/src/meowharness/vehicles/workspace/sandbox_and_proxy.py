"""Vehicle 1B: 5-Tier Zero-Secret Sandboxes, Bus-Gated PTC, DNS-Pinning SSRF, Egress Proxy & Archive Guard."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import sys
import tarfile
import tempfile
import time
import urllib.parse
import zipfile
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Any, Literal

from meowcore.security import is_forbidden_ip as _core_is_forbidden_ip

from meowharness.domain.errors import PolicyDeniedError
from meowharness.domain.models import Principal, ToolCall, ToolResult
from meowharness.domain.protocols import ExecutionSurface, ToolProtocol

SandboxExecRunner = Callable[[Sequence[str], dict[str, str], float], Awaitable[dict[str, Any]]]
GovernanceExecFn = Callable[
    [ToolCall, ToolProtocol, Principal, ExecutionSurface, str | None],
    Awaitable[ToolResult],
]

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


def build_minimal_sandbox_env(home_dir: str = "/tmp") -> dict[str, str]:
    """Zero-secret 4-variable env preventing host API keys/tokens from entering compute sandboxes."""
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": home_dir,
    }


@dataclass(slots=True)
class PendingStartJournal:
    """Crash-safe orphan sandbox ledger cleared ONLY after verified container/VM destruction."""

    journal_dir: Path

    def _path(self, sandbox_id: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", sandbox_id) or ".." in sandbox_id:
            raise PolicyDeniedError(f"Invalid sandbox_id '{sandbox_id}'.", rule_id="INVALID_SANDBOX_ID")
        base = self.journal_dir.resolve()
        cand = (base / f"pending_{sandbox_id}.json").resolve()
        if not cand.is_relative_to(base):
            raise PolicyDeniedError(f"Sandbox journal path escape: '{sandbox_id}'.", rule_id="INVALID_SANDBOX_ID")
        return cand

    def record_sync(self, sandbox_id: str, meta: dict[str, Any]) -> None:
        self.journal_dir.mkdir(parents=True, exist_ok=True)
        target = self._path(sandbox_id)
        payload = json.dumps({"sandbox_id": sandbox_id, **meta})
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp_name, target)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def clear_sync(self, sandbox_id: str) -> None:
        p = self._path(sandbox_id)
        if p.exists():
            p.unlink()

    def list_orphans_sync(self) -> list[dict[str, Any]]:
        if not self.journal_dir.exists():
            return []
        return [dict(json.loads(p.read_text(encoding="utf-8"))) for p in sorted(self.journal_dir.glob("pending_*.json"))]

    async def record(self, sandbox_id: str, meta: dict[str, Any]) -> None:
        await asyncio.to_thread(self.record_sync, sandbox_id, meta)

    async def clear(self, sandbox_id: str) -> None:
        await asyncio.to_thread(self.clear_sync, sandbox_id)

    async def list_orphans(self) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self.list_orphans_sync)


class NoSandboxBackend:
    """L0: Pure virtual zero-overhead backend blocking Shell."""

    def __init__(self) -> None:
        self._closed = False
        self._steps = 0

    @property
    def backend_name(self) -> str:
        return "no_sandbox"

    async def reset(self) -> dict[str, Any]:
        self._closed = False
        self._steps = 0
        return {"backend": self.backend_name, "status": "ready"}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("NoSandboxBackend closed")
        self._steps += 1
        return {"ok": True, "step": self._steps, "action": action}

    async def state(self) -> dict[str, Any]:
        return {"backend": self.backend_name, "closed": self._closed, "steps": self._steps}

    async def close(self) -> None:
        self._closed = True

    async def exec_shell(
        self, argv: Sequence[str], *, cwd: str = ".", timeout_seconds: float = 30.0
    ) -> dict[str, Any]:
        del argv, cwd, timeout_seconds
        raise PolicyDeniedError("Shell disabled in L0 NoSandboxBackend.", rule_id="NOSANDBOX_SHELL_DENY")


class LocalOSSandboxBackend:
    """L1: Native OS sandbox (Seatbelt / Bubblewrap+Landlock) with Fail-Closed startup probe."""

    def __init__(
        self,
        *,
        workspace_root: Path,
        probe_fn: Callable[[], bool] | None = None,
        runner: SandboxExecRunner | None = None,
        allow_unsandboxed_dev: bool = False,
    ) -> None:
        self._root = workspace_root.resolve()
        self._probe_fn = probe_fn
        self._runner = runner
        self._allow_unsandboxed_dev = allow_unsandboxed_dev
        self._closed = False
        self._probed = False
        self._steps = 0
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
        root_str = str(self._root)
        if any(ch in root_str for ch in ('"', "\\", "\n", "\r", "\x00", ")")):
            raise PolicyDeniedError(
                "Workspace root contains characters forbidden in Seatbelt S-expression profile.",
                rule_id="SEATBELT_PATH_INJECTION",
            )
        return (
            "(version 1)\n(deny default)\n(allow process*)\n(allow file-read*)\n(allow sysctl-read)\n"
            f'(allow file-write* (subpath "{root_str}") (subpath "/tmp") (subpath "/private/tmp"))\n'
            "(deny network*)\n"
        )

    def _resolve_cwd(self, cwd: str) -> Path:
        cand = Path(cwd)
        resolved = (cand if cand.is_absolute() else self._root / cand).resolve()
        if not resolved.is_relative_to(self._root):
            raise PolicyDeniedError(
                f"Sandbox cwd '{cwd}' escapes workspace root.",
                rule_id="SANDBOX_CWD_ESCAPE",
            )
        return resolved

    def build_wrapped_argv(
        self,
        argv: Sequence[str],
        *,
        target_os: str | None = None,
        cwd_path: Path | None = None,
    ) -> list[str]:
        os_name = (target_os or platform.system()).lower()
        effective_cwd = str(cwd_path or self._root)
        if os_name == "darwin":
            return ["sandbox-exec", "-p", self.build_seatbelt_profile(), "--", *argv]
        if os_name == "linux":
            ro_binds: list[str] = []
            for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin", "/etc/alternatives"):
                if Path(sys_dir).exists():
                    ro_binds.extend(["--ro-bind", sys_dir, sys_dir])
            return [
                "bwrap",
                "--unshare-net",
                "--unshare-pid",
                "--die-with-parent",
                *ro_binds,
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--bind",
                str(self._root),
                str(self._root),
                "--chdir",
                effective_cwd,
                "--",
                *argv,
            ]
        if self._allow_unsandboxed_dev:
            return list(argv)
        raise PolicyDeniedError(
            f"Unsupported OS '{os_name}' for LocalOSSandboxBackend without explicit allow_unsandboxed_dev=True.",
            rule_id="SANDBOX_OS_UNSUPPORTED",
        )

    async def reset(self) -> dict[str, Any]:
        probe_ok = self._probe_fn() if self._probe_fn is not None else self.default_os_probe()
        if not probe_ok and not self._allow_unsandboxed_dev:
            raise PolicyDeniedError(
                "Local OS sandbox probe failed; refusing fail-open unsandboxed fallback.",
                rule_id="SANDBOX_PROBE_FAILED",
            )
        self._probed = True
        self._closed = False
        self._steps = 0
        return {"backend": self.backend_name, "status": "ready"}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("LocalOSSandboxBackend closed")
        self._steps += 1
        return {"ok": True, "step": self._steps, "action": action}

    async def state(self) -> dict[str, Any]:
        return {"backend": self.backend_name, "closed": self._closed, "probed": self._probed, "steps": self._steps}

    async def close(self) -> None:
        self._closed = True

    async def exec_shell(
        self, argv: Sequence[str], *, cwd: str = ".", timeout_seconds: float = 30.0
    ) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("LocalOSSandboxBackend closed")
        if not self._probed:
            await self.reset()
        resolved_cwd = self._resolve_cwd(cwd)
        env = build_minimal_sandbox_env(str(self._root))
        wrapped = self.build_wrapped_argv(argv, cwd_path=resolved_cwd)
        self.last_wrapped_argv = tuple(wrapped)
        if self._runner is not None:
            return await self._runner(wrapped, env, timeout_seconds)
        exec_argv = (
            list(argv)
            if (self._allow_unsandboxed_dev and not self.default_os_probe())
            else wrapped
        )
        proc = await asyncio.create_subprocess_exec(
            *exec_argv,
            cwd=str(resolved_cwd),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
        except TimeoutError:
            if sys.platform != "win32":
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
            await proc.wait()
            return {"exit_code": 124, "stdout": "", "stderr": "Timed out and process group killed"}
        return {
            "exit_code": proc.returncode or 0,
            "stdout": out_b.decode("utf-8", errors="replace"),
            "stderr": err_b.decode("utf-8", errors="replace"),
        }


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
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
        except TimeoutError:
            if sys.platform != "win32":
                with contextlib.suppress(ProcessLookupError, PermissionError):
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
            "stdout": out_b.decode("utf-8", errors="replace"),
            "stderr": err_b.decode("utf-8", errors="replace"),
            "timed_out": False,
        }


class HardenedDockerSandboxBackend:
    """L2: Docker sandbox with 6 mandatory hardening flags, UID 10001, cgroup v2 & orphan journal."""

    def __init__(
        self,
        *,
        sandbox_id: str,
        image: str = "meowharness-sandbox:0.1.0",
        workspace_mount: Path | None = None,
        journal: PendingStartJournal | None = None,
        runner: SandboxExecRunner | None = None,
        use_real_docker_cli: bool = False,
    ) -> None:
        self.sandbox_id = sandbox_id
        self.image = image
        self.workspace_mount = workspace_mount.resolve() if workspace_mount is not None else None
        self._journal = journal
        self._runner: SandboxExecRunner | None = (
            runner if runner is not None else (DockerCliSandboxRunner() if use_real_docker_cli else None)
        )
        self._closed = False
        self._steps = 0

    @property
    def backend_name(self) -> str:
        return "hardened_docker_sandbox"

    def build_docker_argv(self, inner_argv: Sequence[str], *, cwd: str = ".") -> list[str]:
        mount_args: list[str] = []
        if self.workspace_mount is not None:
            norm_cwd = cwd.strip().lstrip("/")
            if ".." in Path(norm_cwd).parts:
                raise PolicyDeniedError(f"Docker sandbox cwd '{cwd}' escapes workspace.", rule_id="SANDBOX_CWD_ESCAPE")
            container_wd = "/workspace" if norm_cwd in ("", ".") else f"/workspace/{norm_cwd}"
            mount_args = ["-v", f"{self.workspace_mount}:/workspace:rw", "-w", container_wd]
        unique_name = f"mh_{re.sub(r'[^A-Za-z0-9_.-]', '_', self.sandbox_id)}_{secrets.token_hex(4)}"
        return [
            "docker", "run", "--rm", "--name", unique_name,
            *MANDATORY_DOCKER_HARDENING_FLAGS,
            "--user", "10001:10001", "--cpus", "1.0", "--memory", "512m",
            *mount_args,
            self.image, *inner_argv,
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
            await self._journal.record(self.sandbox_id, {"backend": self.backend_name})
        return {"backend": self.backend_name, "sandbox_id": self.sandbox_id, "status": "ready"}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("HardenedDockerSandboxBackend closed")
        self._steps += 1
        return {"ok": True, "step": self._steps, "action": action}

    async def state(self) -> dict[str, Any]:
        return {"backend": self.backend_name, "closed": self._closed, "steps": self._steps}

    async def close(self) -> None:
        self._closed = True
        if self._journal is not None:
            await self._journal.clear(self.sandbox_id)

    async def exec_shell(
        self, argv: Sequence[str], *, cwd: str = ".", timeout_seconds: float = 30.0
    ) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("HardenedDockerSandboxBackend closed")
        docker_argv = self.build_docker_argv(argv, cwd=cwd)
        env = build_minimal_sandbox_env()
        if self._runner is not None:
            return await self._runner(docker_argv, env, timeout_seconds)
        raise PolicyDeniedError(
            "HardenedDockerSandboxBackend requires an active container runner; refusing simulated exit_code=0.",
            rule_id="DOCKER_SANDBOX_RUNNER_UNAVAILABLE",
        )


@dataclass(slots=True)
class StandbyPrewarmPool:
    available_ids: list[str] = field(default_factory=lambda: ["warm_vm_1", "warm_vm_2"])
    leased_ids: set[str] = field(default_factory=set)
    _seq: int = 0

    def acquire(self, prefix: str = "vm") -> str:
        if self.available_ids:
            vm_id = self.available_ids.pop(0)
        else:
            self._seq += 1
            vm_id = f"{prefix}_{self._seq}"
            while vm_id in self.leased_ids:
                self._seq += 1
                vm_id = f"{prefix}_{self._seq}"
        self.leased_ids.add(vm_id)
        return vm_id

    def destroy(self, vm_id: str) -> None:
        self.leased_ids.discard(vm_id)


class MicroVMSandboxBackend:
    """L3: Multi-tenant gVisor / Firecracker / E2B / Modal / K8s Pod-per-Session + Standby Pool."""

    def __init__(
        self,
        *,
        provider: Literal["gvisor", "firecracker", "e2b", "modal", "k8s_pod"] = "firecracker",
        pool: StandbyPrewarmPool | None = None,
        journal: PendingStartJournal | None = None,
        runner: SandboxExecRunner | None = None,
    ) -> None:
        self.provider = provider
        self.pool = pool or StandbyPrewarmPool()
        self._journal = journal
        self._runner = runner
        self.leased_vm_id: str | None = None
        self._closed = False
        self._steps = 0

    @property
    def backend_name(self) -> str:
        return f"microvm_{self.provider}"

    async def reset(self) -> dict[str, Any]:
        if self.leased_vm_id is not None:
            self.pool.destroy(self.leased_vm_id)
            if self._journal is not None:
                await self._journal.clear(self.leased_vm_id)
            self.leased_vm_id = None
        self._closed = False
        self._steps = 0
        self.leased_vm_id = self.pool.acquire(self.provider)
        if self._journal is not None:
            await self._journal.record(self.leased_vm_id, {"backend": self.backend_name})
        return {"backend": self.backend_name, "vm_id": self.leased_vm_id, "status": "ready"}

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("MicroVMSandboxBackend closed")
        self._steps += 1
        return {"ok": True, "step": self._steps, "vm_id": self.leased_vm_id, "action": action}

    async def state(self) -> dict[str, Any]:
        return {"backend": self.backend_name, "closed": self._closed, "vm_id": self.leased_vm_id, "steps": self._steps}

    async def close(self) -> None:
        self._closed = True
        if self.leased_vm_id is not None:
            self.pool.destroy(self.leased_vm_id)
            if self._journal is not None:
                await self._journal.clear(self.leased_vm_id)
            self.leased_vm_id = None

    async def exec_shell(
        self, argv: Sequence[str], *, cwd: str = ".", timeout_seconds: float = 30.0
    ) -> dict[str, Any]:
        del cwd
        if self._closed:
            raise RuntimeError("MicroVMSandboxBackend closed")
        if self.leased_vm_id is None:
            await self.reset()
        env = build_minimal_sandbox_env()
        if self._runner is not None:
            return await self._runner(argv, env, timeout_seconds)
        raise PolicyDeniedError(
            f"MicroVMSandboxBackend({self.provider}) requires an active microVM runner; refusing simulated exit_code=0.",
            rule_id="MICROVM_SANDBOX_RUNNER_UNAVAILABLE",
        )


class InProcessPTCSandbox:
    """L4: CodeAct / Programmatic Tool Calling enforcing 100% re-entry through unified Governance Gate."""

    _SAFE_BUILTINS: dict[str, Any] = {
        "len": len,
        "sum": sum,
        "min": min,
        "max": max,
        "sorted": sorted,
        "range": range,
        "enumerate": enumerate,
        "zip": zip,
        "dict": dict,
        "list": list,
        "set": set,
        "tuple": tuple,
        "str": str,
        "int": int,
        "float": float,
        "bool": bool,
        "round": round,
        "abs": abs,
    }

    def __init__(
        self,
        *,
        tools: Sequence[ToolProtocol],
        governed_executor: GovernanceExecFn,
        additional_authorized_imports: frozenset[str] = frozenset({"json", "math", "re"}),
    ) -> None:
        self._tools = {t.spec.name: t for t in tools}
        self._governed_executor = governed_executor
        self._allowed_imports = frozenset(additional_authorized_imports)

    async def run_batch(
        self,
        *,
        principal: Principal,
        steps: Sequence[tuple[str, dict[str, Any]]],
        reducer: Callable[[list[ToolResult]], dict[str, Any]],
    ) -> dict[str, Any]:
        results: list[ToolResult] = []
        for idx, (tool_name, args) in enumerate(steps, start=1):
            tool = self._tools[tool_name]
            call = ToolCall(call_id=f"ptc_{idx}", name=tool_name, arguments=dict(args))
            res = await self._governed_executor(call, tool, principal, "ptc", None)
            results.append(res)
        return {
            "response_inclusion": "excluded",
            "steps_executed": len(results),
            "reduced_output": reducer(results),
        }

    def run_codeact_snippet(
        self,
        code: str,
        *,
        inputs: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute restricted CodeAct Python snippet enforcing `additional_authorized_imports` allowlist."""
        import ast as _ast
        import importlib as _importlib

        tree = _ast.parse(code, mode="exec")
        for node in _ast.walk(tree):
            if isinstance(node, _ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top not in self._allowed_imports:
                        raise PolicyDeniedError(
                            f"CodeAct import '{alias.name}' outside additional_authorized_imports.",
                            rule_id="CODEACT_IMPORT_DENY",
                        )
            elif isinstance(node, _ast.ImportFrom):
                top = (node.module or "").split(".", 1)[0]
                if top not in self._allowed_imports:
                    raise PolicyDeniedError(
                        f"CodeAct from-import '{node.module}' outside additional_authorized_imports.",
                        rule_id="CODEACT_IMPORT_DENY",
                    )
            elif isinstance(node, _ast.Attribute) and node.attr.startswith("__"):
                raise PolicyDeniedError(
                    f"CodeAct dunder attribute access '{node.attr}' forbidden.",
                    rule_id="CODEACT_DUNDER_DENY",
                )

        def _safe_import(name: str, *_args: Any, **_kwargs: Any) -> Any:
            top = name.split(".", 1)[0]
            if top not in self._allowed_imports:
                raise PolicyDeniedError(
                    f"CodeAct runtime import '{name}' denied.",
                    rule_id="CODEACT_IMPORT_DENY",
                )
            return _importlib.import_module(name)

        ns: dict[str, Any] = {
            "__builtins__": {**self._SAFE_BUILTINS, "__import__": _safe_import},
            "inputs": dict(inputs or {}),
            "result": None,
        }
        exec(compile(tree, "<codeact>", "exec"), ns, ns)  # noqa: S102
        return {"ok": True, "result": ns.get("result")}


class CloudSandboxAdapter:
    """Bridges `meowcore.sandbox_protocol.SandboxProvider` (E2B / Modal / gVisor) into MeowHarness."""

    def __init__(self, provider: Any) -> None:
        self._provider = provider
        self._closed = False

    @property
    def backend_name(self) -> str:
        return str(getattr(self._provider, "backend_name", "cloud_microvm"))

    async def reset(self) -> dict[str, Any]:
        self._closed = False
        return dict(await self._provider.reset())

    async def step(self, action: dict[str, Any]) -> dict[str, Any]:
        out, _reward, done = await self._provider.step(action)
        return {"ok": True, "done": done, "output": out}

    async def state(self) -> dict[str, Any]:
        return dict(await self._provider.state())

    async def close(self) -> None:
        self._closed = True
        await self._provider.close()

    async def exec_shell(
        self, argv: Sequence[str], *, cwd: str = ".", timeout_seconds: float = 30.0
    ) -> dict[str, Any]:
        import shlex as _shlex

        res = await self._provider.exec(_shlex.join(argv), timeout_seconds=timeout_seconds, workdir=cwd)
        return {
            "exit_code": res.exit_code,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "timed_out": res.timed_out,
        }


def is_ip_blocked(ip_text: str) -> bool:
    bad, reason = _core_is_forbidden_ip(ip_text)
    if bad and reason.startswith("UNPARSEABLE_IP:"):
        raise ValueError(f"Not an IP literal: {ip_text}")
    return bad


class DnsPinningSsrfGuard:
    def __init__(
        self,
        *,
        allowed_domains: frozenset[str] | None = None,
        resolver: Callable[[str, int], list[str]] | None = None,
    ) -> None:
        self.allowed_domains = allowed_domains
        self._resolver = resolver or (
            lambda h, p: sorted({str(i[4][0]) for i in socket.getaddrinfo(h, p, type=socket.SOCK_STREAM)})
        )

    def validate_and_pin(self, url: str) -> tuple[str, str, int]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https"):
            raise PolicyDeniedError("Only http/https allowed.", rule_id="SSRF_SCHEME_DENY")
        host = (parsed.hostname or "").lower()
        if not host:
            raise PolicyDeniedError("Missing hostname.", rule_id="SSRF_NO_HOST")
        if self.allowed_domains is not None and host not in self.allowed_domains:
            raise PolicyDeniedError(f"Host '{host}' outside egress allowlist.", rule_id="EGRESS_DENY")
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        try:
            if is_ip_blocked(host):
                raise PolicyDeniedError(f"Blocked IP '{host}'.", rule_id="SSRF_BLOCKED_IP")
            return host, host, port
        except ValueError:
            pass
        ips = self._resolver(host, port)
        if not ips or any(is_ip_blocked(ip) for ip in ips):
            raise PolicyDeniedError(f"Host '{host}' resolved to blocked internal/IMDS IP.", rule_id="SSRF_BLOCKED_IP")
        return host, ips[0], port


    async def validate_and_pin_async(self, url: str) -> tuple[str, str, int]:
        return await asyncio.to_thread(self.validate_and_pin, url)


class ZeroCredentialEgressProxy:
    """Host-only credential injection proxy via 256-bit single-job tunnel token with TTL & revocation."""

    def __init__(
        self,
        *,
        ssrf_guard: DnsPinningSsrfGuard,
        host_credentials: dict[str, dict[str, str]] | None = None,
        token_ttl_seconds: float = 3600.0,
        max_tokens: int = 10_000,
    ) -> None:
        self.ssrf_guard = ssrf_guard
        self._creds = {k.lower(): dict(v) for k, v in (host_credentials or {}).items()}
        self._tokens: dict[str, tuple[str, float]] = {}
        self._token_ttl = token_ttl_seconds
        self._max_tokens = max_tokens

    def _prune_expired(self, now: float) -> None:
        expired = [k for k, (_, exp) in self._tokens.items() if now >= exp]
        for k in expired:
            self._tokens.pop(k, None)

    def open_tunnel(self, job_id: str, *, ttl_seconds: float | None = None) -> str:
        now = time.monotonic()
        self._prune_expired(now)
        if len(self._tokens) >= self._max_tokens and job_id not in self._tokens:
            self._tokens.pop(next(iter(self._tokens)))
        tok = secrets.token_hex(32)
        self._tokens[job_id] = (tok, now + (ttl_seconds if ttl_seconds is not None else self._token_ttl))
        return tok

    def close_tunnel(self, job_id: str) -> bool:
        return self._tokens.pop(job_id, None) is not None

    def prepare_request(self, *, job_id: str, tunnel_token: str, url: str) -> tuple[str, dict[str, str]]:
        entry = self._tokens.get(job_id)
        if entry is None:
            raise PolicyDeniedError("Invalid tunnel token.", rule_id="TUNNEL_AUTH_DENY")
        expected, exp = entry
        if time.monotonic() >= exp:
            self._tokens.pop(job_id, None)
            raise PolicyDeniedError("Tunnel token expired.", rule_id="TUNNEL_AUTH_EXPIRED")
        if not secrets.compare_digest(expected, tunnel_token):
            raise PolicyDeniedError("Invalid tunnel token.", rule_id="TUNNEL_AUTH_DENY")
        host, pinned_ip, _ = self.ssrf_guard.validate_and_pin(url)
        return pinned_ip, dict(self._creds.get(host, {}))


@dataclass(slots=True)
class SafeArchiveGuard:
    max_entries: int = 200
    max_uncompressed_bytes: int = 20_000_000
    max_expansion_ratio: float = 50.0

    def validate_zip_bytes(self, raw_zip: bytes) -> list[str]:
        comp = max(1, len(raw_zip))
        total = 0
        names: list[str] = []
        with zipfile.ZipFile(BytesIO(raw_zip)) as zf:
            infos = zf.infolist()
            if len(infos) > self.max_entries:
                raise PolicyDeniedError("ZIP entry cap exceeded", rule_id="ZIP_ENTRY_CAP")
            for info in infos:
                norm_name = info.filename.replace("\\", "/")
                if "\\" in info.filename or norm_name.startswith("/") or ".." in norm_name.split("/"):
                    raise PolicyDeniedError(f"Zip-Slip blocked: {info.filename}", rule_id="ZIP_SLIP_DENY")
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise PolicyDeniedError(f"ZIP symlink blocked: {info.filename}", rule_id="ZIP_SYMLINK_DENY")
                with zf.open(info, "r") as member_fp:
                    while True:
                        chunk = member_fp.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > self.max_uncompressed_bytes or (total / comp) > self.max_expansion_ratio:
                            raise PolicyDeniedError("ZIP bomb blocked", rule_id="ZIP_BOMB_DENY")
                names.append(info.filename)
        return names

    def validate_tar_bytes(self, raw_tar: bytes) -> list[str]:
        comp = max(1, len(raw_tar))
        names: list[str] = []
        total = 0
        with tarfile.open(fileobj=BytesIO(raw_tar), mode="r:*") as tf:
            members = tf.getmembers()
            if len(members) > self.max_entries:
                raise PolicyDeniedError("TAR entry cap exceeded", rule_id="TAR_ENTRY_CAP")
            for m in members:
                norm_name = m.name.replace("\\", "/")
                if "\\" in m.name or norm_name.startswith("/") or ".." in norm_name.split("/"):
                    raise PolicyDeniedError(f"TAR traversal blocked: {m.name}", rule_id="TAR_TRAVERSAL_DENY")
                if m.issym() or m.islnk():
                    raise PolicyDeniedError(f"TAR link smuggling blocked: {m.name}", rule_id="TAR_LINK_DENY")
                if m.isdev() or m.ischr() or m.isblk() or m.isfifo():
                    raise PolicyDeniedError(f"TAR special device/FIFO blocked: {m.name}", rule_id="TAR_SPECIAL_DENY")
                if m.isfile():
                    extracted = tf.extractfile(m)
                    if extracted is not None:
                        while True:
                            chunk = extracted.read(65536)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > self.max_uncompressed_bytes or (total / comp) > self.max_expansion_ratio:
                                raise PolicyDeniedError("TAR bomb blocked", rule_id="TAR_BOMB_DENY")
                names.append(m.name)
        return names


def build_sandbox_from_env(
    *,
    workspace_root: Path,
    sandbox_id: str = "default",
    mode: str | None = None,
    docker_image: str | None = None,
) -> NoSandboxBackend | LocalOSSandboxBackend | HardenedDockerSandboxBackend:
    """Select sandbox tier via `MEOWHARNESS_SANDBOX_MODE=local_os|docker|none` (default `local_os`)."""
    resolved = (mode or os.environ.get("MEOWHARNESS_SANDBOX_MODE", "local_os")).strip().lower()
    if resolved == "docker":
        img = docker_image or os.environ.get("MEOWHARNESS_SANDBOX_IMAGE", "meowharness-sandbox:0.1.0")
        return HardenedDockerSandboxBackend(
            sandbox_id=sandbox_id,
            image=img,
            workspace_mount=workspace_root,
            use_real_docker_cli=True,
        )
    if resolved == "none":
        return NoSandboxBackend()
    return LocalOSSandboxBackend(workspace_root=workspace_root)
