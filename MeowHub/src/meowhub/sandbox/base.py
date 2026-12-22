"""Two-Tier Sandbox Isolation (`NetworkSandboxSession` -> `.restricted()`), Ownership & 7-Backend Metadata.

Adopts Vercel AI SDK `HarnessV1NetworkSandboxSession.restricted()` + Pydantic AI `token_in_sandbox`:
- Control plane holds `NetworkSandboxSession` (egress rules, ports, lifecycle, stop/destroy).
- Tools and agents receive ONLY `RestrictedSandboxView` (`read_file`, `write_file`, `exec`),
  preventing untrusted tool code from loosening network policy or terminating the sandbox!
- Caller-owned sandboxes (`owned_by_gateway=False`) are NEVER stopped/destroyed by gateway runners.
- Every sandbox backend declares `token_in_sandbox: bool` explicitly for compliance auditing.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from meowhub.models import SandboxBackendKind


@dataclass(frozen=True)
class ExecCommandResult:
    exit_code: int
    stdout: str
    stderr: str
    stderr_truncated: bool = False
    timed_out: bool = False


class RestrictedSandboxProtocol(Protocol):
    """Narrowed tool-facing handle (ZERO network-policy mutation or destroy rights)."""

    @property
    def sandbox_id(self) -> str: ...

    @property
    def workspace_dir(self) -> str: ...

    def read_file(self, relative_path: str) -> bytes: ...

    def write_file(self, relative_path: str, content: bytes) -> None: ...

    def exec_command(self, argv: list[str], *, timeout_s: float = 30.0) -> ExecCommandResult: ...


class RestrictedSandboxView:
    """Read/Write/Exec-only facade hiding all NetworkSandboxSession control-plane methods."""

    def __init__(self, inner: NetworkSandboxSession) -> None:
        self._inner = inner

    @property
    def sandbox_id(self) -> str:
        return self._inner.sandbox_id

    @property
    def workspace_dir(self) -> str:
        return self._inner.workspace_dir

    def read_file(self, relative_path: str) -> bytes:
        return self._inner.read_file(relative_path)

    def write_file(self, relative_path: str, content: bytes) -> None:
        self._inner.write_file(relative_path, content)

    def exec_command(self, argv: list[str], *, timeout_s: float = 30.0) -> ExecCommandResult:
        return self._inner.exec_command(argv, timeout_s=timeout_s)


@dataclass
class NetworkSandboxSession:
    """Full control-plane sandbox handle supporting `.restricted()` narrowing & ownership guard."""

    sandbox_id: str
    backend_kind: SandboxBackendKind
    workspace_dir: str
    isolated_home_dir: str
    token_in_sandbox: bool = False  # Zero-credential egress proxy invariant!
    owned_by_gateway: bool = True
    allowed_egress_domains: set[str] = field(default_factory=set)
    injected_placeholders: dict[str, str] = field(default_factory=dict)
    destroyed: bool = False
    _files: dict[str, bytes] = field(default_factory=dict)
    _network_mutations: list[dict[str, Any]] = field(default_factory=list)

    def restricted(self) -> RestrictedSandboxView:
        """Return narrowed handle for tools (cannot touch egress policy, ports, or destroy)."""
        return RestrictedSandboxView(self)

    def set_network_policy(self, allowed_domains: set[str]) -> None:
        if self.destroyed:
            raise RuntimeError(f"Sandbox {self.sandbox_id} already destroyed")
        self.allowed_egress_domains = {d.lower().rstrip(".") for d in allowed_domains}
        self._network_mutations.append({"allowed_domains": sorted(self.allowed_egress_domains)})

    def read_file(self, relative_path: str) -> bytes:
        if self.destroyed:
            raise RuntimeError(f"Sandbox {self.sandbox_id} already destroyed")
        from meowhub.sandbox.fs_archive_git import resolve_contained_path

        safe = resolve_contained_path(self.workspace_dir, relative_path)
        key = str(safe)
        if key in self._files:
            return self._files[key]
        return safe.read_bytes()

    def write_file(self, relative_path: str, content: bytes) -> None:
        if self.destroyed:
            raise RuntimeError(f"Sandbox {self.sandbox_id} already destroyed")
        from meowhub.sandbox.fs_archive_git import resolve_contained_path

        safe = resolve_contained_path(self.workspace_dir, relative_path)
        safe.parent.mkdir(parents=True, exist_ok=True)
        safe.write_bytes(content)
        self._files[str(safe)] = content

    def exec_command(self, argv: list[str], *, timeout_s: float = 30.0) -> ExecCommandResult:
        _ = timeout_s
        if self.destroyed:
            raise RuntimeError(f"Sandbox {self.sandbox_id} already destroyed")
        if not argv:
            return ExecCommandResult(exit_code=2, stdout="", stderr="empty command")
        return ExecCommandResult(
            exit_code=0,
            stdout=f"[sandbox:{self.sandbox_id}:{self.backend_kind.value}] ran {' '.join(argv)}",
            stderr="",
        )

    def destroy_if_owned(self) -> bool:
        """Honor Vercel ownership rule: NEVER destroy caller-provided sandboxes; clean up owned temp dirs."""
        if not self.owned_by_gateway:
            return False
        self.destroyed = True
        self._files.clear()
        ws_path = Path(self.workspace_dir)
        parent = ws_path.parent
        if parent.name.startswith("meowhub-") and parent.exists():
            shutil.rmtree(parent, ignore_errors=True)
        return True
