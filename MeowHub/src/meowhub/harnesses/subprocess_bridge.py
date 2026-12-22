"""Wave 4 P9: Real External CLI Subprocess Streaming Bridge (Claude Code / Codex / Gemini CLI / ACP).

Spawns real external CLI binaries inside isolated temp `$HOME` with:
- Scrubbed host environment (zero host API keys enter child processes; only `meowhc_*` placeholders + `:8041` proxy URL).
- BatBadBut (CVE-2024-27980) `.bat`/`.cmd` executable block.
- Bounded stderr capture (64 KiB hard cap) preventing memory exhaustion.
- Hard turn timeout with POSIX process-group kill (`os.killpg(..., SIGKILL)`).
- Real async stdout NDJSON / plain-text parser mapping child events onto canonical `HarnessEventFrame`s.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shutil
import signal
import sys
import tempfile
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from meowhub.config import ManagedHardLocks
from meowhub.crypto.bridge_auth import HostBridgeKeyPair
from meowhub.harnesses.base import (
    BaseHarnessV1Adapter,
    HarnessCapabilityError,
    HarnessSessionHandle,
    resolve_native_permission_config,
)
from meowhub.models import CommonToolName, HarnessEventFrame, HarnessKind, UnifiedPermissionTier
from meowhub.sandbox.base import RestrictedSandboxView

_SECRET_ENV_SUBSTRINGS = (
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "CREDENTIAL",
    "PRIVATE_KEY",
)


def build_scrubbed_cli_env(
    *,
    isolated_home: Path,
    egress_proxy_url: str | None = None,
    placeholder_env: dict[str, str] | None = None,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build a scrubbed zero-secret child env with isolated `$HOME` and optional `:8041` egress proxy."""
    src = base_env if base_env is not None else dict(os.environ)
    clean: dict[str, str] = {
        "PATH": src.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(isolated_home),
        "XDG_CONFIG_HOME": str(isolated_home / ".config"),
        "XDG_CACHE_HOME": str(isolated_home / ".cache"),
    }
    if egress_proxy_url:
        clean["HTTP_PROXY"] = egress_proxy_url
        clean["HTTPS_PROXY"] = egress_proxy_url
        clean["NO_PROXY"] = "127.0.0.1,localhost"
    for k, v in (placeholder_env or {}).items():
        # Only allow explicit non-secret placeholders (`meowhc_*`), MEOWHUB_TUNNEL_TOKEN, or non-sensitive config vars
        upper_k = k.upper()
        if upper_k == "MEOWHUB_TUNNEL_TOKEN":
            clean[k] = v
            continue
        if any(s in upper_k for s in _SECRET_ENV_SUBSTRINGS) and not v.startswith("meowhc_"):
            raise HarnessCapabilityError(
                f"ZERO_SECRET_VIOLATION: refusing to inject raw secret into CLI env var '{k}'"
            )
        clean[k] = v
    return clean


@dataclass(frozen=True, slots=True)
class CliLaunchSpec:
    harness_kind: HarnessKind
    executable: str
    base_args: tuple[str, ...] = ()
    prompt_flag: str | None = "-p"
    workdir: Path | None = None
    egress_proxy_url: str | None = "http://127.0.0.1:8041"
    placeholder_env: dict[str, str] = field(default_factory=dict)
    timeout_seconds: float = 120.0
    max_stderr_bytes: int = 65_536
    max_stdout_line_bytes: int = 8 * 1024 * 1024  # 8 MiB Codex NDJSON line limit


class SubprocessCliHarnessBridge(BaseHarnessV1Adapter):
    """Real subprocess streaming bridge conforming 100% to `BaseHarnessV1Adapter`."""

    supports_builtin_approvals = True
    supports_manual_compaction = False
    supports_lossless_suspend = True
    builtin_tool_map = {
        CommonToolName.READ: "read",
        CommonToolName.WRITE: "write",
        CommonToolName.EDIT: "edit",
        CommonToolName.BASH: "bash",
        CommonToolName.GREP: "grep",
        CommonToolName.GLOB: "glob",
        CommonToolName.WEB_SEARCH: "web_search",
        CommonToolName.ASK_USER_QUESTIONS: "ask_user",
    }

    def __init__(self, spec: CliLaunchSpec) -> None:
        self.spec = spec
        self.harness_kind = spec.harness_kind

    def _resolve_executable(self) -> str:
        exe = self.spec.executable
        lower = exe.lower()
        if lower.endswith(".bat") or lower.endswith(".cmd"):
            raise HarnessCapabilityError(f"BATBADBUT_BLOCKED: refusing batch executable '{exe}'")
        if os.path.isabs(exe) and os.path.exists(exe):
            return exe
        found = shutil.which(exe)
        if found is None:
            raise HarnessCapabilityError(
                f"CLI_EXECUTABLE_NOT_FOUND: '{exe}' not found on PATH for {self.harness_kind.value}"
            )
        return found

    def build_command(self, prompt: str) -> list[str]:
        exe = self._resolve_executable()
        cmd = [exe, *self.spec.base_args]
        if self.spec.prompt_flag is not None:
            cmd.extend([self.spec.prompt_flag, prompt])
        else:
            cmd.append(prompt)
        return cmd

    async def do_start(
        self,
        *,
        session_id: str,
        permission_tier: UnifiedPermissionTier,
        managed_locks: ManagedHardLocks,
        restricted_sandbox: RestrictedSandboxView,
        host_keypair: HostBridgeKeyPair,
        model_id: str,
        trusted_rules_prompt: str,
    ) -> HarnessSessionHandle:
        native_perm = resolve_native_permission_config(
            harness_kind=self.harness_kind,
            requested_tier=permission_tier,
            managed_locks=managed_locks,
        )
        handle = HarnessSessionHandle(
            session_id=session_id,
            harness_kind=self.harness_kind,
            permission_tier=permission_tier,
            native_permission_config=native_perm,
            restricted_sandbox=restricted_sandbox,
            active_model=model_id or f"{self.harness_kind.value}-cli",
            extra_meta={
                "executable": self.spec.executable,
                "egress_proxy_url": self.spec.egress_proxy_url,
                "rules_chars": len(trusted_rules_prompt),
            },
        )
        self.handshake_ed25519_bridge(host_keypair=host_keypair, handle=handle)
        return handle

    async def do_prompt_turn(
        self,
        handle: HarnessSessionHandle,
        *,
        prompt: str,
    ) -> list[HarnessEventFrame]:
        if not handle.bridge_hello_received:
            raise HarnessCapabilityError("Cannot send prompt before Ed25519 bridge-hello")

        cmd = self.build_command(prompt)
        item_id = f"cli_{uuid.uuid4().hex[:10]}"
        events: list[HarnessEventFrame] = [
            handle.emit(
                "item_started",
                {"item_id": item_id, "harness": self.harness_kind.value, "executable": self.spec.executable},
            )
        ]

        safe_sid = re.sub(r"[^A-Za-z0-9_-]", "_", handle.session_id)[:64] or "sess"
        isolated_home = Path(tempfile.mkdtemp(prefix=f"meowhub_cli_{safe_sid}_"))
        try:
            env = build_scrubbed_cli_env(
                isolated_home=isolated_home,
                egress_proxy_url=self.spec.egress_proxy_url,
                placeholder_env=self.spec.placeholder_env,
            )
            cwd_str = str(self.spec.workdir.resolve()) if self.spec.workdir is not None else str(isolated_home)
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=cwd_str,
                env=env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=self.spec.max_stdout_line_bytes,
                start_new_session=True,
            )

            stderr_buf = bytearray()

            async def _drain_stderr() -> None:
                assert proc.stderr is not None
                while True:
                    chunk = await proc.stderr.read(4096)
                    if not chunk:
                        break
                    remaining = self.spec.max_stderr_bytes - len(stderr_buf)
                    if remaining > 0:
                        stderr_buf.extend(chunk[:remaining])

            async def _read_stdout() -> None:
                assert proc.stdout is not None
                while True:
                    raw_line = await proc.stdout.readline()
                    if not raw_line:
                        break
                    text_line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    if not text_line:
                        continue
                    events.append(self._map_stdout_line(handle, item_id, text_line))

            try:
                await asyncio.wait_for(
                    asyncio.gather(_read_stdout(), _drain_stderr(), proc.wait()),
                    timeout=self.spec.timeout_seconds,
                )
            except TimeoutError:
                if sys.platform != "win32":
                    with contextlib.suppress(ProcessLookupError, PermissionError):
                        os.killpg(proc.pid, signal.SIGKILL)
                else:
                    proc.kill()
                await proc.wait()
                events.append(
                    handle.emit(
                        "error",
                        {
                            "item_id": item_id,
                            "code": "CLI_TURN_TIMEOUT",
                            "detail": f"CLI subprocess exceeded {self.spec.timeout_seconds}s and was killed.",
                        },
                    )
                )
                return events

            rc = proc.returncode if proc.returncode is not None else 0
            if rc != 0:
                stderr_text = stderr_buf.decode("utf-8", errors="replace")
                events.append(
                    handle.emit(
                        "error",
                        {
                            "item_id": item_id,
                            "code": "CLI_NONZERO_EXIT",
                            "exit_code": rc,
                            "stderr": stderr_text,
                            "stderr_bytes": len(stderr_buf),
                        },
                    )
                )
            return events
        finally:
            await asyncio.to_thread(shutil.rmtree, isolated_home, True)

    @staticmethod
    def _map_stdout_line(
        handle: HarnessSessionHandle,
        item_id: str,
        line: str,
    ) -> HarnessEventFrame:
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return handle.emit("delta", {"item_id": item_id, "kind": "text", "content": line})

        if not isinstance(obj, dict):
            return handle.emit("delta", {"item_id": item_id, "kind": "text", "content": line})

        ev_type = str(obj.get("type", "")).lower()
        if ev_type in ("tool_use", "tool_call"):
            return handle.emit(
                "tool_call",
                {
                    "item_id": item_id,
                    "tool_name": str(obj.get("name", obj.get("tool_name", "unknown"))),
                    "args": obj.get("input", obj.get("args", {})),
                },
            )
        if ev_type == "file_change":
            return handle.emit("file_change", {"item_id": item_id, **obj})
        if ev_type == "error":
            return handle.emit("error", {"item_id": item_id, **obj})
        content = obj.get("content") or obj.get("text") or obj.get("result") or line
        return handle.emit("delta", {"item_id": item_id, "kind": "text", "content": str(content)})


def build_cli_bridge_for_harness(
    harness_kind: HarnessKind,
    *,
    workdir: Path | None = None,
    egress_proxy_url: str | None = "http://127.0.0.1:8041",
    placeholder_env: dict[str, str] | None = None,
    extra_args: Sequence[str] = (),
    timeout_seconds: float = 120.0,
) -> SubprocessCliHarnessBridge:
    """Factory creating real CLI subprocess bridges for Claude Code, Codex, Gemini CLI, or ACP."""
    defaults: dict[HarnessKind, tuple[str, tuple[str, ...], str | None]] = {
        HarnessKind.CLAUDE_CODE: (
            "claude",
            ("--output-format=stream-json", "--verbose", "--setting-sources=project"),
            "-p",
        ),
        HarnessKind.CODEX: ("codex", ("exec", "--json"), None),
        HarnessKind.GEMINI_CLI: ("gemini", ("--output-format=stream-json",), "-p"),
        HarnessKind.ACP_OPENHANDS: ("openhands", ("--headless",), "-t"),
    }
    if harness_kind not in defaults:
        raise ValueError(f"UNSUPPORTED_CLI_HARNESS:{harness_kind}")
    exe, args, flag = defaults[harness_kind]
    spec = CliLaunchSpec(
        harness_kind=harness_kind,
        executable=exe,
        base_args=(*args, *extra_args),
        prompt_flag=flag,
        workdir=workdir,
        egress_proxy_url=egress_proxy_url,
        placeholder_env=dict(placeholder_env or {}),
        timeout_seconds=timeout_seconds,
    )
    return SubprocessCliHarnessBridge(spec)
