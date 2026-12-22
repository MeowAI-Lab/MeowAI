"""Local Isolated Sandbox (Minimal 5-Var Env + Isolated $HOME + Bounded Stderr) & OS Native Spec Builder."""

from __future__ import annotations

import re
import tempfile
import uuid
from pathlib import Path

from meowhub.models import SandboxBackendKind
from meowhub.sandbox.base import ExecCommandResult, NetworkSandboxSession

# Blinko / Dify minimal env allowlist — NEVER inherit full host `os.environ` (fixes ADK LocalEnvironment leak!)
MINIMAL_SAFE_ENV_KEYS = frozenset({"PATH", "LANG", "LC_ALL", "TERM", "TZ"})


def build_minimal_sandbox_env(
    *,
    isolated_home: str,
    egress_proxy_url: str,
    bridge_public_key_env: dict[str, str],
    placeholders: dict[str, str],
    clear_pay_per_token_api_keys: bool = False,
) -> dict[str, str]:
    """Construct minimal zero-secret sandbox env with isolated `$HOME` (fixes OpenHands #3492)."""
    env: dict[str, str] = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "xterm-256color",
        "TZ": "UTC",
        "HOME": isolated_home,
        "XDG_CONFIG_HOME": f"{isolated_home}/.config",
        "CLAUDE_CONFIG_DIR": f"{isolated_home}/.claude",
        "CODEX_HOME": f"{isolated_home}/.codex",
        "HTTPS_PROXY": egress_proxy_url,
        "HTTP_PROXY": egress_proxy_url,
        "NO_PROXY": "",
    }
    env.update(bridge_public_key_env)
    env.update(placeholders)
    if clear_pay_per_token_api_keys:
        # Agno `_subscription.py` invariant: subscription runs MUST NOT silently fall back to API billing
        env.pop("ANTHROPIC_API_KEY", None)
        env.pop("OPENAI_API_KEY", None)
        env.pop("ANTHROPIC_BASE_URL", None)
    return env


def truncate_stderr_bounded(raw_stderr: bytes, max_bytes: int = 64 * 1024) -> tuple[str, bool]:
    """Cap CLI `stderr` cleanly so noisy subprocesses cannot OOM host gateway (fixes OpenAI Codex bridge)."""
    if len(raw_stderr) <= max_bytes:
        return raw_stderr.decode("utf-8", errors="replace"), False
    tail = raw_stderr[-max_bytes:]
    return "[TRUNCATED_STDERR]\n" + tail.decode("utf-8", errors="replace"), True


def create_local_isolated_sandbox(
    *,
    session_id: str,
    egress_proxy_url: str,
    bridge_public_key_env: dict[str, str],
    placeholders: dict[str, str],
    base_dir: str | None = None,
) -> tuple[NetworkSandboxSession, dict[str, str]]:
    """Provision a zero-Docker local sandbox with per-session workspace & isolated `$HOME`."""
    safe_sid = re.sub(r"[^A-Za-z0-9_-]", "_", session_id)[:64] or "sess"
    root = Path(base_dir or tempfile.mkdtemp(prefix=f"meowhub-{safe_sid}-")).resolve()
    ws = root / "workspace"
    home = root / "home"
    ws.mkdir(parents=True, exist_ok=True)
    home.mkdir(parents=True, exist_ok=True)

    env = build_minimal_sandbox_env(
        isolated_home=str(home),
        egress_proxy_url=egress_proxy_url,
        bridge_public_key_env=bridge_public_key_env,
        placeholders=placeholders,
    )
    sbx = NetworkSandboxSession(
        sandbox_id=f"sbx_loc_{uuid.uuid4().hex[:10]}",
        backend_kind=SandboxBackendKind.LOCAL_ISOLATED,
        workspace_dir=str(ws),
        isolated_home_dir=str(home),
        token_in_sandbox=False,  # Strictly placeholder-only!
        owned_by_gateway=True,
        injected_placeholders=dict(placeholders),
    )
    return sbx, env


def build_os_native_sandbox_spec(
    *,
    workspace_dir: str,
    isolated_home: str,
    ro_credential_token_file: str | None = None,
) -> dict[str, object]:
    """Generate hardened Linux Bubblewrap + Fail-Closed Landlock + PR_SET_DUMPABLE=0 / macOS Seatbelt spec.

    Explicitly fixes AgentScope's Bubblewrap `share_net=True` bug (`--unshare-net` is mandatory!)
    and Dify's `BestEffort` Landlock pitfall (`landlock_best_effort=False`).
    """
    bwrap_args = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",  # HARD INVARIANT: never share host netns!
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/usr",
        "/usr",
        "--bind",
        workspace_dir,
        "/workspace",
        "--bind",
        isolated_home,
        "/home/sandbox",
        "--chdir",
        "/workspace",
    ]
    if ro_credential_token_file:
        bwrap_args.extend(["--ro-bind", ro_credential_token_file, "/run/meowhub/token"])

    if any(ch in workspace_dir for ch in ('"', "\\", "\n", "\r", "\x00", ")")):
        raise ValueError("SEATBELT_PATH_INJECTION: workspace_dir contains forbidden characters")
    return {
        "linux_bwrap_argv": bwrap_args,
        "landlock_fail_closed": True,
        "landlock_best_effort": False,
        "pr_set_dumpable": 0,  # Defeats same-UID /proc/<pid>/mem ptrace
        "macos_seatbelt_profile": (
            "(version 1)\n(deny default)\n"
            f'(allow file-read* file-write* (subpath "{workspace_dir}"))\n'
            "(deny network*)\n"
        ),
        "token_in_sandbox": False,
    }


def make_bounded_exec_result(exit_code: int, stdout: bytes, stderr: bytes, max_stderr: int = 65536) -> ExecCommandResult:
    err_text, trunc = truncate_stderr_bounded(stderr, max_bytes=max_stderr)
    return ExecCommandResult(
        exit_code=exit_code,
        stdout=stdout.decode("utf-8", errors="replace"),
        stderr=err_text,
        stderr_truncated=trunc,
    )
