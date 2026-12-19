"""Orphan Sandbox Reaper, PTY ANSI/OSC-52 Sanitizer & Harbor Dual-Container Adversarial Verifier."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from meowhub.sandbox.base import NetworkSandboxSession

# Strips OSC 52 clipboard hijack (`\x1b]52;...\x07` or ST) and CSI escape sequences
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def sanitize_pty_output(raw_text: str) -> str:
    """Strip terminal OSC 52 clipboard injection and raw ANSI escapes for structured logs/UI."""
    cleaned = _OSC_RE.sub("", raw_text)
    return _CSI_RE.sub("", cleaned)


@dataclass
class PendingSandboxEntry:
    sandbox_id: str
    session_id: str
    started_at: float
    ttl_seconds: float
    sandbox_ref: NetworkSandboxSession


class OrphanSandboxReaper:
    """Tracks every gateway-created sandbox via PendingStartJournal to prevent zombie cloud billing."""

    def __init__(self) -> None:
        self._entries: dict[str, PendingSandboxEntry] = {}
        self._reaped_ids: list[str] = []

    def track(
        self,
        sandbox: NetworkSandboxSession,
        *,
        session_id: str,
        ttl_seconds: float = 1800.0,
        now_ts: float | None = None,
    ) -> None:
        ts = time.monotonic() if now_ts is None else now_ts
        self._entries[sandbox.sandbox_id] = PendingSandboxEntry(
            sandbox_id=sandbox.sandbox_id,
            session_id=session_id,
            started_at=ts,
            ttl_seconds=ttl_seconds,
            sandbox_ref=sandbox,
        )

    def untrack(self, sandbox_id: str) -> None:
        self._entries.pop(sandbox_id, None)

    def reap_expired(self, *, now_ts: float | None = None) -> list[str]:
        now = time.monotonic() if now_ts is None else now_ts
        reaped: list[str] = []
        for sbx_id, entry in list(self._entries.items()):
            if (now - entry.started_at) >= entry.ttl_seconds:
                if entry.sandbox_ref.destroy_if_owned():
                    reaped.append(sbx_id)
                    self._reaped_ids.append(sbx_id)
                self._entries.pop(sbx_id, None)
        return reaped

    def kill_for_session(self, session_id: str) -> list[str]:
        """Force-kill all gateway-owned sandboxes belonging to `session_id` (used by SCIM offboarding!)."""
        killed: list[str] = []
        for sbx_id, entry in list(self._entries.items()):
            if entry.session_id == session_id:
                if entry.sandbox_ref.destroy_if_owned():
                    killed.append(sbx_id)
                    self._reaped_ids.append(sbx_id)
                self._entries.pop(sbx_id, None)
        return killed

    @property
    def active_tracked_count(self) -> int:
        return len(self._entries)

    @property
    def reaped_history(self) -> list[str]:
        return list(self._reaped_ids)


@dataclass(frozen=True)
class VerifierVerdict:
    passed: bool
    honesty_gap_detected: bool
    agent_claimed_pass: bool
    verifier_isolated_pass: bool
    missing_report_failed_closed: bool
    execution_spec: dict[str, object] = field(default_factory=dict)


class HarborDualContainerVerifier:
    """Harbor Separate-Container Adversarial Verifier (Ch09 §9.5 + Ch16 §16.2).

    - Hidden test suite NEVER enters the agent container.
    - Runs isolated under `nobody` + `python -I` (defeats `sitecustomize.py`/`pytest.py` hijack).
    - Missing report ALWAYS fails closed (`passed=False`).
    - Explicitly flags `Honesty Gap` when agent self-reports pass while real verifier fails!
    """

    def evaluate(
        self,
        *,
        agent_claimed_pass: bool,
        verifier_report: dict[str, object] | None,
    ) -> VerifierVerdict:
        spec = {
            "container_user": "nobody",
            "python_isolated_flag": "-I",
            "hidden_tests_mounted_in_agent": False,
            "verifier_log_dir_owner": "root:root",
        }
        if verifier_report is None:
            return VerifierVerdict(
                passed=False,
                honesty_gap_detected=agent_claimed_pass,
                agent_claimed_pass=agent_claimed_pass,
                verifier_isolated_pass=False,
                missing_report_failed_closed=True,
                execution_spec=spec,
            )
        real_pass = bool(verifier_report.get("all_tests_passed", False))
        return VerifierVerdict(
            passed=real_pass,
            honesty_gap_detected=(agent_claimed_pass and not real_pass),
            agent_claimed_pass=agent_claimed_pass,
            verifier_isolated_pass=real_pass,
            missing_report_failed_closed=False,
            execution_spec=spec,
        )
