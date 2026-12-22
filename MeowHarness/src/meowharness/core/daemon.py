"""Optional Always-On Daemon: Heartbeat, Cron (dry_run=True), Zero-Polling Inbox & ToolOffload."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any

from meowharness.domain.errors import PolicyDeniedError
from meowharness.domain.models import PermissionTier
from meowharness.domain.ports import ClockPort, SystemClock


@dataclass(slots=True)
class AsyncDaemonInbox:
    """Zero-polling event-driven inbox (asyncio.Event wakeup + inline drain)."""

    _event: asyncio.Event = field(default_factory=asyncio.Event)
    _items: list[dict[str, Any]] = field(default_factory=list)
    max_items: int = 1000

    def push(self, item: dict[str, Any]) -> None:
        if len(self._items) >= self.max_items:
            del self._items[: len(self._items) - self.max_items + 1]
        self._items.append(dict(item))
        self._event.set()

    async def wait_and_drain(self, *, timeout_seconds: float = 1.0) -> list[dict[str, Any]]:
        try:
            await asyncio.wait_for(self._event.wait(), timeout=timeout_seconds)
        except TimeoutError:
            return []
        self._event.clear()
        drained = list(self._items)
        self._items.clear()
        return drained


@dataclass(slots=True)
class ToolOffloadManager:
    """Offloads slow tools (>threshold_seconds) to background tasks; notifies via <task_notification>."""

    inbox: AsyncDaemonInbox
    offload_threshold_seconds: float = 10.0
    _tasks: dict[str, asyncio.Task[Any]] = field(default_factory=dict)

    async def run_or_offload(
        self,
        *,
        task_id: str,
        tool_name: str,
        coro_fn: Callable[[], Coroutine[Any, Any, Any]],
    ) -> dict[str, Any]:
        task: asyncio.Task[Any] = asyncio.create_task(coro_fn())
        try:
            res = await asyncio.wait_for(asyncio.shield(task), timeout=self.offload_threshold_seconds)
            return {"offloaded": False, "result": res}
        except TimeoutError:
            self._tasks[task_id] = task

            def _on_done(done_t: asyncio.Task[Any]) -> None:
                self._tasks.pop(task_id, None)
                if done_t.cancelled():
                    payload: Any = {"status": "cancelled"}
                elif done_t.exception() is not None:
                    payload = {"status": "failed", "error": str(done_t.exception())}
                else:
                    payload = {"status": "completed", "result": done_t.result()}
                # Never reuse tool_use_id — emit standalone <task_notification> to inbox!
                self.inbox.push(
                    {
                        "type": "task_notification",
                        "task_id": task_id,
                        "tool_name": tool_name,
                        "notification": f"<task_notification task_id=\"{task_id}\" tool=\"{tool_name}\">{payload}</task_notification>",
                    }
                )

            task.add_done_callback(_on_done)
            return {"offloaded": True, "task_id": task_id, "status": "running_in_background"}


@dataclass(slots=True)
class AlwaysOnDaemon:
    """Optional proactive always-on harness daemon (Heartbeat + Cron dual guard + Inbox)."""

    clock: ClockPort = field(default_factory=SystemClock)
    server_credentials_configured: bool = False
    heartbeat_interval_seconds: float = 30.0
    heartbeat_ticks: int = 0
    last_fired: dict[str, float] = field(default_factory=dict)
    inbox: AsyncDaemonInbox = field(default_factory=AsyncDaemonInbox)

    def tick_heartbeat(self) -> dict[str, Any]:
        self.heartbeat_ticks += 1
        return {
            "tick": self.heartbeat_ticks,
            "timestamp_utc": self.clock.now_utc().isoformat(),
        }

    def trigger_cron_job(
        self,
        *,
        job_id: str,
        tier: PermissionTier,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Dual guard: L2 forbidden in unattended cron; real send requires dry_run=False AND server creds."""
        if tier in (PermissionTier.L2_HIGH_RISK_WRITE, PermissionTier.L3_FORBIDDEN):
            raise PolicyDeniedError(
                f"Unattended cron '{job_id}' cannot run {tier.value} mutations.",
                rule_id="CRON_L2_FORBIDDEN",
            )
        if dry_run:
            if len(self.last_fired) >= 10_000 and job_id not in self.last_fired:
                self.last_fired.pop(next(iter(self.last_fired)))
            self.last_fired[job_id] = self.clock.monotonic_seconds()
            return {"job_id": job_id, "dry_run": True, "real_send": False}
        if not self.server_credentials_configured:
            raise PolicyDeniedError(
                f"Cron '{job_id}' needs server credentials when dry_run=False.",
                rule_id="CRON_MISSING_CREDS",
            )
        if len(self.last_fired) >= 10_000 and job_id not in self.last_fired:
            self.last_fired.pop(next(iter(self.last_fired)))
        self.last_fired[job_id] = self.clock.monotonic_seconds()
        return {"job_id": job_id, "dry_run": False, "real_send": True}
