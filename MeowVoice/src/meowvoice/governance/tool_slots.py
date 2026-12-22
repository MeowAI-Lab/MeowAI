"""Async Non-Blocking Concurrent Tool Slots & DeliveryFloor Control (Pydantic AI + CrewAI + Ch13).

Guarantees:
- Background tool calls execute concurrently without freezing the realtime audio loop
- Calls exceeding `filler_delay_ms=1200` emit natural spoken filler phrases
- Approval suspension calls `give_back()` to release `max_tool_concurrency` slot while waiting for
  human approval, then calls `take_back_if_approved()` upon resume (prevents slot deadlock!)
- Results respect `DeliveryFloor`: `URGENT` results interrupt/announce immediately; `NORMAL`
  results queue safely until foreground user/assistant audio turn is idle!
"""

from __future__ import annotations

import asyncio
import contextlib
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from meowvoice.models import ToolPriority


@dataclass(frozen=True)
class ToolDeliveryItem:
    tool_call_id: str
    tool_name: str
    priority: ToolPriority
    spoken_summary: str
    raw_result: dict[str, Any]
    interrupted_foreground: bool


class DeliveryFloor:
    """Turn-floor coordinator preventing non-urgent background results from interrupting active speech."""

    def __init__(self) -> None:
        self._foreground_busy: bool = False
        self._pending_normal: deque[ToolDeliveryItem] = deque(maxlen=512)
        self._delivered: deque[ToolDeliveryItem] = deque(maxlen=512)

    def set_foreground_busy(self, busy: bool) -> list[ToolDeliveryItem]:
        """Update foreground busy state; when transitioning to idle, flush queued NORMAL items."""
        self._foreground_busy = busy
        if not busy:
            flushed: list[ToolDeliveryItem] = []
            while self._pending_normal:
                item = self._pending_normal.popleft()
                self._delivered.append(item)
                flushed.append(item)
            return flushed
        return []

    def submit_result(
        self,
        *,
        tool_call_id: str,
        tool_name: str,
        priority: ToolPriority,
        spoken_summary: str,
        raw_result: dict[str, Any],
    ) -> tuple[bool, ToolDeliveryItem]:
        """Submit completed tool output.

        Returns `(deliver_now, item)`:
        - `URGENT` delivers immediately even if foreground is busy.
        - `NORMAL` queues when foreground is busy and flushes cleanly once idle.
        """
        if priority == ToolPriority.URGENT or not self._foreground_busy:
            item = ToolDeliveryItem(
                tool_call_id=tool_call_id,
                tool_name=tool_name,
                priority=priority,
                spoken_summary=spoken_summary,
                raw_result=raw_result,
                interrupted_foreground=(priority == ToolPriority.URGENT and self._foreground_busy),
            )
            self._delivered.append(item)
            return True, item

        queued = ToolDeliveryItem(
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            priority=priority,
            spoken_summary=spoken_summary,
            raw_result=raw_result,
            interrupted_foreground=False,
        )
        self._pending_normal.append(queued)
        return False, queued

    @property
    def pending_count(self) -> int:
        return len(self._pending_normal)

    @property
    def delivered_items(self) -> list[ToolDeliveryItem]:
        return list(self._delivered)


class ConcurrentToolSlotPool:
    """Bounded concurrency tool pool with approval slot give-back and 1.2s filler trigger."""

    def __init__(self, max_concurrency: int = 4, filler_delay_ms: int = 1200) -> None:
        self.max_concurrency = max(1, max_concurrency)
        self.filler_delay_ms = filler_delay_ms
        self._semaphore = asyncio.Semaphore(self.max_concurrency)
        self._active_slots: set[str] = set()
        self._suspended_for_approval: set[str] = set()
        self.floor = DeliveryFloor()
        self.emitted_fillers: list[str] = []

    async def acquire(self, tool_call_id: str) -> None:
        await self._semaphore.acquire()
        self._active_slots.add(tool_call_id)

    def release(self, tool_call_id: str) -> None:
        if tool_call_id in self._active_slots:
            self._active_slots.remove(tool_call_id)
            self._semaphore.release()

    def give_back_for_approval(self, tool_call_id: str) -> bool:
        """Release concurrency slot while awaiting human HITL approval (Pydantic AI pattern)."""
        if tool_call_id not in self._active_slots:
            return False
        self._active_slots.remove(tool_call_id)
        self._suspended_for_approval.add(tool_call_id)
        self._semaphore.release()
        return True

    async def take_back_if_approved(self, tool_call_id: str, approved: bool) -> bool:
        """Re-acquire concurrency slot if approved, or clean up if rejected."""
        if tool_call_id not in self._suspended_for_approval:
            return False
        self._suspended_for_approval.remove(tool_call_id)
        if not approved:
            return False
        await self.acquire(tool_call_id)
        return True

    async def run_with_filler(
        self,
        *,
        tool_call_id: str,
        tool_name: str,
        priority: ToolPriority,
        coro_fn: Callable[[], Awaitable[dict[str, Any]]],
        filler_text: str = "正在为您后台核对系统数据，请稍候两秒。",
        on_filler: Callable[[str], Awaitable[None]] | None = None,
    ) -> tuple[bool, ToolDeliveryItem]:
        """Run tool asynchronously; emit filler if duration exceeds `filler_delay_ms`."""
        await self.acquire(tool_call_id)

        async def _run_coro() -> dict[str, Any]:
            return await coro_fn()

        task: asyncio.Task[dict[str, Any]] = asyncio.create_task(_run_coro())
        try:
            try:
                result = await asyncio.wait_for(
                    asyncio.shield(task), timeout=self.filler_delay_ms / 1000.0
                )
            except TimeoutError:
                self.emitted_fillers.append(filler_text)
                if len(self.emitted_fillers) > 256:
                    del self.emitted_fillers[:-256]
                if on_filler is not None:
                    await on_filler(filler_text)
                result = await task
        except BaseException:
            if not task.done():
                task.cancel()
                with contextlib.suppress(BaseException):
                    await task
            raise
        finally:
            self.release(tool_call_id)

        summary = str(result.get("summary") or result.get("answer") or f"工具 {tool_name} 已完成")
        return self.floor.submit_result(
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            priority=priority,
            spoken_summary=summary,
            raw_result=result,
        )

    @property
    def active_count(self) -> int:
        return len(self._active_slots)

    @property
    def suspended_approval_count(self) -> int:
        return len(self._suspended_for_approval)
