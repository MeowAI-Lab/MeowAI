"""Live turn control (`interrupt` vs `queue` busy_input_mode) & 4-mode `/rewind` controller."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Literal

from meowharness.core.transcript import EventSourcedTranscriptStore
from meowharness.domain.models import Message
from meowharness.vehicles.workspace.fs_and_repomap import WorkspaceCheckpointer

BusyInputMode = Literal["interrupt", "queue"]
RewindMode = Literal["both", "conversation_only", "code_only", "summarize_from_here"]


@dataclass(slots=True)
class LiveTurnControl:
    """Dual-track interruption: Hard abort(), mid-reasoning steer(), and busy_input_mode (interrupt/queue)."""

    busy_input_mode: BusyInputMode = "interrupt"
    abort_event: asyncio.Event = field(default_factory=asyncio.Event)
    steer_queue: asyncio.Queue[str] = field(default_factory=asyncio.Queue)
    queued_turns: asyncio.Queue[str] = field(default_factory=asyncio.Queue)

    def abort(self) -> None:
        self.abort_event.set()

    def steer(self, instruction: str) -> None:
        self.steer_queue.put_nowait(instruction)

    def submit_while_busy(self, instruction: str) -> Literal["steered", "queued"]:
        """Handle concurrent user input according to `busy_input_mode` (`interrupt` vs `queue`)."""
        if self.busy_input_mode == "interrupt":
            self.steer(instruction)
            return "steered"
        self.queued_turns.put_nowait(instruction)
        return "queued"

    def drain_steers(self) -> list[str]:
        out: list[str] = []
        while not self.steer_queue.empty():
            out.append(self.steer_queue.get_nowait())
        return out

    def drain_queued_turns(self) -> list[str]:
        out: list[str] = []
        while not self.queued_turns.empty():
            out.append(self.queued_turns.get_nowait())
        return out


class FourModeRewindController:
    """Unifies EventSourcedTranscriptStore + WorkspaceCheckpointer for full 4-mode `/rewind`."""

    def __init__(
        self,
        *,
        transcript: EventSourcedTranscriptStore,
        checkpointer: WorkspaceCheckpointer,
    ) -> None:
        self._transcript = transcript
        self._checkpointer = checkpointer

    async def rewind(
        self,
        *,
        mode: RewindMode,
        session_id: str,
        tenant_id: str,
        up_to_message_id: str | None = None,
        checkpoint_id: str | None = None,
        summary_text: str | None = None,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {"mode": mode, "session_id": session_id}
        if mode in ("both", "conversation_only"):
            if not up_to_message_id:
                raise ValueError(f"Rewind mode '{mode}' requires up_to_message_id.")
            result["transcript"] = self._transcript.rewind_session(
                session_id=session_id,
                tenant_id=tenant_id,
                up_to_message_id=up_to_message_id,
            )
        if mode in ("both", "code_only"):
            if not checkpoint_id:
                raise ValueError(f"Rewind mode '{mode}' requires checkpoint_id.")
            await self._checkpointer.restore(checkpoint_id)
            result["workspace_restored"] = checkpoint_id
        if mode == "summarize_from_here":
            body = summary_text or "Rewound branch summarized from checkpoint."
            summary_msg = Message(
                message_id=f"compact_summary_rewind_{checkpoint_id or up_to_message_id or 'head'}",
                role="developer",
                content=f"<compaction_summary>{body}</compaction_summary>",
            )
            self._transcript.append(
                session_id=session_id,
                tenant_id=tenant_id,
                kind="compact_boundary",
                message=summary_msg,
                metadata={"rewind_mode": mode, "up_to_message_id": up_to_message_id},
            )
            result["summary_boundary_written"] = True
        return result
