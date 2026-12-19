"""Single-Depth Read-Only Research Subagent with `disallowed_tools` Isolation (Ch 11 / Ch 19).

Design rules:
- Strict recursion cap: `max_depth = 1` (prevents runaway nested subagent trees).
- Uses `disallowed_tools` (removing write/approval tools) instead of hardcoded tool whitelists
  so read-only MCP & KB tools remain available automatically.
- Runs in a completely isolated context and returns a compact structured SubagentReport.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from meowrag.domain.errors import MeowRAGError
from meowrag.domain.models import Citation, QueryRequest
from meowrag.gateway.budget import RunBudgetController
from meowrag.harness.loop import AgenticRAGHarness


class SubagentDepthExceededError(MeowRAGError):
    code = "SUBAGENT_MAX_DEPTH_EXCEEDED"

    def __init__(self, depth: int, max_depth: int) -> None:
        super().__init__(
            f"Subagent recursion depth {depth} exceeds max_depth={max_depth}.",
            safe_public_message="Nested subagent spawning is forbidden.",
        )


class SubagentReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    topic: str
    summary: str
    citations: list[Citation] = Field(default_factory=list)
    refused: bool = False
    turns_used: int = 0
    cost_usd_exact: str = "0"


DEFAULT_DISALLOWED_WRITE_TOOLS: frozenset[str] = frozenset(
    {"kb_propose_update", "kb_delete_document", "approval_execute", "write_memory_app"}
)


class ReadOnlySubagentRunner:
    """Spawns a single-depth read-only research subagent with isolated history."""

    def __init__(
        self,
        harness: AgenticRAGHarness,
        *,
        disallowed_tools: frozenset[str] = DEFAULT_DISALLOWED_WRITE_TOOLS,
        max_depth: int = 1,
    ) -> None:
        self._harness = harness
        self._disallowed_tools = disallowed_tools
        self._max_depth = max_depth

    async def research(
        self,
        *,
        topic: str,
        question: str,
        current_depth: int = 0,
        budget: RunBudgetController | None = None,
    ) -> SubagentReport:
        if current_depth >= self._max_depth:
            raise SubagentDepthExceededError(current_depth + 1, self._max_depth)

        # Temporarily enforce disallowed write tools without mutating caller's static tool schema
        added_shed = self._disallowed_tools - self._harness.shedded_tools
        self._harness.shedded_tools.update(added_shed)
        try:
            resp = await self._harness.run(
                QueryRequest(question=question, mode="deep"),
                budget=budget,
            )
        finally:
            self._harness.shedded_tools.difference_update(added_shed)

        return SubagentReport(
            topic=topic,
            summary=resp.answer,
            citations=resp.citations,
            refused=resp.refused,
            turns_used=resp.turns_used,
            cost_usd_exact=resp.cost_usd_exact,
        )
