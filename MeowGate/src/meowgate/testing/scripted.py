"""Protocol-isomorphic scripted test doubles for zero-cost deterministic CI."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from meowgate.domain.models import (
    BatchItemRequest,
    BatchItemResult,
    BatchJobRecord,
    BatchJobStatus,
    ProviderName,
    RawModelResponse,
    ServiceTier,
)
from meowgate.domain.ports import ClockPort, SystemClock


@dataclass(frozen=True, slots=True)
class RecordedGatewayCall:
    provider: ProviderName
    model: str
    system_prompt: str
    user_prompt: str
    json_schema: dict[str, Any] | None
    strict_schema: bool
    temperature: float | None
    max_tokens: int
    reasoning_effort: str
    service_tier: ServiceTier
    provider_options: dict[str, Any]
    request_logprobs: bool
    tool_free: bool


class ScriptedGateway:
    """Deterministic ModelGatewayProtocol supporting scripted responses, call recording & fault injection."""

    def __init__(
        self,
        responses: Sequence[RawModelResponse | BaseException] = (),
        *,
        dynamic_handler: Callable[[RecordedGatewayCall], RawModelResponse] | None = None,
    ) -> None:
        self._queue: deque[RawModelResponse | BaseException] = deque(responses)
        self._dynamic = dynamic_handler
        self.recorded_calls: list[RecordedGatewayCall] = []

    def push(self, item: RawModelResponse | BaseException) -> None:
        self._queue.append(item)

    async def invoke(
        self,
        *,
        provider: ProviderName,
        model: str,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | None = None,
        schema_name: str | None = None,
        strict_schema: bool = True,
        temperature: float | None = None,
        max_tokens: int = 512,
        reasoning_effort: str = "none",
        service_tier: ServiceTier = ServiceTier.STANDARD,
        provider_options: dict[str, Any] | None = None,
        request_logprobs: bool = False,
        tool_free: bool = True,
    ) -> RawModelResponse:
        del schema_name
        call = RecordedGatewayCall(
            provider=provider,
            model=model,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            json_schema=json_schema,
            strict_schema=strict_schema,
            temperature=temperature,
            max_tokens=max_tokens,
            reasoning_effort=reasoning_effort,
            service_tier=service_tier,
            provider_options=dict(provider_options or {}),
            request_logprobs=request_logprobs,
            tool_free=tool_free,
        )
        self.recorded_calls.append(call)
        if self._queue:
            nxt = self._queue.popleft()
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt
        if self._dynamic is not None:
            return self._dynamic(call)
        raise RuntimeError("ScriptedGateway exhausted all scripted responses")


class ScriptedBatchProvider:
    """In-memory 50%-discount ProviderBatchProtocol test double for OpenAI/Anthropic/Gemini contract tests."""

    def __init__(
        self,
        provider: ProviderName,
        *,
        item_fn: Callable[[BatchItemRequest], BatchItemResult] | None = None,
        clock: ClockPort | None = None,
    ) -> None:
        self._provider = provider
        self._item_fn = item_fn
        self._clock = clock or SystemClock()
        self._jobs: dict[str, BatchJobRecord] = {}
        self._results: dict[str, list[BatchItemResult]] = {}

    @property
    def provider_name(self) -> ProviderName:
        return self._provider

    async def start_batch(
        self,
        *,
        batch_id: str,
        model: str,
        items: Sequence[BatchItemRequest],
        system_prompt: str,
        json_schema: dict[str, Any] | None = None,
    ) -> BatchJobRecord:
        del system_prompt, json_schema
        results: list[BatchItemResult] = []
        ok_count = 0
        fail_count = 0
        for item in items:
            if self._item_fn is not None:
                res = self._item_fn(item)
            else:
                res = BatchItemResult(
                    item_id=item.item_id,
                    ok=True,
                    data={"item_id": item.item_id, "provider": self._provider.value, "model": model, "cleaned": True},
                )
            results.append(res)
            if res.ok:
                ok_count += 1
            else:
                fail_count += 1
        status = BatchJobStatus.COMPLETED if fail_count == 0 else BatchJobStatus.PARTIAL_FAILURE
        rec = BatchJobRecord(
            batch_id=batch_id,
            provider=self._provider,
            service_tier=ServiceTier.BATCH,
            status=status,
            total_items=len(items),
            completed_items=ok_count,
            failed_items=fail_count,
            created_at_utc=self._clock.now_utc(),
            estimated_discount_pct=50,
            metadata={"model": model},
        )
        self._jobs[batch_id] = rec
        self._results[batch_id] = results
        return rec

    async def get_batch_status(self, batch_id: str) -> BatchJobRecord:
        if batch_id not in self._jobs:
            raise KeyError(f"Unknown batch_id '{batch_id}'")
        return self._jobs[batch_id]

    async def get_batch_results(self, batch_id: str) -> list[BatchItemResult]:
        if batch_id not in self._results:
            raise KeyError(f"Unknown batch_id '{batch_id}'")
        return list(self._results[batch_id])

    async def cancel_batch(self, batch_id: str) -> BatchJobRecord:
        prev = self._jobs[batch_id]
        cancelled = prev.model_copy(update={"status": BatchJobStatus.CANCELLED})
        self._jobs[batch_id] = cancelled
        return cancelled
