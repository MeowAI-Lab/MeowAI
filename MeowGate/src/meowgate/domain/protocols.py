"""Zero-framework structural Protocols decoupling MeowGate engines from vendors & storage."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol, runtime_checkable

from meowgate.domain.models import (
    BatchItemRequest,
    BatchItemResult,
    BatchJobRecord,
    ProviderName,
    RawModelResponse,
    ServiceTier,
)


@runtime_checkable
class ModelGatewayProtocol(Protocol):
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
    ) -> RawModelResponse: ...


@runtime_checkable
class ProviderBatchProtocol(Protocol):
    @property
    def provider_name(self) -> ProviderName: ...

    async def start_batch(
        self,
        *,
        batch_id: str,
        model: str,
        items: Sequence[BatchItemRequest],
        system_prompt: str,
        json_schema: dict[str, Any] | None = None,
    ) -> BatchJobRecord: ...

    async def get_batch_status(self, batch_id: str) -> BatchJobRecord: ...

    async def get_batch_results(self, batch_id: str) -> list[BatchItemResult]: ...

    async def cancel_batch(self, batch_id: str) -> BatchJobRecord: ...
