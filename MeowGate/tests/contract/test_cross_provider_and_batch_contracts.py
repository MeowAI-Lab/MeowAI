"""Cross-provider contract tests: Strict Schema wire adapters & 50%-discount Batch API (OpenAI/Anthropic/Gemini)."""

from __future__ import annotations

import pytest

from meowgate.domain import (
    BatchItemRequest,
    BatchJobStatus,
    ProviderBatchProtocol,
    ProviderName,
    ServiceTier,
)
from meowgate.engines.structured import build_provider_wire_payload
from meowgate.testing import ScriptedBatchProvider


@pytest.mark.contract
@pytest.mark.parametrize("provider", [ProviderName.OPENAI, ProviderName.ANTHROPIC, ProviderName.GEMINI])
async def test_cross_provider_wire_schema_and_50pct_batch_contract(provider: ProviderName) -> None:
    schema = {
        "type": "object",
        "properties": {
            "evidence": {"type": "string"},
            "verdict": {"type": "string", "enum": ["yes", "no"]},
        },
        "required": ["evidence", "verdict"],
    }
    wire = build_provider_wire_payload(
        provider=provider,
        model="gpt-5-mini" if provider == ProviderName.OPENAI else "fast-mini",
        schema=schema,
        schema_name="Verdict",
        max_tokens=8,  # Must be clamped up to >=16!
        temperature=0.0,
    )
    assert wire["max_output_tokens"] >= 16 and wire["assistant_prefill_disabled"] is True
    if provider == ProviderName.OPENAI:
        assert "temperature" not in wire  # GPT-5 rejects temperature=0!
        assert wire["text"]["format"]["strict"] is True
    elif provider == ProviderName.ANTHROPIC:
        assert wire["output_config"]["format"]["type"] == "json_schema"
    elif provider == ProviderName.GEMINI:
        assert wire["response_mime_type"] == "application/json"
        assert "additionalProperties" not in wire["response_schema"]

    batch_provider: ProviderBatchProtocol = ScriptedBatchProvider(provider)
    assert isinstance(batch_provider, ProviderBatchProtocol)
    job = await batch_provider.start_batch(
        batch_id=f"b_{provider.value}",
        model="fast-mini",
        items=[BatchItemRequest(item_id="1", payload={"x": 1}), BatchItemRequest(item_id="2", payload={"x": 2})],
        system_prompt="clean",
        json_schema=schema,
    )
    assert job.service_tier == ServiceTier.BATCH and job.estimated_discount_pct == 50
    status = await batch_provider.get_batch_status(job.batch_id)
    assert status.status == BatchJobStatus.COMPLETED and status.completed_items == 2
    results = await batch_provider.get_batch_results(job.batch_id)
    assert len(results) == 2 and all(r.ok for r in results)
    cancelled = await batch_provider.cancel_batch(job.batch_id)
    assert cancelled.status == BatchJobStatus.CANCELLED
