"""Wave 4 P4 unit tests: real 50%-off HTTP batch adapters (OpenAI, Anthropic, Gemini)."""

from __future__ import annotations

import json

import httpx
import pytest

from meowgate.domain.models import BatchItemRequest, BatchJobStatus, ProviderName
from meowgate.engines.batch import (
    AnthropicBatchHttpAdapter,
    GeminiBatchHttpAdapter,
    OpenAIBatchHttpAdapter,
    build_offline_batch_providers_from_env,
)


@pytest.mark.asyncio
async def test_openai_batch_http_adapter_lifecycle() -> None:
    calls: list[tuple[str, str]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path))
        if req.method == "POST" and req.url.path == "/v1/files":
            return httpx.Response(200, json={"id": "file_in_1"})
        if req.method == "POST" and req.url.path == "/v1/batches":
            return httpx.Response(
                200,
                json={
                    "id": "batch_oai_1",
                    "status": "in_progress",
                    "request_counts": {"total": 2, "completed": 0, "failed": 0},
                },
            )
        if req.method == "GET" and req.url.path == "/v1/batches/batch_oai_1":
            return httpx.Response(
                200,
                json={
                    "id": "batch_oai_1",
                    "status": "completed",
                    "output_file_id": "file_out_1",
                    "request_counts": {"total": 2, "completed": 2, "failed": 0},
                },
            )
        if req.method == "GET" and req.url.path == "/v1/files/file_out_1/content":
            line1 = json.dumps(
                {
                    "custom_id": "i1",
                    "response": {
                        "body": {"choices": [{"message": {"content": '{"category":"billing"}'}}]}
                    },
                }
            )
            line2 = json.dumps({"custom_id": "i2", "error": {"code": "rate_limit", "message": "429"}})
            return httpx.Response(200, text=f"{line1}\n{line2}\n")
        if req.method == "POST" and req.url.path == "/v1/batches/batch_oai_1/cancel":
            return httpx.Response(200, json={"id": "batch_oai_1", "status": "cancelled"})
        return httpx.Response(404)

    adapter = OpenAIBatchHttpAdapter(api_key="sk-test", transport=httpx.MockTransport(_handler))
    items = [
        BatchItemRequest(item_id="i1", payload={"text": "invoice 1"}),
        BatchItemRequest(item_id="i2", payload={"text": "invoice 2"}),
    ]
    rec = await adapter.start_batch(
        batch_id="b1", model="gpt-4o-mini", items=items, system_prompt="Classify"
    )
    assert rec.provider == ProviderName.OPENAI
    assert rec.estimated_discount_pct == 50
    assert rec.status == BatchJobStatus.RUNNING

    st = await adapter.get_batch_status("b1")
    assert st.status == BatchJobStatus.COMPLETED

    res = await adapter.get_batch_results("b1")
    assert len(res) == 2
    assert res[0].ok and res[0].data == {"category": "billing"}
    assert not res[1].ok and res[1].dlq

    cancelled = await adapter.cancel_batch("b1")
    assert cancelled.status == BatchJobStatus.CANCELLED
    assert ("POST", "/v1/files") in calls


@pytest.mark.asyncio
async def test_anthropic_and_gemini_batch_http_adapters() -> None:
    def _anth_handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/messages/batches":
            assert req.headers.get("x-api-key") == "anth-key"
            return httpx.Response(
                200,
                json={"id": "msgbatch_1", "processing_status": "ended", "request_counts": {"succeeded": 1}},
            )
        if req.method == "GET" and req.url.path == "/v1/messages/batches/msgbatch_1/results":
            row = json.dumps(
                {
                    "custom_id": "a1",
                    "result": {
                        "type": "succeeded",
                        "message": {"content": [{"type": "text", "text": '{"ok": true}'}]},
                    },
                }
            )
            return httpx.Response(200, text=row + "\n")
        return httpx.Response(404)

    anth = AnthropicBatchHttpAdapter(api_key="anth-key", transport=httpx.MockTransport(_anth_handler))
    a_rec = await anth.start_batch(
        batch_id="ab1",
        model="claude-haiku-4-5",
        items=[BatchItemRequest(item_id="a1", payload={"q": "hi"})],
        system_prompt="Return JSON",
    )
    assert a_rec.status == BatchJobStatus.COMPLETED
    a_res = await anth.get_batch_results("ab1")
    assert a_res[0].ok and a_res[0].data == {"ok": True}

    def _gem_handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path.endswith(":batchGenerateContent"):
            assert req.headers.get("x-goog-api-key") == "gem-key"
            return httpx.Response(
                200,
                json={"name": "batches/gem_1", "metadata": {"state": "JOB_STATE_RUNNING"}},
            )
        if req.method == "GET" and req.url.path == "/v1beta/batches/gem_1":
            return httpx.Response(
                200,
                json={
                    "name": "batches/gem_1",
                    "done": True,
                    "response": {
                        "inlinedResponses": {
                            "inlinedResponses": [
                                {
                                    "metadata": {"key": "g1"},
                                    "response": {
                                        "candidates": [
                                            {"content": {"parts": [{"text": '{"score": 95}'}]}}
                                        ]
                                    },
                                }
                            ]
                        }
                    },
                },
            )
        return httpx.Response(404)

    gem = GeminiBatchHttpAdapter(api_key="gem-key", transport=httpx.MockTransport(_gem_handler))
    g_rec = await gem.start_batch(
        batch_id="gb1",
        model="gemini-2.5-flash",
        items=[BatchItemRequest(item_id="g1", payload={"q": "score"})],
        system_prompt="Score",
    )
    assert g_rec.status == BatchJobStatus.RUNNING
    g_res = await gem.get_batch_results("gb1")
    assert g_res[0].ok and g_res[0].data == {"score": 95}


def test_env_batch_provider_mode_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MEOWGATE_BATCH_PROVIDER_MODE", "http")
    providers = build_offline_batch_providers_from_env()
    assert isinstance(providers[ProviderName.OPENAI], OpenAIBatchHttpAdapter)
    assert isinstance(providers[ProviderName.ANTHROPIC], AnthropicBatchHttpAdapter)
    assert isinstance(providers[ProviderName.GEMINI], GeminiBatchHttpAdapter)
