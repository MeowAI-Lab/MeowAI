"""Wave 4 P4: Real 50%-Discount Async HTTP Batch Adapters (OpenAI / Anthropic / Gemini).

Implements `ProviderBatchProtocol` over `httpx.AsyncClient` with:
- Zero hidden inner retries (`inner_llm_max_retries == 0`).
- `follow_redirects=False` to prevent cross-host credential leakage.
- Injectable `httpx.AsyncBaseTransport` for 100% deterministic offline contract tests.
- Explicit env selector (`MEOWGATE_BATCH_PROVIDER_MODE=scripted|http`, default `scripted`).
"""

from __future__ import annotations

import json
import os
from collections import OrderedDict
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import httpx

from meowgate.domain.errors import TerminalBusinessError, TransientInfraError
from meowgate.domain.models import (
    BatchItemRequest,
    BatchItemResult,
    BatchJobRecord,
    BatchJobStatus,
    ProviderName,
    ServiceTier,
)
from meowgate.domain.protocols import ProviderBatchProtocol
from meowgate.testing import ScriptedBatchProvider


def _map_status(raw: str) -> BatchJobStatus:
    norm = raw.strip().lower()
    if norm in ("completed", "ended", "succeeded", "job_state_succeeded"):
        return BatchJobStatus.COMPLETED
    if norm in ("cancelled", "canceled", "cancelling", "job_state_cancelled"):
        return BatchJobStatus.CANCELLED
    if norm in ("failed", "expired", "job_state_failed", "job_state_expired"):
        return BatchJobStatus.FAILED
    if norm in ("in_progress", "finalizing", "running", "processing", "job_state_running"):
        return BatchJobStatus.RUNNING
    return BatchJobStatus.QUEUED


def _raise_for_http_error(provider: str, resp: httpx.Response) -> None:
    if resp.status_code < 400:
        return
    snippet = resp.text[:300]
    if resp.status_code in (408, 429) or resp.status_code >= 500:
        raise TransientInfraError(
            f"{provider} batch HTTP {resp.status_code}: {snippet}",
            status_code=resp.status_code,
            error_code=f"{provider.upper()}_BATCH_HTTP_{resp.status_code}",
        )
    raise TerminalBusinessError(
        f"{provider} batch HTTP {resp.status_code}: {snippet}",
        error_code=f"{provider.upper()}_BATCH_HTTP_{resp.status_code}",
        status_code=resp.status_code,
    )


def _is_reasoning_model(model: str) -> bool:
    low = model.strip().lower()
    return any(low.startswith(p) or f"/{p}" in low for p in ("o1", "o3", "o4", "gpt-5"))


def _bounded_set(mapping: OrderedDict[str, str], key: str, val: str, max_size: int = 4096) -> None:
    mapping[key] = val
    mapping.move_to_end(key)
    while len(mapping) > max_size:
        mapping.popitem(last=False)


class OpenAIBatchHttpAdapter:
    """Real OpenAI `/v1/files` + `/v1/batches` 50%-discount 24h async batch adapter."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://api.openai.com/v1",
        timeout_seconds: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._transport = transport
        self._remote_ids: OrderedDict[str, str] = OrderedDict()

    @property
    def provider_name(self) -> ProviderName:
        return ProviderName.OPENAI

    def _client(self) -> httpx.AsyncClient:
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        return httpx.AsyncClient(
            base_url=self._base_url,
            headers=headers,
            timeout=self._timeout,
            follow_redirects=False,
            transport=self._transport,
        )

    async def start_batch(
        self,
        *,
        batch_id: str,
        model: str,
        items: Sequence[BatchItemRequest],
        system_prompt: str,
        json_schema: dict[str, Any] | None = None,
    ) -> BatchJobRecord:
        lines: list[str] = []
        for it in items:
            body: dict[str, Any] = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": json.dumps(it.payload, ensure_ascii=False)},
                ],
            }
            if not _is_reasoning_model(model):
                body["temperature"] = 0
            if json_schema is not None:
                body["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {"name": "batch_item", "strict": True, "schema": json_schema},
                }
            lines.append(
                json.dumps(
                    {
                        "custom_id": it.item_id,
                        "method": "POST",
                        "url": "/v1/chat/completions",
                        "body": body,
                    },
                    ensure_ascii=False,
                )
            )
        jsonl_bytes = ("\n".join(lines) + "\n").encode("utf-8")

        async with self._client() as client:
            upload_resp = await client.post(
                "/files",
                data={"purpose": "batch"},
                files={"file": (f"{batch_id}.jsonl", jsonl_bytes, "application/jsonl")},
            )
            _raise_for_http_error("openai", upload_resp)
            file_id = str(upload_resp.json()["id"])

            batch_resp = await client.post(
                "/batches",
                json={
                    "input_file_id": file_id,
                    "endpoint": "/v1/chat/completions",
                    "completion_window": "24h",
                    "metadata": {"client_batch_id": batch_id},
                },
            )
            _raise_for_http_error("openai", batch_resp)
            data = batch_resp.json()

        remote_id = str(data.get("id", batch_id))
        _bounded_set(self._remote_ids, batch_id, remote_id)
        counts = data.get("request_counts") or {}
        return BatchJobRecord(
            batch_id=batch_id,
            provider=ProviderName.OPENAI,
            service_tier=ServiceTier.BATCH,
            status=_map_status(str(data.get("status", "in_progress"))),
            total_items=int(counts.get("total", len(items))),
            completed_items=int(counts.get("completed", 0)),
            failed_items=int(counts.get("failed", 0)),
            created_at_utc=datetime.now(UTC),
            estimated_discount_pct=50,
            metadata={
                "remote_batch_id": remote_id,
                "input_file_id": file_id,
                "output_file_id": data.get("output_file_id"),
            },
        )

    async def get_batch_status(self, batch_id: str) -> BatchJobRecord:
        remote_id = self._remote_ids.get(batch_id, batch_id)
        async with self._client() as client:
            resp = await client.get(f"/batches/{remote_id}")
            _raise_for_http_error("openai", resp)
            data = resp.json()
        counts = data.get("request_counts") or {}
        return BatchJobRecord(
            batch_id=batch_id,
            provider=ProviderName.OPENAI,
            service_tier=ServiceTier.BATCH,
            status=_map_status(str(data.get("status", "in_progress"))),
            total_items=int(counts.get("total", 0)),
            completed_items=int(counts.get("completed", 0)),
            failed_items=int(counts.get("failed", 0)),
            created_at_utc=datetime.now(UTC),
            estimated_discount_pct=50,
            metadata={
                "remote_batch_id": remote_id,
                "output_file_id": data.get("output_file_id"),
                "error_file_id": data.get("error_file_id"),
            },
        )

    async def get_batch_results(self, batch_id: str) -> list[BatchItemResult]:
        status = await self.get_batch_status(batch_id)
        output_file_id = status.metadata.get("output_file_id")
        error_file_id = status.metadata.get("error_file_id")
        if not output_file_id and not error_file_id:
            return []
        raw_texts: list[str] = []
        async with self._client() as client:
            if output_file_id:
                resp = await client.get(f"/files/{output_file_id}/content")
                _raise_for_http_error("openai", resp)
                raw_texts.append(resp.text)
            if error_file_id:
                err_resp = await client.get(f"/files/{error_file_id}/content")
                _raise_for_http_error("openai", err_resp)
                raw_texts.append(err_resp.text)

        results: list[BatchItemResult] = []
        for raw_text in raw_texts:
            for line in raw_text.splitlines():
                if not line.strip():
                    continue
                row = json.loads(line)
                item_id = str(row.get("custom_id", ""))
                err = row.get("error")
                if err:
                    results.append(
                        BatchItemResult(
                            item_id=item_id,
                            ok=False,
                            error_code=str(err.get("code", "BATCH_ITEM_ERROR")),
                            error_message=str(err.get("message", "")),
                            dlq=True,
                        )
                    )
                    continue
                resp_obj = row.get("response") or {}
                if int(resp_obj.get("status_code", 200)) >= 400:
                    err_body = (resp_obj.get("body") or {}).get("error") or {}
                    results.append(
                        BatchItemResult(
                            item_id=item_id,
                            ok=False,
                            error_code=str(err_body.get("code", f"HTTP_{resp_obj.get('status_code')}")),
                            error_message=str(err_body.get("message", "Batch item HTTP error")),
                            dlq=True,
                        )
                    )
                    continue
                body = resp_obj.get("body") or {}
                choices = body.get("choices") or []
                content = str((choices[0].get("message") or {}).get("content", "")) if choices else ""
                parsed: dict[str, Any]
                try:
                    maybe = json.loads(content)
                    parsed = maybe if isinstance(maybe, dict) else {"text": content}
                except json.JSONDecodeError:
                    parsed = {"text": content}
                results.append(BatchItemResult(item_id=item_id, ok=True, data=parsed))
        return results

    async def cancel_batch(self, batch_id: str) -> BatchJobRecord:
        remote_id = self._remote_ids.get(batch_id, batch_id)
        async with self._client() as client:
            resp = await client.post(f"/batches/{remote_id}/cancel")
            _raise_for_http_error("openai", resp)
            data = resp.json()
        counts = data.get("request_counts") or {}
        return BatchJobRecord(
            batch_id=batch_id,
            provider=ProviderName.OPENAI,
            service_tier=ServiceTier.BATCH,
            status=_map_status(str(data.get("status", "cancelled"))),
            total_items=int(counts.get("total", 0)),
            completed_items=int(counts.get("completed", 0)),
            failed_items=int(counts.get("failed", 0)),
            created_at_utc=datetime.now(UTC),
            estimated_discount_pct=50,
            metadata={"remote_batch_id": remote_id},
        )


class AnthropicBatchHttpAdapter:
    """Real Anthropic `/v1/messages/batches` 50%-discount async Message Batches adapter."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://api.anthropic.com/v1",
        anthropic_version: str = "2023-06-01",
        max_tokens: int = 1024,
        timeout_seconds: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._version = anthropic_version
        self._max_tokens = max_tokens
        self._timeout = timeout_seconds
        self._transport = transport
        self._remote_ids: OrderedDict[str, str] = OrderedDict()

    @property
    def provider_name(self) -> ProviderName:
        return ProviderName.ANTHROPIC

    def _client(self) -> httpx.AsyncClient:
        headers = {"anthropic-version": self._version, "content-type": "application/json"}
        if self._api_key:
            headers["x-api-key"] = self._api_key
        return httpx.AsyncClient(
            base_url=self._base_url,
            headers=headers,
            timeout=self._timeout,
            follow_redirects=False,
            transport=self._transport,
        )

    async def start_batch(
        self,
        *,
        batch_id: str,
        model: str,
        items: Sequence[BatchItemRequest],
        system_prompt: str,
        json_schema: dict[str, Any] | None = None,
    ) -> BatchJobRecord:
        requests_payload: list[dict[str, Any]] = []
        schema_hint = (
            f"\nRespond ONLY with JSON conforming to: {json.dumps(json_schema, ensure_ascii=False)}"
            if json_schema is not None
            else ""
        )
        for it in items:
            requests_payload.append(
                {
                    "custom_id": it.item_id,
                    "params": {
                        "model": model,
                        "max_tokens": self._max_tokens,
                        "system": system_prompt + schema_hint,
                        "messages": [
                            {"role": "user", "content": json.dumps(it.payload, ensure_ascii=False)}
                        ],
                    },
                }
            )
        async with self._client() as client:
            resp = await client.post("/messages/batches", json={"requests": requests_payload})
            _raise_for_http_error("anthropic", resp)
            data = resp.json()

        remote_id = str(data.get("id", batch_id))
        _bounded_set(self._remote_ids, batch_id, remote_id)
        counts = data.get("request_counts") or {}
        succeeded = int(counts.get("succeeded", 0))
        errored = int(counts.get("errored", 0)) + int(counts.get("expired", 0))
        total = succeeded + errored + int(counts.get("processing", 0)) + int(counts.get("canceled", 0))
        return BatchJobRecord(
            batch_id=batch_id,
            provider=ProviderName.ANTHROPIC,
            service_tier=ServiceTier.BATCH,
            status=_map_status(str(data.get("processing_status", "in_progress"))),
            total_items=total or len(items),
            completed_items=succeeded,
            failed_items=errored,
            created_at_utc=datetime.now(UTC),
            estimated_discount_pct=50,
            metadata={"remote_batch_id": remote_id, "results_url": data.get("results_url")},
        )

    async def get_batch_status(self, batch_id: str) -> BatchJobRecord:
        remote_id = self._remote_ids.get(batch_id, batch_id)
        async with self._client() as client:
            resp = await client.get(f"/messages/batches/{remote_id}")
            _raise_for_http_error("anthropic", resp)
            data = resp.json()
        counts = data.get("request_counts") or {}
        succeeded = int(counts.get("succeeded", 0))
        errored = int(counts.get("errored", 0)) + int(counts.get("expired", 0))
        total = succeeded + errored + int(counts.get("processing", 0)) + int(counts.get("canceled", 0))
        return BatchJobRecord(
            batch_id=batch_id,
            provider=ProviderName.ANTHROPIC,
            service_tier=ServiceTier.BATCH,
            status=_map_status(str(data.get("processing_status", "in_progress"))),
            total_items=total,
            completed_items=succeeded,
            failed_items=errored,
            created_at_utc=datetime.now(UTC),
            estimated_discount_pct=50,
            metadata={"remote_batch_id": remote_id, "results_url": data.get("results_url")},
        )

    async def get_batch_results(self, batch_id: str) -> list[BatchItemResult]:
        remote_id = self._remote_ids.get(batch_id, batch_id)
        async with self._client() as client:
            resp = await client.get(f"/messages/batches/{remote_id}/results")
            _raise_for_http_error("anthropic", resp)
            raw_text = resp.text

        results: list[BatchItemResult] = []
        for line in raw_text.splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            item_id = str(row.get("custom_id", ""))
            res_obj = row.get("result") or {}
            if res_obj.get("type") != "succeeded":
                err = res_obj.get("error") or {}
                results.append(
                    BatchItemResult(
                        item_id=item_id,
                        ok=False,
                        error_code=str(err.get("type", res_obj.get("type", "BATCH_ERROR"))),
                        error_message=str(err.get("message", "")),
                        dlq=True,
                    )
                )
                continue
            msg = res_obj.get("message") or {}
            blocks = msg.get("content") or []
            text_parts = [str(b.get("text", "")) for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
            joined = "\n".join(text_parts)
            try:
                maybe = json.loads(joined)
                parsed = maybe if isinstance(maybe, dict) else {"text": joined}
            except json.JSONDecodeError:
                parsed = {"text": joined}
            results.append(BatchItemResult(item_id=item_id, ok=True, data=parsed))
        return results

    async def cancel_batch(self, batch_id: str) -> BatchJobRecord:
        remote_id = self._remote_ids.get(batch_id, batch_id)
        async with self._client() as client:
            resp = await client.post(f"/messages/batches/{remote_id}/cancel")
            _raise_for_http_error("anthropic", resp)
            data = resp.json()
        counts = data.get("request_counts") or {}
        return BatchJobRecord(
            batch_id=batch_id,
            provider=ProviderName.ANTHROPIC,
            service_tier=ServiceTier.BATCH,
            status=_map_status(str(data.get("processing_status", "cancelling"))),
            total_items=sum(int(v) for v in counts.values() if isinstance(v, int)),
            completed_items=int(counts.get("succeeded", 0)),
            failed_items=int(counts.get("errored", 0)),
            created_at_utc=datetime.now(UTC),
            estimated_discount_pct=50,
            metadata={"remote_batch_id": remote_id},
        )


class GeminiBatchHttpAdapter:
    """Real Gemini Batch API (`:asyncBatchGenerateContent` / `/v1beta/batches`) 50%-discount adapter."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        timeout_seconds: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._transport = transport
        self._remote_names: OrderedDict[str, str] = OrderedDict()

    @property
    def provider_name(self) -> ProviderName:
        return ProviderName.GEMINI

    def _client(self) -> httpx.AsyncClient:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["x-goog-api-key"] = self._api_key
        return httpx.AsyncClient(
            base_url=self._base_url,
            headers=headers,
            timeout=self._timeout,
            follow_redirects=False,
            transport=self._transport,
        )

    async def start_batch(
        self,
        *,
        batch_id: str,
        model: str,
        items: Sequence[BatchItemRequest],
        system_prompt: str,
        json_schema: dict[str, Any] | None = None,
    ) -> BatchJobRecord:
        inlined_requests: list[dict[str, Any]] = []
        for it in items:
            gen_cfg: dict[str, Any] = {"temperature": 0}
            if json_schema is not None:
                gen_cfg["responseMimeType"] = "application/json"
                gen_cfg["responseSchema"] = json_schema
            inlined_requests.append(
                {
                    "metadata": {"key": it.item_id},
                    "request": {
                        "systemInstruction": {"parts": [{"text": system_prompt}]},
                        "contents": [
                            {"role": "user", "parts": [{"text": json.dumps(it.payload, ensure_ascii=False)}]}
                        ],
                        "generationConfig": gen_cfg,
                    },
                }
            )
        payload = {
            "batch": {
                "displayName": batch_id,
                "inputConfig": {"requests": {"requests": inlined_requests}},
            }
        }
        norm_model = model.removeprefix("models/")
        async with self._client() as client:
            resp = await client.post(f"/models/{norm_model}:batchGenerateContent", json=payload)
            _raise_for_http_error("gemini", resp)
            data = resp.json()

        remote_name = str(data.get("name", f"batches/{batch_id}"))
        _bounded_set(self._remote_names, batch_id, remote_name)
        meta = data.get("metadata") or {}
        state = str(meta.get("state") or data.get("state") or "JOB_STATE_PENDING")
        stats = meta.get("batchStats") or {}
        return BatchJobRecord(
            batch_id=batch_id,
            provider=ProviderName.GEMINI,
            service_tier=ServiceTier.BATCH,
            status=_map_status(state),
            total_items=int(stats.get("requestCount", len(items))),
            completed_items=int(stats.get("successfulRequestCount", 0)),
            failed_items=int(stats.get("failedRequestCount", 0)),
            created_at_utc=datetime.now(UTC),
            estimated_discount_pct=50,
            metadata={"remote_batch_name": remote_name},
        )

    async def get_batch_status(self, batch_id: str) -> BatchJobRecord:
        remote_name = self._remote_names.get(batch_id, f"batches/{batch_id}").lstrip("/")
        async with self._client() as client:
            resp = await client.get(f"/{remote_name}")
            _raise_for_http_error("gemini", resp)
            data = resp.json()
        meta = data.get("metadata") or {}
        if data.get("error"):
            state = "JOB_STATE_FAILED"
        else:
            state = str(
                meta.get("state")
                or data.get("state")
                or ("JOB_STATE_SUCCEEDED" if data.get("done") else "JOB_STATE_RUNNING")
            )
        stats = meta.get("batchStats") or {}
        return BatchJobRecord(
            batch_id=batch_id,
            provider=ProviderName.GEMINI,
            service_tier=ServiceTier.BATCH,
            status=_map_status(state),
            total_items=int(stats.get("requestCount", 0)),
            completed_items=int(stats.get("successfulRequestCount", 0)),
            failed_items=int(stats.get("failedRequestCount", 0)),
            created_at_utc=datetime.now(UTC),
            estimated_discount_pct=50,
            metadata={"remote_batch_name": remote_name, "done": bool(data.get("done", False))},
        )

    async def get_batch_results(self, batch_id: str) -> list[BatchItemResult]:
        remote_name = self._remote_names.get(batch_id, f"batches/{batch_id}").lstrip("/")
        async with self._client() as client:
            resp = await client.get(f"/{remote_name}")
            _raise_for_http_error("gemini", resp)
            data = resp.json()

        response_obj = data.get("response") or {}
        inlined = (response_obj.get("inlinedResponses") or {}).get("inlinedResponses") or []
        results: list[BatchItemResult] = []
        for idx, row in enumerate(inlined):
            item_id = str((row.get("metadata") or {}).get("key", f"item_{idx}"))
            if "error" in row and row["error"]:
                err = row["error"]
                results.append(
                    BatchItemResult(
                        item_id=item_id,
                        ok=False,
                        error_code=str(err.get("code", "GEMINI_BATCH_ERROR")),
                        error_message=str(err.get("message", "")),
                        dlq=True,
                    )
                )
                continue
            candidates = (row.get("response") or {}).get("candidates") or []
            if not candidates:
                results.append(
                    BatchItemResult(
                        item_id=item_id,
                        ok=False,
                        error_code="GEMINI_EMPTY_CANDIDATES",
                        error_message="Gemini returned empty candidates (possible safety block).",
                        dlq=True,
                    )
                )
                continue
            cand = candidates[0]
            parts = (cand.get("content") or {}).get("parts") or []
            joined = "\n".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
            try:
                maybe = json.loads(joined)
                parsed = maybe if isinstance(maybe, dict) else {"text": joined}
            except json.JSONDecodeError:
                parsed = {"text": joined}
            results.append(BatchItemResult(item_id=item_id, ok=True, data=parsed))
        return results

    async def cancel_batch(self, batch_id: str) -> BatchJobRecord:
        remote_name = self._remote_names.get(batch_id, f"batches/{batch_id}").lstrip("/")
        async with self._client() as client:
            resp = await client.post(f"/{remote_name}:cancel")
            _raise_for_http_error("gemini", resp)
        return BatchJobRecord(
            batch_id=batch_id,
            provider=ProviderName.GEMINI,
            service_tier=ServiceTier.BATCH,
            status=BatchJobStatus.CANCELLED,
            total_items=0,
            completed_items=0,
            failed_items=0,
            created_at_utc=datetime.now(UTC),
            estimated_discount_pct=50,
            metadata={"remote_batch_name": remote_name},
        )


def build_offline_batch_providers_from_env(
    *,
    mode: str | None = None,
) -> dict[ProviderName, ProviderBatchProtocol]:
    """Select scripted offline providers (default) or real 50%-off HTTP batch providers via env.

    Env variables:
    - `MEOWGATE_BATCH_PROVIDER_MODE=scripted|http` (default `scripted`)
    - `OPENAI_API_KEY` / `OPENAI_BASE_URL`
    - `ANTHROPIC_API_KEY` / `ANTHROPIC_BASE_URL`
    - `GEMINI_API_KEY` / `GEMINI_BASE_URL`
    """
    resolved = (mode or os.environ.get("MEOWGATE_BATCH_PROVIDER_MODE", "scripted")).strip().lower()
    if resolved == "scripted":
        return {
            ProviderName.OPENAI: ScriptedBatchProvider(ProviderName.OPENAI),
            ProviderName.ANTHROPIC: ScriptedBatchProvider(ProviderName.ANTHROPIC),
            ProviderName.GEMINI: ScriptedBatchProvider(ProviderName.GEMINI),
        }
    if resolved != "http":
        raise ValueError(
            f"Unsupported MEOWGATE_BATCH_PROVIDER_MODE='{resolved}': expected 'scripted' or 'http'."
        )
    return {
        ProviderName.OPENAI: OpenAIBatchHttpAdapter(
            api_key=os.environ.get("OPENAI_API_KEY", ""),
            base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"),
        ),
        ProviderName.ANTHROPIC: AnthropicBatchHttpAdapter(
            api_key=os.environ.get("ANTHROPIC_API_KEY", ""),
            base_url=os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1"),
        ),
        ProviderName.GEMINI: GeminiBatchHttpAdapter(
            api_key=os.environ.get("GEMINI_API_KEY", ""),
            base_url=os.environ.get(
                "GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta"
            ),
        ),
    }
