"""Wave 4 P5: Standard OTLP/HTTP Trace Exporter (`POST /v1/traces`) + Optional OTel SDK Bridge.

Exports `MeowSpanRecord` batches directly to Jaeger, Grafana Tempo, Honeycomb, Langfuse, or any
OpenTelemetry Collector over OTLP/HTTP JSON using `httpx` (zero extra deps required for HTTP JSON,
optional native `opentelemetry-sdk` bridge via `uv sync --extra otel`).
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import os
from collections import deque
from collections.abc import Sequence
from datetime import datetime
from typing import Any

import httpx

from meowcore.observability import MeowSpanRecord
from meowcore.security import redact_byok_telemetry_copy

_SPAN_KIND_TO_OTLP: dict[str, int] = {
    "INTERNAL": 1,
    "SERVER": 2,
    "CLIENT": 3,
}

_STATUS_TO_OTLP: dict[str, int] = {
    "UNSET": 0,
    "OK": 1,
    "ERROR": 2,
}


def _hex_id(raw: str, length: int) -> str:
    cleaned = raw.removeprefix("tr_").removeprefix("sp_")
    if len(cleaned) == length and all(c in "0123456789abcdefABCDEF" for c in cleaned):
        return cleaned.lower()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:length]


def _iso_to_unix_nanos(iso_ts: str) -> str:
    dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
    return str(int(dt.timestamp() * 1_000_000_000))


def _encode_otlp_attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": str(value)}}


def parse_otlp_headers(raw: str) -> dict[str, str]:
    """Parse standard `OTEL_EXPORTER_OTLP_HEADERS` (`k1=v1,k2=v2`) string."""
    headers: dict[str, str] = {}
    for pair in raw.split(","):
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        k_clean = k.strip()
        if k_clean:
            headers[k_clean] = v.strip()
    return headers


class OtlpHttpSpanExporter:
    """Privacy-enforcing OTLP/HTTP JSON span exporter (`POST {endpoint}/v1/traces`)."""

    def __init__(
        self,
        *,
        endpoint: str = "http://127.0.0.1:4318",
        service_name: str = "meow-service",
        headers: dict[str, str] | None = None,
        timeout_seconds: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.service_name = service_name
        self.headers = dict(headers or {})
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    @classmethod
    def from_env(
        cls,
        *,
        default_service_name: str = "meow-service",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> OtlpHttpSpanExporter:
        endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318").strip()
        service_name = os.environ.get("OTEL_SERVICE_NAME", default_service_name).strip() or default_service_name
        headers = parse_otlp_headers(os.environ.get("OTEL_EXPORTER_OTLP_HEADERS", ""))
        return cls(
            endpoint=endpoint,
            service_name=service_name,
            headers=headers,
            transport=transport,
        )

    def build_otlp_payload(self, spans: Sequence[MeowSpanRecord]) -> dict[str, Any]:
        """Serialize MeowSpanRecords into OTLP/HTTP JSON while enforcing metadata_only BYOK redaction."""
        encoded_spans: list[dict[str, Any]] = []
        for sp in spans:
            safe_attrs = redact_byok_telemetry_copy(dict(sp.attributes))
            start_ns = _iso_to_unix_nanos(sp.started_at)
            end_ns = _iso_to_unix_nanos(sp.ended_at) if sp.ended_at else start_ns
            if int(end_ns) < int(start_ns):
                end_ns = start_ns
            encoded: dict[str, Any] = {
                "traceId": _hex_id(sp.trace_id, 32),
                "spanId": _hex_id(sp.span_id, 16),
                "name": sp.name,
                "kind": _SPAN_KIND_TO_OTLP.get(sp.kind, 1),
                "startTimeUnixNano": start_ns,
                "endTimeUnixNano": end_ns,
                "attributes": [_encode_otlp_attr(k, v) for k, v in sorted(safe_attrs.items())],
                "status": {"code": _STATUS_TO_OTLP.get(sp.status, 0)},
            }
            if sp.parent_span_id:
                encoded["parentSpanId"] = _hex_id(sp.parent_span_id, 16)
            encoded_spans.append(encoded)
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            _encode_otlp_attr("service.name", self.service_name),
                            _encode_otlp_attr("meowcore.privacy_mode", "metadata_only"),
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "meowcore.otel", "version": "0.1.0"},
                            "spans": encoded_spans,
                        }
                    ],
                }
            ]
        }

    async def export_spans(self, spans: Sequence[MeowSpanRecord]) -> dict[str, Any]:
        if not spans:
            return {"exported": 0, "status_code": 200}
        url = (
            self.endpoint
            if self.endpoint.endswith("/v1/traces")
            else f"{self.endpoint}/v1/traces"
        )
        req_headers = {"Content-Type": "application/json", **self.headers}
        payload = self.build_otlp_payload(spans)
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            follow_redirects=False,
            transport=self._transport,
        ) as client:
            resp = await client.post(url, headers=req_headers, json=payload)
        if not (200 <= resp.status_code < 300):
            raise RuntimeError(f"OTLP_EXPORT_FAILED: HTTP {resp.status_code} ({resp.text[:200]})")
        return {"exported": len(spans), "status_code": resp.status_code, "endpoint": url}


class AsyncBatchOtlpExporter:
    """Non-blocking bounded background OTLP span exporter that never stalls the hot request path."""

    def __init__(
        self,
        exporter: OtlpHttpSpanExporter,
        *,
        max_queue_size: int = 2048,
        batch_size: int = 64,
    ) -> None:
        self._exporter = exporter
        self._queue: deque[MeowSpanRecord] = deque(maxlen=max(16, int(max_queue_size)))
        self._batch_size = max(1, int(batch_size))
        self._dropped: int = 0
        self._lock = asyncio.Lock()

    def enqueue(self, span: MeowSpanRecord) -> None:
        if len(self._queue) == self._queue.maxlen:
            self._dropped += 1
        self._queue.append(span)

    @property
    def pending_count(self) -> int:
        return len(self._queue)

    @property
    def dropped_count(self) -> int:
        return self._dropped

    async def flush(self) -> dict[str, Any]:
        async with self._lock:
            if not self._queue:
                return {"exported": 0, "dropped": self._dropped}
            total_exported = 0
            while self._queue:
                batch: list[MeowSpanRecord] = []
                while self._queue and len(batch) < self._batch_size:
                    batch.append(self._queue.popleft())
                res = await self._exporter.export_spans(batch)
                total_exported += int(res.get("exported", 0))
            return {"exported": total_exported, "dropped": self._dropped}


def build_native_otel_tracer_provider(
    *,
    service_name: str = "meow-service",
    otlp_endpoint: str | None = None,
) -> Any:
    """Build a native OpenTelemetry SDK TracerProvider (requires `uv sync --extra otel`)."""
    try:
        res_mod: Any = importlib.import_module("opentelemetry.sdk.resources")
        trace_mod: Any = importlib.import_module("opentelemetry.sdk.trace")
        export_mod: Any = importlib.import_module("opentelemetry.sdk.trace.export")
        otlp_mod: Any = importlib.import_module("opentelemetry.exporter.otlp.proto.http.trace_exporter")
    except ImportError as exc:
        raise RuntimeError(
            "OpenTelemetry SDK is not installed. Run `uv sync --extra otel` in MeowCore "
            "or use `OtlpHttpSpanExporter` for zero-extra OTLP/HTTP JSON export."
        ) from exc

    resource = res_mod.Resource.create({"service.name": service_name})
    provider = trace_mod.TracerProvider(resource=resource)
    exporter_kwargs: dict[str, Any] = {}
    if otlp_endpoint:
        exporter_kwargs["endpoint"] = otlp_endpoint
    provider.add_span_processor(export_mod.BatchSpanProcessor(otlp_mod.OTLPSpanExporter(**exporter_kwargs)))
    return provider
