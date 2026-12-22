"""Wave B Core Tests: B-01 Connection Pooling, B-02 Tenant Rate Limiting (Local + Redis), B-04 JSON Redacting Logs & Prometheus /metrics."""

from __future__ import annotations

import io
import json
import logging
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from meowcore import (
    PROMETHEUS_CONTENT_TYPE,
    HttpRerankAdapter,
    MeowMetricsRegistry,
    OpenAICompatibleChatAdapter,
    OpenAICompatibleConfig,
    OpenAICompatibleEmbeddingAdapter,
    TenantRateLimiter,
    configure_runtime_logging,
    install_standard_http_governance,
    make_tenant_rate_limit_dependency,
    mount_standard_ops_routes,
    normalize_route_bucket,
)


@pytest.mark.asyncio
async def test_b01_adapters_reuse_pooled_httpx_client_and_aclose() -> None:
    """B-01: Chat, Embedding, and Rerank adapters lazily reuse a single AsyncClient and close cleanly."""
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path.endswith("/chat/completions"):
            return httpx.Response(
                200,
                json={
                    "model": "gpt-4o-mini",
                    "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 2},
                },
            )
        if request.url.path.endswith("/embeddings"):
            return httpx.Response(200, json={"data": [{"index": 0, "embedding": [0.1, 0.2]}]})
        if request.url.path.endswith("/rerank"):
            return httpx.Response(200, json={"results": [{"index": 0, "relevance_score": 0.9}]})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    cfg = OpenAICompatibleConfig(
        base_url="https://api.example.test/v1",
        api_key="test-key",
        timeout_seconds=12.0,
        connect_timeout_seconds=3.0,
        max_connections=32,
        max_keepalive_connections=8,
    )

    chat = OpenAICompatibleChatAdapter(cfg, transport=transport)
    assert chat._client is None
    await chat.complete([{"role": "user", "content": "hi"}])
    first_client = chat._client
    assert first_client is not None
    assert not first_client.is_closed
    assert first_client.timeout.connect == 3.0
    assert first_client.timeout.read == 12.0
    await chat.complete([{"role": "user", "content": "hi again"}])
    assert chat._client is first_client
    await chat.aclose()
    assert chat._client is None
    assert first_client.is_closed

    async with OpenAICompatibleEmbeddingAdapter(cfg, transport=transport) as emb:
        v1 = await emb.embed(["alpha"])
        c1 = emb._client
        v2 = await emb.embed(["beta"])
        assert emb._client is c1
        assert v1 == [[0.1, 0.2]] and v2 == [[0.1, 0.2]]
    assert c1 is not None and c1.is_closed

    reranker = HttpRerankAdapter(cfg, transport=transport)
    r1 = await reranker.rerank("q", ["doc1"])
    rc1 = reranker._client
    r2 = await reranker.rerank("q", ["doc2"])
    assert reranker._client is rc1
    assert r1 == [(0, 0.9)] and r2 == [(0, 0.9)]
    await reranker.aclose()
    assert rc1 is not None and rc1.is_closed
    assert len(calls) == 6


class _FakeAsyncRedis:
    """In-memory async Redis stub verifying atomic Lua rate-limit path without Docker."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}

    async def eval(self, script: str, numkeys: int, key: str, ttl: int) -> list[int]:
        del script, numkeys
        self.counts[key] = self.counts.get(key, 0) + 1
        return [self.counts[key], ttl]


@pytest.mark.asyncio
async def test_b02_tenant_rate_limiter_redis_and_dependency() -> None:
    """B-02: TenantRateLimiter supports both local AtomicBoundedRateLimiter and Redis atomic Lua."""
    fake_redis = _FakeAsyncRedis()
    limiter = TenantRateLimiter(max_requests_per_minute=2, redis_client=fake_redis)
    assert limiter.uses_redis

    v1 = await limiter.check("tenant-a", "/v1/query", "POST", now_ts=1700000000.0)
    v2 = await limiter.check("tenant-a", "/v1/query", "POST", now_ts=1700000001.0)
    v3 = await limiter.check("tenant-a", "/v1/query", "POST", now_ts=1700000002.0)
    other = await limiter.check("tenant-b", "/v1/query", "POST", now_ts=1700000002.0)

    assert v1.allowed and v1.remaining == 1
    assert v2.allowed and v2.remaining == 0
    assert not v3.allowed and v3.reason == "REDIS_RPM_LIMIT_EXCEEDED" and v3.retry_after_seconds >= 1.0
    assert other.allowed

    assert normalize_route_bucket("/v1/sessions/sess_abc12345/stream") == "/v1/sessions/:id/stream"
    assert normalize_route_bucket("/mcp/tools/call") == "/mcp"


def test_b02_b04_http_governance_middleware_429_and_prometheus_metrics() -> None:
    """B-02 + B-04: Middleware returns 429 + Retry-After on burst, exempts /healthz+/metrics, and exports Prometheus."""
    app = FastAPI()
    ks = mount_standard_ops_routes(
        app,
        service_name="MeowTestSvc",
        admin_bearer_token="test-admin-token-1234567890abcdef",
        mount_metrics=False,
    )
    install_standard_http_governance(
        app,
        service_name="MeowTestSvc",
        max_requests_per_minute=2,
        kill_switch_provider=lambda: ks.state.level.value,
    )

    dep = make_tenant_rate_limit_dependency(max_requests_per_minute=10, service_name="MeowTestSvc")

    @app.post("/v1/work", dependencies=[Depends(dep)])
    async def do_work() -> dict[str, Any]:
        return {"ok": True}

    @app.post("/mcp")
    async def fake_mcp() -> dict[str, Any]:
        return {"jsonrpc": "2.0"}

    client = TestClient(app)

    # First 2 calls succeed for tenant-alpha, 3rd gets 429 + Retry-After
    r1 = client.post("/v1/work", headers={"X-Tenant-Id": "tenant-alpha"})
    r2 = client.post("/v1/work", headers={"X-Tenant-Id": "tenant-alpha"})
    r3 = client.post("/v1/work", headers={"X-Tenant-Id": "tenant-alpha"})
    assert r1.status_code == 200 and r1.headers["x-ratelimit-remaining"] == "1"
    assert r2.status_code == 200 and r2.headers["x-ratelimit-remaining"] == "0"
    assert r3.status_code == 429
    assert int(r3.headers["retry-after"]) >= 1
    assert r3.json()["code"] == "RATE_LIMIT_EXCEEDED"

    # Rotating spoofed X-Tenant-Id from the SAME peer IP MUST NOT bypass pre-auth 429
    rb = client.post("/v1/work", headers={"X-Tenant-Id": "tenant-beta"})
    assert rb.status_code == 429

    # /mcp is also protected by IP-keyed pre-auth rate limiting (separate coarse bucket)
    assert client.post("/mcp", headers={"X-Tenant-Id": "tenant-alpha"}).status_code == 200
    assert client.post("/mcp", headers={"X-Tenant-Id": "tenant-alpha"}).status_code == 200
    assert client.post("/mcp", headers={"X-Tenant-Id": "tenant-alpha"}).status_code == 429

    # /healthz and /metrics remain exempt even after burst
    for _ in range(5):
        assert client.get("/healthz", headers={"X-Tenant-Id": "tenant-alpha"}).status_code == 200

    metrics_resp = client.get("/metrics")
    assert metrics_resp.status_code == 200
    assert metrics_resp.headers["content-type"].startswith(PROMETHEUS_CONTENT_TYPE.split(";")[0])
    body = metrics_resp.text
    assert "meow_http_requests_total" in body
    assert "meow_rate_limit_rejected_total" in body
    assert 'meow_kill_switch_active{level="normal",service="MeowTestSvc"} 0' in body


def test_b04_structured_json_logging_redacts_secrets_and_pii() -> None:
    """B-04: JSON log formatter strips API keys, Bearer tokens, URL query strings, emails, and phones."""
    buf = io.StringIO()
    logger = configure_runtime_logging(
        "MeowAuditSvc",
        level=logging.INFO,
        stream=buf,
        logger_name="meowcore.test.b04_redaction",
        secrets_to_guard=["UltraSecretTokenValue987654"],
        force=True,
    )
    logger.propagate = False
    logger.info(
        "Call failed with Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456 "
        "key=sk-proj-secret1234567890abcdef email=alice@example.com phone=13812345678 "
        "url=https://api.example.com/v1?api_key=leak123 raw=UltraSecretTokenValue987654",
        extra={
            "trace_id": "trc_12345",
            "tenant_id": "tenant-a",
            "authorization": "Bearer top-secret-value",
            "detail": "contact bob@corp.test",
        },
    )
    line = buf.getvalue().strip()
    record = json.loads(line)
    assert record["service"] == "MeowAuditSvc"
    assert record["level"] == "INFO"
    assert record["trace_id"] == "trc_12345"
    assert record["authorization"] == "[REDACTED]"
    assert "sk-proj-secret1234567890abcdef" not in line
    assert "UltraSecretTokenValue987654" not in line
    assert "alice@example.com" not in line
    assert "bob@corp.test" not in line
    assert "13812345678" not in line
    assert "leak123" not in line
    assert "top-secret-value" not in line


def test_b04_metrics_registry_snapshot_and_bearer_guard() -> None:
    """B-04: /metrics supports optional Bearer token protection and custom counters."""
    reg = MeowMetricsRegistry(service_name="MeowMetricsCheck")
    reg.inc("meow_llm_calls_total", labels={"service": "MeowMetricsCheck", "model": "gpt-4o-mini", "status": "ok"})
    reg.inc("meow_budget_usd_total", 0.0125, labels={"service": "MeowMetricsCheck", "tenant": "t1"})
    snap = reg.snapshot()
    assert "meow_llm_calls_total" in snap

    app = FastAPI()
    mount_standard_ops_routes(
        app,
        service_name="MeowMetricsCheck",
        admin_bearer_token="adm-tok-12345678901234567890",
        metrics_registry=reg,
        metrics_bearer_token="prom-scrape-secret-123456",
    )
    client = TestClient(app)
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 403
    ok = client.get("/metrics", headers={"Authorization": "Bearer prom-scrape-secret-123456"})
    assert ok.status_code == 200
    assert 'meow_llm_calls_total{model="gpt-4o-mini",service="MeowMetricsCheck",status="ok"} 1' in ok.text
    assert 'meow_budget_usd_total{service="MeowMetricsCheck",tenant="t1"} 0.0125' in ok.text
