"""Comprehensive regression tests for all MeowCore P0/P1/P2 audit remediations."""

from __future__ import annotations

import io
import math
import subprocess
import zipfile
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from fractions import Fraction
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic_settings import SettingsConfigDict

from meowcore import (
    DEFAULT_LOCAL_HOSTS,
    DEFAULT_MODEL_PRICING,
    BearerAuthError,
    BillingAttribution,
    DialTimeDnsPinningGuard,
    DnsRebindingGuardMiddleware,
    DrfFairScheduler,
    EightEncodingStreamRedactor,
    EvalTrialOutcome,
    FiveTierOpaPolicyEngine,
    GoldenEvalCase,
    GoldenEvalRunner,
    MCPBearerAuthMiddleware,
    MeowBaseSettings,
    MeowSpanRecord,
    ModelAdapterError,
    OpenAICompatibleChatAdapter,
    OpenAICompatibleConfig,
    OtlpHttpSpanExporter,
    PinnedKeyEntry,
    PinnedKeyRegistry,
    SandboxSecurityError,
    SqliteTeamFinOpsStore,
    SqliteTombstoneRecordStore,
    SsrfBlockedError,
    StandardKillSwitchLevel,
    StoredRecordRow,
    TeamBudgetPolicy,
    TeamFinOpsLedger,
    ToolArgumentValidator,
    UnpricedModelError,
    canonicalize_jcs,
    get_mcp_principal,
    install_standard_http_governance,
    issue_hmac_ui_challenge,
    mount_metrics_route,
    mount_standard_ops_routes,
    parse_http_host_header,
    read_sandbox_git_diff_safely,
    redact_byok_telemetry_copy,
    repair_tool_json_bounded,
    resolve_allowed_hosts,
    resolve_contained_path,
    resolve_strict_environment,
    safe_extract_zip_streaming,
    sign_dual_authority_receipt,
    validate_url_ssrf,
    verify_dual_authority_receipt,
    verify_hmac_ui_challenge,
    verify_signed_bearer_token,
)


def test_p0_01_stream_redactor_zero_suffix_leak_across_chunks() -> None:
    """P0-01: Splitting an unbounded API key across chunks leaks ZERO suffix bytes."""
    redactor = EightEncodingStreamRedactor()
    part1 = ("A" * 64) + " " + "-".join(["sk", "proj", "1234567890abcdef"])
    part2 = "SECRET_TAIL_9876543210 end"
    out = redactor.feed_chunk(part1) + redactor.feed_chunk(part2) + redactor.flush()
    assert "SECRET_TAIL_9876543210" not in out
    assert "1234567890abcdef" not in out
    assert "[REDACTED_KEY]" in out
    assert out.endswith(" end")


def test_p0_02_preauth_ip_rate_limit_and_404_cardinality_cap() -> None:
    """P0-02 + P1-06: Spoofed X-Tenant-Id cannot bypass 429; 404 paths collapse to __unmatched__."""
    app = FastAPI()
    _, metrics = install_standard_http_governance(
        app,
        service_name="MeowAuditTest",
        max_requests_per_minute=2,
        mount_metrics=True,
        environment="dev",
    )

    @app.get("/v1/items/{item_id}")
    async def get_item(item_id: str) -> dict[str, str]:
        return {"item_id": item_id}

    client = TestClient(app)
    assert client.get("/v1/items/1", headers={"X-Tenant-Id": "t-1"}).status_code == 200
    assert client.get("/v1/items/2", headers={"X-Tenant-Id": "t-2"}).status_code == 200
    # 3rd request from same IP with a brand-new spoofed X-Tenant-Id MUST be 429
    assert client.get("/v1/items/3", headers={"X-Tenant-Id": "t-3"}).status_code == 429

    # Matched route template is recorded, not raw IDs
    snap = metrics.snapshot()
    req_series = snap["meow_http_requests_total"]
    routes = {entry["labels"]["route"] for entry in req_series}
    assert "/v1/items/{item_id}" in routes

    # 404 fuzz paths collapse to __unmatched__
    app2 = FastAPI()
    _, metrics2 = install_standard_http_governance(
        app2,
        service_name="MeowFuzzTest",
        max_requests_per_minute=100,
        mount_metrics=False,
        environment="dev",
    )
    c2 = TestClient(app2)
    for i in range(5):
        assert c2.get(f"/random-missing-path-{i}").status_code == 404
    routes2 = {e["labels"]["route"] for e in metrics2.snapshot()["meow_http_requests_total"]}
    assert routes2 == {"__unmatched__"}


def test_p0_02_mcp_bearer_auth_binds_principal_and_supports_async() -> None:
    """P0-02: MCPBearerAuthMiddleware awaits async verifiers and binds principal to scope & ContextVar."""
    app = FastAPI()

    async def async_verifier(auth_header: str | None) -> dict[str, str]:
        if auth_header != "Bearer valid-async-token":
            raise BearerAuthError("AUTH_INVALID", "bad token")
        return {"tenant_id": "tenant-verified", "user_id": "u-42"}

    app.add_middleware(MCPBearerAuthMiddleware, verifier=async_verifier)

    @app.post("/mcp")
    async def mcp_endpoint() -> dict[str, Any]:
        principal = get_mcp_principal()
        return {"principal": principal}

    client = TestClient(app)
    assert client.post("/mcp").status_code == 401
    assert client.post("/mcp", headers={"Authorization": "Bearer bad"}).status_code == 401
    ok = client.post("/mcp", headers={"Authorization": "Bearer valid-async-token"})
    assert ok.status_code == 200
    assert ok.json()["principal"] == {"tenant_id": "tenant-verified", "user_id": "u-42"}
    # ContextVar is cleanly reset after request
    assert get_mcp_principal() is None


def test_p0_02_metrics_fail_closed_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    """P0-02: GET /metrics fails closed (503) in production when MEOW_METRICS_BEARER_TOKEN is unset/weak."""
    monkeypatch.delenv("MEOW_METRICS_BEARER_TOKEN", raising=False)
    app = FastAPI()
    mount_metrics_route(app, service_name="MeowProd", environment="production")
    client = TestClient(app)
    assert client.get("/metrics").status_code == 503

    # Strong token allows authenticated scrape in production
    strong = "k9X!mP2$vL8#qR4@wT7^nB3&cZ6*fH1%"
    app2 = FastAPI()
    mount_metrics_route(app2, service_name="MeowProd", environment="production", metrics_bearer_token=strong)
    c2 = TestClient(app2)
    assert c2.get("/metrics").status_code == 401
    assert c2.get("/metrics", headers={"Authorization": f"Bearer {strong}"}).status_code == 200


def test_p0_03_strict_environment_and_global_env_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    """P0-03: MEOW_ENV=production & MEOW_HMAC_SECRET propagate to MeowBaseSettings subclasses."""

    class _SubSettings(MeowBaseSettings):
        model_config = SettingsConfigDict(env_prefix="MEOWSUB_", extra="ignore")

    monkeypatch.setenv("MEOW_ENV", "production")
    monkeypatch.delenv("MEOW_HMAC_SECRET", raising=False)
    assert resolve_strict_environment("MEOWSUB") == "production"
    # Default weak hmac_secret MUST fail closed because MEOW_ENV=production propagated
    with pytest.raises(ValueError, match="FAIL_CLOSED_SECRET_VIOLATION"):
        _SubSettings()

    # Providing strong MEOW_HMAC_SECRET satisfies validation
    monkeypatch.setenv("MEOW_HMAC_SECRET", "k9X!mP2$vL8#qR4@wT7^nB3&cZ6*fH1%yJ5")
    s = _SubSettings()
    assert s.environment == "production"
    assert s.hmac_secret == "k9X!mP2$vL8#qR4@wT7^nB3&cZ6*fH1%yJ5"


def test_p0_04_dns_rebinding_guard_and_host_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    """P0-04 + P2-01: RFC 3986 Host parser, IPv6, K8s probe exemption, host.docker.internal, hyphenated env."""
    assert "host.docker.internal" in DEFAULT_LOCAL_HOSTS
    monkeypatch.setenv("MEOWHUB_PROXY_ALLOWED_HOSTS", "proxy.internal")
    hosts = resolve_allowed_hosts("meowhub-proxy")
    assert "proxy.internal" in hosts and "host.docker.internal" in hosts

    assert parse_http_host_header("[::1]:8000") == "::1"
    assert parse_http_host_header("localhost:8010") == "localhost"
    assert parse_http_host_header("[localhost]evil.com") is None
    assert parse_http_host_header("localhost:80@evil.com") is None
    assert parse_http_host_header(":443") is None
    assert parse_http_host_header("") is None

    app = FastAPI()
    app.add_middleware(DnsRebindingGuardMiddleware, allowed_hosts=hosts)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, str]:
        return {"status": "ready"}

    @app.get("/v1/ping")
    async def ping() -> dict[str, str]:
        return {"pong": "ok"}

    client = TestClient(app)
    # K8s Kubelet Pod-IP probes MUST succeed (200)
    assert client.get("/healthz", headers={"Host": "10.244.1.25:8000"}).status_code == 200
    assert client.get("/readyz", headers={"Host": "10.244.1.25:8000"}).status_code == 200
    # Valid IPv6 and host.docker.internal succeed
    assert client.get("/v1/ping", headers={"Host": "[::1]:8000"}).status_code == 200
    assert client.get("/v1/ping", headers={"Host": "host.docker.internal:8000"}).status_code == 200
    # Attacker / smuggled / empty Host blocked with 403
    assert client.get("/v1/ping", headers={"Host": "evil.attacker.invalid"}).status_code == 403
    assert client.get("/v1/ping", headers={"Host": "localhost:80@evil.com"}).status_code == 403
    assert client.get("/v1/ping", headers={"Host": "[localhost]evil.com"}).status_code == 403


def test_p1_01_p1_02_path_symlink_zip_and_git_diff_security(tmp_path: Path) -> None:
    """P1-01 + P1-02: Internal symlink to .git blocked; git diff rejects .git symlinks and handles packed-refs."""
    ws = tmp_path / "ws"
    (ws / ".git" / "hooks").mkdir(parents=True)
    (ws / "safe_link").symlink_to(ws / ".git")
    with pytest.raises(SandboxSecurityError, match="PROTECTED_METADATA_WRITE_FORBIDDEN"):
        resolve_contained_path(ws, "safe_link/hooks/pre-commit")

    # safe_extract_zip_streaming rejects pre-existing parent symlink
    unzip_dir = tmp_path / "unzip"
    outside = tmp_path / "outside"
    unzip_dir.mkdir()
    outside.mkdir()
    (unzip_dir / "sub").symlink_to(outside)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("sub/pwn.txt", b"hello")
    with pytest.raises(SandboxSecurityError, match="ZIP_PARENT_SYMLINK_ESCAPE"):
        safe_extract_zip_streaming(buf.getvalue(), unzip_dir)

    # read_sandbox_git_diff_safely rejects symlink inside .git
    bad_repo = tmp_path / "bad_repo"
    (bad_repo / ".git").mkdir(parents=True)
    secret_file = tmp_path / "host_secret.txt"
    secret_file.write_text("secret", encoding="utf-8")
    (bad_repo / ".git" / "HEAD").symlink_to(secret_file)
    with pytest.raises(SandboxSecurityError, match="GIT_SYMLINK_FORBIDDEN"):
        read_sandbox_git_diff_safely(bad_repo)

    # Real repo with packed-refs (after git gc) reports clean status
    good_repo = tmp_path / "good_repo"
    good_repo.mkdir()
    subprocess.run(["git", "init"], cwd=good_repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=good_repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=good_repo, check=True)
    (good_repo / "hello.txt").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "hello.txt"], cwd=good_repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=good_repo, check=True, capture_output=True)
    subprocess.run(["git", "gc"], cwd=good_repo, check=True, capture_output=True)
    diff_res = read_sandbox_git_diff_safely(good_repo)
    assert diff_res["has_git"] is True
    assert diff_res["status_lines"] == []


def test_p1_03_p1_04_ssrf_doh_dot_ipv6_and_otlp_redaction() -> None:
    """P1-03 + P1-04: Trailing-dot DoH, DoT :853, empty-user @, IPv6 Host header, and OTLP deep redaction."""
    with pytest.raises(SsrfBlockedError):
        validate_url_ssrf("https://dns.google./dns-query", resolver=lambda h, p: ["8.8.8.8"])
    with pytest.raises(SsrfBlockedError):
        validate_url_ssrf("https://example.com:853/query", resolver=lambda h, p: ["93.184.216.34"])
    with pytest.raises(SsrfBlockedError):
        validate_url_ssrf("https://@example.com/", resolver=lambda h, p: ["93.184.216.34"])

    guard = DialTimeDnsPinningGuard(resolver_override={"2606:4700::1": ["2606:4700::1"]})
    pinned = guard.validate_and_pin("https://[2606:4700::1]/v1", host_header="[2606:4700::1]:443")
    assert pinned.pinned_ip == "2606:4700::1"
    with pytest.raises(SsrfBlockedError):
        guard.validate_and_pin("https://[2606:4700::1]/v1", host_header=":443")

    synthetic_key = "-".join(["sk", "proj", "1234567890abcdef123456"])
    redacted = redact_byok_telemetry_copy(
        {
            "x-api-key": "raw-secret",
            "password": "pw",
            "nested": [[f"Bearer {synthetic_key}", "https://api.test/v1?token=abc"]],
        }
    )
    assert redacted["x-api-key"] == "[redacted]"
    assert redacted["password"] == "[redacted]"
    nested = redacted["nested"]
    assert isinstance(nested, list) and synthetic_key not in str(nested)
    assert "token=abc" not in str(nested)


def test_p1_05_p2_04_billing_dedup_pricing_drf_and_eval_fail_closed() -> None:
    """P1-05 + P2-04: Duplicate dedup_token releases reservation, standard models priced, DRF no leak."""
    for model_name in ("gpt-4o-mini", "gpt-4o", "gpt-4.1-mini", "gpt-5", "claude-sonnet-4-20250514"):
        assert model_name in DEFAULT_MODEL_PRICING

    ledger = TeamFinOpsLedger()
    attr = BillingAttribution(org_id="o1", team_id="t1", model_id="gpt-4o-mini")
    ledger.set_team_budget(TeamBudgetPolicy(org_id="o1", team_id="t1", monthly_hard_cap_usd=Fraction(10)))
    r1, _, _ = ledger.reserve_llm_budget(
        attribution=attr, estimated_input_tokens=1_000_000, max_output_tokens=1_000_000, dedup_token="dup-1"
    )
    r2, _, _ = ledger.reserve_llm_budget(
        attribution=attr, estimated_input_tokens=1_000_000, max_output_tokens=1_000_000, dedup_token="dup-1"
    )
    c1 = ledger.commit_llm_usage(r1.reservation_id, input_uncached_tokens=100_000, output_tokens=50_000)
    c2 = ledger.commit_llm_usage(r2.reservation_id, input_uncached_tokens=100_000, output_tokens=50_000)
    assert c1 == c2
    assert r2.status == "RELEASED"

    # DRF scheduler does not leak rejected tenants and prunes on release
    drf = DrfFairScheduler(total_vcpus=8.0, total_ram_gb=16.0, max_dominant_share_per_tenant=0.5)
    ok, _ = drf.admit_sandbox("big-tenant", vcpus=6.0, ram_gb=4.0)
    assert not ok
    assert "big-tenant" not in drf._usage
    ok2, _ = drf.admit_sandbox("ok-tenant", vcpus=2.0, ram_gb=4.0)
    assert ok2
    drf.release_sandbox("ok-tenant", vcpus=2.0, ram_gb=4.0)
    assert "ok-tenant" not in drf._usage


@pytest.mark.asyncio
async def test_p1_05_eval_runner_fails_closed_on_unpriced_model() -> None:
    async def _exec(case: GoldenEvalCase, trial: int) -> EvalTrialOutcome:
        del case, trial
        return EvalTrialOutcome(output_text="ok", prompt_tokens=10, completion_tokens=5, model_id="unknown-live-model")

    runner = GoldenEvalRunner(executor=_exec)
    with pytest.raises(UnpricedModelError):
        await runner.run([GoldenEvalCase(case_id="c1", prompt="hi", expected_substrings=["ok"])], trials_per_case=1)


def test_p1_07_p1_18_p2_08_protocol_readyz_and_crypto_hardening() -> None:
    """P1-07 + P1-18 + P2-08: Empty secret rejected, /readyz 503 on GLOBAL_KILL, shed_lanes persisted, crypto checks."""
    with pytest.raises(BearerAuthError):
        verify_signed_bearer_token("Bearer v1.abc.def", secret="")

    app = FastAPI()
    ks = mount_standard_ops_routes(
        app,
        service_name="MeowReadyTest",
        admin_bearer_token="adm-secret-token-1234567890abcdef",
        environment="dev",
    )
    client = TestClient(app)
    assert client.get("/readyz").status_code == 200
    res = client.post(
        "/v1/admin/kill-switch",
        headers={"Authorization": "Bearer adm-secret-token-1234567890abcdef"},
        json={"level": "tool_shedding", "shed_lanes": ["extract", "web_search"]},
    )
    assert res.status_code == 200
    assert res.json()["shed_lanes"] == ["extract", "web_search"]
    assert ks.state.shed_lanes == ("extract", "web_search")

    ks.update(level=StandardKillSwitchLevel.GLOBAL_KILL, reason="incident")
    r_down = client.get("/readyz")
    assert r_down.status_code == 503
    assert r_down.json()["ready"] is False

    # Crypto: naive expiresAt returns (False, "HMAC_CHALLENGE_TAMPERED", None) instead of TypeError
    secret = "k9X!mP2$vL8#qR4@wT7^nB3&cZ6*fH1%"
    ch = issue_hmac_ui_challenge({"ticketId": "t1", "expiresAt": "2099-01-01T00:00:00"}, secret)
    ok_ch, reason_ch, _ = verify_hmac_ui_challenge(ch, secret)
    assert not ok_ch and reason_ch == "HMAC_CHALLENGE_TAMPERED"

    # Crypto: non-string dict key raises TypeError in canonicalize_jcs
    with pytest.raises(TypeError, match="JCS_NON_STRING_DICT_KEY"):
        canonicalize_jcs({1: "a"})

    # Crypto: tampered receipt_hash is rejected; expired signing key is rejected
    reg = PinnedKeyRegistry.create_default_dev_registry()
    rcpt = sign_dual_authority_receipt(
        reg,
        receipt_type="human.approval.v1",
        key_id="approver-ed25519-k1",
        ticket_id="t1",
        org_id="o1",
        policy_version="v1",
        action_digest="abc",
        plan_hash="def",
        idempotency_key="ik1",
        parent_approval_ref=None,
        previous_receipt_hash="0" * 64,
    )
    tampered = type(rcpt)(**{**rcpt.__dict__, "receipt_hash": "f" * 64})
    ok_r, reason_r = verify_dual_authority_receipt(
        reg, tampered, expected_action_digest="abc", expected_plan_hash="def", expected_policy_version="v1"
    )
    assert not ok_r and reason_r == "RECEIPT_HASH_TAMPERED"

    expired_priv = Ed25519PrivateKey.generate()
    reg.register(
        PinnedKeyEntry(
            key_id="expired-k1",
            role="human_approver",
            public_key=expired_priv.public_key(),
            private_key=expired_priv,
            expires_at=datetime.now(UTC) - timedelta(seconds=10),
        )
    )
    with pytest.raises(PermissionError, match="EXPIRED_SIGNING_KEY"):
        reg.get_signing_private_key("expired-k1", "human_approver")


def test_p1_08_p2_05_p2_07_stores_tool_validation_and_opa_edit(tmp_path: Path) -> None:
    """P1-08 + P2-05 + P2-07: Cross-tenant overwrite blocked, NaN/Inf rejected, string-aware JSON repair, OPA edit."""
    store = SqliteTombstoneRecordStore(tmp_path / "tomb.db")
    try:
        row1 = StoredRecordRow(
            record_id="rec-1",
            tenant_id="tenant-a",
            owner_id="user-1",
            kind="semantic",
            content="hello",
            content_hash="h1",
            valid_at_iso="2026-12-21T00:00:00+00:00",
            invalid_at_iso=None,
            observed_at_iso="2026-12-21T00:00:00+00:00",
            human_locked=False,
            confidence=0.9,
            epoch_id=1,
            metadata={},
        )
        store.put_record(row1)
        row_hijack = replace(row1, tenant_id="tenant-b")
        with pytest.raises(PermissionError, match="CROSS_TENANT_RECORD_OVERWRITE_FORBIDDEN"):
            store.put_record(row_hijack)
    finally:
        store.close()

    finops = SqliteTeamFinOpsStore(tmp_path / "finops.db")
    try:
        attr = BillingAttribution(org_id="o1", team_id="t1", model_id="gpt-4o-mini")
        finops.set_team_budget(TeamBudgetPolicy(org_id="o1", team_id="t1", monthly_hard_cap_usd=Fraction(1)))
        entry, _, _ = finops.record_llm_usage(attribution=attr, input_uncached_tokens=1000, output_tokens=1000)
        assert entry is not None
    finally:
        finops.close()

    # ToolArgumentValidator rejects NaN / Inf and preserves commas inside strings
    num_schema = {"type": "object", "properties": {"x": {"type": "number", "minimum": 0, "maximum": 10}}}
    assert ToolArgumentValidator.validate(num_schema, {"x": math.nan}).ok is False
    assert ToolArgumentValidator.validate(num_schema, {"x": math.inf}).ok is False
    repaired, did_repair = repair_tool_json_bounded('{"code": "a,}", "b": 1,}')
    assert did_repair is True and repaired == {"code": "a,}", "b": 1}

    # FiveTierOpaPolicyEngine limits parallel "edit" calls just like "write"
    opa = FiveTierOpaPolicyEngine()
    opa.evaluate_tool_call(response_turn_id="turn-edit", tool_name="edit", args={"path": "a.py"})
    opa.evaluate_tool_call(response_turn_id="turn-edit", tool_name="edit", args={"path": "b.py"})
    third = opa.evaluate_tool_call(response_turn_id="turn-edit", tool_name="edit", args={"path": "c.py"})
    assert third.decision == "denied"
    assert third.matched_rule_id == "org_limit_parallel_writes"


@pytest.mark.asyncio
async def test_p2_02_p2_03_adapter_sse_keepalive_3xx_reasoning_and_otlp_3xx() -> None:
    """P2-02 + P2-03: Empty SSE data: skipped, 3xx rejected, reasoning model omits temperature."""
    seen_bodies: list[dict[str, Any]] = []

    def _chat_handler(req: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(req.content.decode("utf-8"))
        seen_bodies.append(body)
        if body.get("stream"):
            sse = 'data:\n\ndata: {"choices":[{"delta":{"content":"hi"}}]}\n\ndata: [DONE]\n\n'
            return httpx.Response(200, content=sse.encode("utf-8"))
        if body.get("model") == "redirect-model":
            return httpx.Response(302, headers={"Location": "https://other.test"})
        return httpx.Response(
            200,
            json={
                "model": body["model"],
                "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2},
            },
        )

    adapter = OpenAICompatibleChatAdapter(
        OpenAICompatibleConfig(base_url="https://api.test/v1", api_key="k", model="gpt-5"),
        transport=httpx.MockTransport(_chat_handler),
    )
    await adapter.complete([{"role": "user", "content": "hi"}], temperature=0.5)
    assert "temperature" not in seen_bodies[-1]

    chunks = [c async for c in adapter.stream([{"role": "user", "content": "hi"}])]
    assert len(chunks) == 1 and chunks[0]["choices"][0]["delta"]["content"] == "hi"

    with pytest.raises(ModelAdapterError):
        await adapter.complete([{"role": "user", "content": "hi"}], model="redirect-model")
    await adapter.aclose()

    # OTLP exporter fails on 3xx redirect
    exporter = OtlpHttpSpanExporter(
        endpoint="https://otel.test",
        transport=httpx.MockTransport(lambda req: httpx.Response(302, headers={"Location": "https://other.test"})),
    )
    span = MeowSpanRecord(span_id="sp_1", trace_id="tr_1", name="op", kind="SERVER", status="OK", attributes={})
    with pytest.raises(RuntimeError, match="OTLP_EXPORT_FAILED"):
        await exporter.export_spans([span])
