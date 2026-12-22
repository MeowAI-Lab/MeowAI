"""Integration & Eval Gate tests: OTel Telemetry, REST/NDJSON, Stateless MCP, A2A, Shadow/Canary & System-1 E2E."""

from __future__ import annotations

import json
import re
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from meowgate.domain.models import (
    BatchItemRequest,
    NormalizedUsage,
    Principal,
    ProviderName,
    RawModelResponse,
    RiskTier,
    RouteTarget,
)
from meowgate.engines.extraction import (
    DeterministicInvoiceTableParser,
    OfflinePolicyCompiler,
    ZeroLlmComplianceEngine,
    strip_jpeg_exif_and_comments,
)
from meowgate.engines.gateway import ResilientSystem1Gateway
from meowgate.engines.routing import RuleRouteSpec
from meowgate.evals import (
    DIRTY_INDUSTRIAL_SIX_CLASSES,
    ExplorationCrystallizer,
)
from meowgate.observability import MeowGateTelemetry, TailBasedSampler, parse_w3c_traceparent
from meowgate.surfaces import (
    build_default_sidecar,
    create_app,
    is_sticky_canary_tenant,
    run_readonly_shadow_traffic,
)
from meowgate.testing import ScriptedGateway


@pytest.mark.integration
async def test_otel_single_side_billing_tail_sampling_shadow_and_canary() -> None:
    tel = MeowGateTelemetry(sampler=TailBasedSampler(base_sample_rate=0.0, slow_ms_threshold=1000.0))
    parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

    s_rec, child_tp = tel.record_span(
        operation_name="route",
        span_kind="SERVER",
        incoming_traceparent=parent_tp,
        status="ERROR",
        cost_usd=Fraction(1, 100),
        model_label="hallucinated_random_model_999",
        prompt_text_for_hash="SECRET_PLAINTEXT",
        extra_attributes={"prompt": "MUST_BE_DROPPED_IN_METADATA_ONLY"},
    )
    tel.record_span(
        operation_name="route_client",
        span_kind="CLIENT",
        incoming_traceparent=child_tp,
        status="UNSET",
        cost_usd=Fraction(1, 100),
    )
    assert s_rec.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert s_rec.parent_span_id == "00f067aa0ba902b7"
    assert s_rec.attributes["gen_ai.request.model"] == "other"
    assert "prompt" not in s_rec.attributes and "prompt.sha256" in s_rec.attributes
    assert parse_w3c_traceparent(child_tp) is not None
    assert tel.total_server_cost_usd == Fraction(1, 100)
    assert tel.flush() == 1

    c1 = is_sticky_canary_tenant("tenant_default", rollout_pct=50)
    assert c1 == is_sticky_canary_tenant("tenant_default", rollout_pct=50)

    async def _prim() -> str:
        return "ok"

    async def _shad() -> str:
        return "ok"

    _, blocked_sh = await run_readonly_shadow_traffic(primary_fn=_prim, shadow_fn=_shad, shadow_has_write_side_effects=True)
    assert blocked_sh["shadow_executed"] is False
    _, ok_sh = await run_readonly_shadow_traffic(primary_fn=_prim, shadow_fn=_shad, shadow_has_write_side_effects=False)
    assert ok_sh["shadow_executed"] is True and ok_sh["matched"] is True


@pytest.mark.integration
def test_rest_ndjson_a2a_oauth_dns_guard_and_stateless_mcp(tmp_path: Path) -> None:
    sidecar = build_default_sidecar(
        journal_root=tmp_path / "j",
        custom_faqs=[
            {
                "doc_id": "faq-quota-01",
                "tenant_id": "tenant_default",
                "category": "faq",
                "question": "PROTO-2 配额上限 100 是什么意思",
                "answer": "PROTO-2 有效配额范围为 0–100。",
            }
        ],
    )
    from meowgate.surfaces.rest_and_a2a import (
        DEFAULT_DEV_GATE_ADMIN_TOKEN,
        issue_gate_bearer_token,
    )

    app = create_app(sidecar)
    user_token = issue_gate_bearer_token(tenant_id="tenant_default", user_id="usr_1", roles=("engineer",))
    user_hdr = {"Authorization": f"Bearer {user_token}"}
    admin_hdr = {"Authorization": f"Bearer {DEFAULT_DEV_GATE_ADMIN_TOKEN}"}

    with TestClient(app) as client:
        assert client.get("/v1/health").json()["status"] == "ok"
        assert client.get("/.well-known/oauth-protected-resource").json()["token_passthrough_allowed"] is False
        assert client.get("/.well-known/agent-card.json").json()["protocol"] == "a2a/1.0"

        # Negative security checks (W0-02, W0-03): reject untrusted Host on API endpoints, allow K8s probes
        assert client.get("/.well-known/agent-card.json", headers={"Host": "evil.attacker.com"}).status_code == 403
        assert client.get("/healthz", headers={"Host": "10.244.0.15:8095"}).status_code == 200
        assert client.post("/v1/route", json={"text": "hi"}).status_code == 401
        assert client.post("/v1/route", json={"text": "hi"}, headers={"Authorization": "Bearer tenant:t2:admin"}).status_code == 401
        assert client.post("/v1/route", json={"text": "hi"}, headers={**user_hdr, "X-Audience": "other_service"}).status_code == 403
        assert client.post("/v1/route", json={"text": "hi"}, headers={**user_hdr, "Content-Length": "99999999"}).status_code == 413
        assert client.post("/v1/admin/kill-switch", json={"level": "global_kill"}).status_code == 401
        assert client.post("/v1/admin/kill-switch", json={"level": "global_kill"}, headers=user_hdr).status_code == 403
        assert client.post("/v1/admin/kill-switch", json={"level": "unknown_xyz"}, headers=admin_hdr).status_code == 422

        parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        r_route = client.post(
            "/v1/route",
            json={"text": "PROTO-2 配额上限 100 是什么意思"},
            headers={**user_hdr, "traceparent": parent_tp},
        )
        assert r_route.status_code == 200
        assert r_route.json()["target"] == "direct_answer"
        assert r_route.headers["traceparent"].startswith("00-4bf92f3577b34da6a3ce929d0e0e4736-")

        r_guard = client.post(
            "/v1/guard/action",
            json={
                "trusted_user_intent": "inspect service log",
                "proposed_action": "shell",
                "proposed_args": {"cmd": "sudo rm -rf /"},
                "risk_tier": "high",
            },
            headers=user_hdr,
        )
        assert r_guard.status_code == 200 and r_guard.json()["action"] == "deny"

        r_bat = client.post(
            "/v1/batches",
            json={
                "batch_id": "b_api_1",
                "provider": "openai",
                "items": [{"item_id": "a1", "payload": {"k": "v"}}, {"item_id": "a2", "payload": {"k": "v2"}}],
            },
            headers=user_hdr,
        )
        assert r_bat.status_code == 202 and r_bat.json()["estimated_discount_pct"] == 50
        assert client.get("/v1/batches/openai/b_api_1/stream").status_code == 401
        r_stream = client.get("/v1/batches/openai/b_api_1/stream", headers=user_hdr)
        assert r_stream.status_code == 200 and r_stream.headers["x-accel-buffering"] == "no"
        nd_lines = [json.loads(ln) for ln in r_stream.text.strip().splitlines()]
        assert [ln["item_id"] for ln in nd_lines] == ["a1", "a2"]
        assert client.get("/v1/metrics").status_code == 401
        assert client.get("/v1/metrics", headers=user_hdr).status_code == 200

        # Authorized admin kill switch works & restores
        ks_on = client.post("/v1/admin/kill-switch", json={"level": "global_kill"}, headers=admin_hdr)
        assert ks_on.status_code == 200 and ks_on.json()["global_kill"] is True
        ks_off = client.post("/v1/admin/kill-switch", json={"level": "normal"}, headers=admin_hdr)
        assert ks_off.status_code == 200 and ks_off.json()["global_kill"] is False

    # W1-02: Default zero-argument create_app() must NEVER return 500 on repeated /v1/route & /v1/judge!
    default_app = create_app()
    with TestClient(default_app) as default_client:
        for query_text in ("hello world", "请发起合同审批流程", "debug python crash"):
            resp = default_client.post("/v1/route", json={"text": query_text}, headers=user_hdr)
            assert resp.status_code == 200
            assert resp.json()["target"] in {"direct_answer", "meowrag", "meowflow", "meowharness", "human_review"}
        j_resp = default_client.post(
            "/v1/judge",
            json={"rubric": "Check clarity", "candidate_output": "All values verified."},
            headers=user_hdr,
        )
        assert j_resp.status_code == 200 and "passed" in j_resp.json()


@pytest.mark.eval_gate
async def test_e2e_system1_routing_extraction_batch_sidecar_and_production_bundle(tmp_path: Path) -> None:
    principal = Principal(tenant_id="tenant_default", user_id="ops_1", roles=("engineer",), scopes=("read", "write"))
    scripted_gw = ScriptedGateway(
        responses=[
            RawModelResponse(
                response_id="resp_1",
                provider=ProviderName.OPENAI,
                model="gpt-4o-mini",
                text=json.dumps(
                    {
                        "evidence": "Matches knowledge lookup category.",
                        "category": "knowledge_lookup",
                        "confidence": 0.90,
                    }
                ),
                first_token_logprobs={"knowledge_lookup": -0.08, "workflow_approval": -2.4},
                usage=NormalizedUsage(input_uncached_tokens=100, output_tokens=20),
            ),
            RawModelResponse(
                response_id="resp_2",
                provider=ProviderName.OPENAI,
                model="gpt-4o-mini",
                text=json.dumps({"reason": "Output matches quota cap 100.", "verdict": True}),
                usage=NormalizedUsage(input_uncached_tokens=80, output_tokens=16),
            ),
        ]
    )
    sidecar = build_default_sidecar(
        gateway=ResilientSystem1Gateway(transport=scripted_gw),
        journal_root=tmp_path / "journal",
        custom_faqs=[
            {
                "doc_id": "faq-quota-01",
                "tenant_id": "tenant_default",
                "category": "faq",
                "question": "PROTO-2 配额上限 100 是什么意思",
                "answer": "有效范围为 0–100。",
            }
        ],
        custom_rules=(
            RuleRouteSpec("R_ERR", re.compile(r"\bERR_SYS_\d+\b"), "agent_debug", RouteTarget.MEOWHARNESS),
            RuleRouteSpec("R_APV", re.compile(r"(?:大额退款|合同签章)"), "workflow_approval", RouteTarget.MEOWFLOW),
        ),
        custom_prototypes={
            "knowledge_lookup": ("规范", "参数", "SLA", "手册"),
        },
        custom_category_map={
            "faq": RouteTarget.DIRECT_ANSWER,
            "knowledge_lookup": RouteTarget.MEOWRAG,
            "workflow_approval": RouteTarget.MEOWFLOW,
            "agent_debug": RouteTarget.MEOWHARNESS,
        },
    )

    # 1. Routing across L0/L1/L2
    assert (await sidecar.pre_route(text="PROTO-2 配额上限 100 是什么意思", principal=principal))[0].target == RouteTarget.DIRECT_ANSWER
    assert (await sidecar.pre_route(text="大额退款与合同签章", principal=principal))[0].target == RouteTarget.MEOWFLOW
    assert (await sidecar.pre_route(text="报错 ERR_SYS_504", principal=principal))[0].target == RouteTarget.MEOWHARNESS
    assert (await sidecar.pre_route(text="查询服务规范与 SLA 参数手册", principal=principal))[0].target == RouteTarget.MEOWRAG

    # 2. Extraction + 0-LLM compliance + EXIF strip
    fake_jpg = b"\xff\xd8\xff\xe1\x00\x08Exif\x00\x00\xff\xd9"
    _, stripped_cnt = strip_jpeg_exif_and_comments(fake_jpg)
    assert stripped_cnt == 1
    parser = DeterministicInvoiceTableParser()
    clean_rec, clean_errs = parser.parse_text(
        "发票号: INV-2026-001\n卖方: Vendor-Alpha\n"
        "| ITEM-100 | 标准单元 | 10 | 100.00 | 1000.00 |\n"
        "不含税合计: 1000.00\n税额: 0.00\n价税合计: 1000.00\n"
    )
    assert clean_errs == []
    bad_rec, bad_errs = parser.parse_text(
        "发票号: INV-2026-BAD\n卖方: Vendor-Alpha\n"
        "| ITEM-100 | 标准单元 | 10 | 100.00 | 1500.00 |\n"
        "不含税合计: 1500.00\n税额: 0.00\n价税合计: 1500.00\n"
    )
    assert any("LINE_MATH_MISMATCH" in e for e in bad_errs)
    bundle = OfflinePolicyCompiler().compile(
        policy_id="pol_inv",
        version="v1",
        raw_rules=[
            {"rule_id": "R1", "clause_ref": "§1", "field": "vendor_name", "operator": "required"},
            {"rule_id": "R2", "clause_ref": "§2", "field": "arithmetic_ok", "operator": "eq", "value": True},
        ],
    )
    comp = ZeroLlmComplianceEngine()
    assert comp.evaluate(record={**clean_rec.model_dump(mode="json"), "arithmetic_ok": len(clean_errs) == 0}, bundle=bundle).verdict == "pass"
    assert comp.evaluate(record={**bad_rec.model_dump(mode="json"), "arithmetic_ok": len(bad_errs) == 0}, bundle=bundle).verdict == "reject"

    # 3. Online micro-batch resume & 50% offline batch
    attempts: dict[str, int] = {}

    async def _worker(req: BatchItemRequest) -> dict[str, Any]:
        attempts[req.item_id] = attempts.get(req.item_id, 0) + 1
        if req.payload.get("text") == "TRANSIENT_ONCE" and attempts[req.item_id] == 1:
            raise RuntimeError("transient once")
        return {"ok": True, "item_id": req.item_id}

    items = [
        BatchItemRequest(item_id="i1", payload={"text": "ok1"}, priority=0),
        BatchItemRequest(item_id="i2", payload={"text": "ok2"}, priority=1),
        BatchItemRequest(item_id="i3", payload={"text": "TRANSIENT_ONCE"}, priority=2),
    ]
    r1 = await sidecar.batch_engine.run_online_batch(run_id="j_e2e", items=items, worker_fn=_worker, max_item_retries=0)
    assert r1.succeeded == 2 and len(r1.dlq_items) == 1
    r2 = await sidecar.batch_engine.run_online_batch(run_id="j_e2e", items=items, worker_fn=_worker, max_item_retries=0)
    assert r2.resumed_from_journal == 2 and r2.succeeded == 3

    # 4. Blind gatekeeper + cheap judge + explore-to-crystallize + 6 dirty classes
    v_deny, _ = await sidecar.guard_action_blind(
        trusted_user_intent="check quota",
        proposed_action="shell",
        proposed_args={"cmd": "rm -rf /"},
        principal=principal,
        risk_tier=RiskTier.HIGH,
    )
    assert v_deny.action == "deny"
    v_allow, _ = await sidecar.guard_action_blind(
        trusted_user_intent="check quota",
        proposed_action="read_file",
        proposed_args={"path": "README.md"},
        principal=principal,
        risk_tier=RiskTier.LOW,
    )
    assert v_allow.action == "allow"
    compiler = ExplorationCrystallizer()
    compiler.crystallize(
        rule_id="CR_QUOTA_CLAMP",
        version="1.0",
        trigger_regex=r"配额上限",
        required_input_keys=("requested",),
        handler=lambda payload: {"clamped": min(100, max(0, int(payload["requested"])))},
        source_trace_ids=("tr_01",),
    )
    c_out = compiler.execute_or_fallback(text="校验配额上限", payload={"requested": 150})
    assert c_out["mode"] == "crystallized_zero_token" and c_out["result"]["clamped"] == 100
    assert len(DIRTY_INDUSTRIAL_SIX_CLASSES) == 6

    def _verify_deliverables() -> None:
        root = Path(__file__).resolve().parents[2]
        for rel in ("Dockerfile", "docker-compose.yml", "deploy/nginx.conf", "deploy/k8s.yaml", "deploy/runbooks/incident_response.md", ".github/workflows/ci.yml", "evals/promptfooconfig.yaml"):
            assert (root / rel).exists(), f"Missing production deliverable: {rel}"

    _verify_deliverables()
