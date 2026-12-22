"""End-to-end Dual-Port Control Plane (:8040), Egress Proxy (:8041), FastMCP & pass^k Eval tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from meowhub.api import build_mcp_server, create_control_app
from meowhub.config import HubSettings
from meowhub.evaluation import CrossHarnessBenchmarkRunner, exact_pass_at_k, exact_pass_hat_k
from meowhub.proxy import create_egress_proxy_app
from meowhub.runtime import MeowHubRuntime


@pytest.mark.integration
def test_control_plane_and_egress_proxy_e2e() -> None:
    settings = HubSettings()
    rt = MeowHubRuntime(settings)
    ctrl_app = create_control_app(rt)
    proxy_app = create_egress_proxy_app(dns_guard=rt.dns_guard, broker=rt.broker, redactor=rt.dlp)

    with TestClient(ctrl_app) as ctrl, TestClient(proxy_app) as proxy:
        # 1. Both /healthz endpoints respond cleanly
        assert ctrl.get("/healthz").json()["status"] == "ok"
        assert proxy.get("/healthz").json()["status"] == "ok"
        assert proxy.get("/readyz").json()["ready"] is True

        # Create authenticated headers (requester via Virtual Key, approver via admin token, proxy control token)
        req_vk, _ = rt.identity.issue_virtual_key(principal_id="usr_lead_eng")
        user_hdr = {"Authorization": f"Bearer {req_vk}"}
        admin_hdr = {"Authorization": f"Bearer {settings.admin_bearer_token}"}
        proxy_ctrl_hdr = {"Authorization": f"Bearer {settings.proxy_control_token}"}

        # 2. Launch Claude Code hosted session with prod release approval
        created = ctrl.post(
            "/v1/sessions",
            json={
                "harness_kind": "claude-code",
                "prompt": "修复 ERR-SYS-402 并申请生产发布",
            },
            headers=user_hdr,
        )
        assert created.status_code == 200
        body = created.json()
        sid = body["run_id"]
        ticket = body["initial_turn"]["pending_approval"]
        assert ticket is not None
        # Security invariant: raw hmac_signature must NEVER be leaked to requester or SSE!
        assert "hmac_signature" not in ticket

        # 3. Cursor-based doReadHistory & AG-UI SSE stream
        hist = ctrl.get(f"/v1/sessions/{sid}/history?since_seq=0", headers=user_hdr).json()
        assert len(hist["frames"]) >= 3
        sse = ctrl.get(f"/v1/sessions/{sid}/stream", headers=user_hdr)
        assert sse.status_code == 200 and "event: approval_required" in sse.text
        assert "hmac_signature" not in sse.text

        # 4. Egress proxy (:8041): blocks IMDSv6 (403), allows scoped GitHub placeholder injection (200)
        bad_ssrf = proxy.post(
            "/proxy/forward",
            json={"method": "GET", "url": "https://[fd00:ec2::254]/latest"},
            headers=proxy_ctrl_hdr,
        )
        assert bad_ssrf.status_code == 403
        reg = proxy.post(
            "/proxy/bindings",
            json={
                "binding_id": "test_gh",
                "real_secret": "meow_test_secret_only_inside_proxy_999",
                "allowed_host": "api.github.com",
                "allowed_path_prefix": "/repos/org-default/",
                "allowed_methods": ["GET"],
            },
            headers=proxy_ctrl_hdr,
        ).json()
        assert "meow_test_secret" not in reg["placeholder"]
        tunnel_hdr = {"X-MeowHub-Tunnel-Token": reg["tunnel_token"]}
        fwd = proxy.post(
            "/proxy/forward",
            json={
                "method": "GET",
                "url": "https://api.github.com/repos/org-default/fw",
                "headers": {"Authorization": f"Bearer {reg['placeholder']}"},
                "simulate_upstream_response": "ok meow_test_secret_only_inside_proxy_999",
            },
            headers=tunnel_hdr,
        )
        assert fwd.status_code == 200
        fwd_json = fwd.json()
        assert fwd_json["injected_binding_ids"] == ["test_gh"]
        # DLP scrubs real secret even if echoed back by upstream!
        assert "meow_test_secret" not in fwd_json["response_body"]

        # 5. Tampered approval rejected (403); valid Dual-Authority HMAC+Ed25519 approval by distinct approver succeeds (200)
        assert (
            ctrl.post(
                f"/v1/sessions/{sid}/approve",
                json={"ticket_id": ticket["ticket_id"], "decision": "approved", "hmac_signature": "bad"},
                headers=admin_hdr,
            ).status_code
            == 403
        )
        oob_hmac = rt.hitl._tickets[ticket["ticket_id"]].hmac_signature
        good_apr = ctrl.post(
            f"/v1/sessions/{sid}/approve",
            json={
                "ticket_id": ticket["ticket_id"],
                "decision": "approved",
                "hmac_signature": oob_hmac,
                "presented_args": ticket["args"],
            },
            headers=admin_hdr,
        )
        assert good_apr.status_code == 200 and good_apr.json()["ok"] is True

        # 6. 750s suspend, Chargeback report, SOC2 evidence, SCIM offboarding & Kill Switch
        assert ctrl.post(f"/v1/sessions/{sid}/suspend", headers=user_hdr).status_code == 200
        assert ctrl.get("/v1/billing/chargeback?org_id=org-default", headers=user_hdr).json()["entries_count"] >= 2
        assert ctrl.get("/v1/audit/soc2-evidence?org_id=org-default", headers=user_hdr).json()["hash_chain_intact"] is True

        scim = ctrl.post(
            "/v1/scim/users/usr_ops_eng/offboard",
            headers={"Authorization": f"Bearer {settings.scim_bearer_token}"},
        )
        assert scim.status_code == 200 and scim.json()["tombstone_set"] is True

        # W0-02 & W0-10: Kill Switch requires admin auth & fails closed on unknown levels
        assert ctrl.post("/v1/admin/kill-switch", json={"level": "global_kill"}).status_code == 401
        assert (
            ctrl.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill"},
                headers={"Authorization": "Bearer wrong-admin-token"},
            ).status_code
            in (401, 403)
        )
        ks = ctrl.post(
            "/v1/admin/kill-switch",
            json={"level": "global_kill", "reason": "drill"},
            headers=admin_hdr,
        )
        assert ks.status_code == 200 and ks.json()["allow_any_execution"] is False
        assert (
            ctrl.post(
                "/v1/admin/kill-switch",
                json={"level": "invalid_level_typo"},
                headers=admin_hdr,
            ).status_code
            == 422
        )
        assert ctrl.post("/v1/sessions", json={"harness_kind": "codex"}, headers=user_hdr).status_code == 503
        ctrl.post(
            "/v1/admin/kill-switch",
            json={"level": "normal", "reason": "restore"},
            headers=admin_hdr,
        )

        assert ctrl.post(f"/v1/sessions/{sid}/abort", headers=user_hdr).json()["aborted"] is True


@pytest.mark.integration
async def test_mcp_server_exact_pass_math_and_cross_harness_benchmark() -> None:
    # Verify exact hypergeometric pass@k & pass^k (fixes Cline's broken `if c >= k: return 1.0`!)
    assert exact_pass_at_k(n=5, c=1, k=1) == 0.2  # Cline bug returned 1.0 here!
    assert exact_pass_hat_k(n=5, c=4, k=3) == 0.4

    mcp = build_mcp_server()
    tools = await mcp.list_tools()
    assert {
        "hub_list_sessions",
        "hub_get_team_chargeback",
        "hub_launch_hosted_session",
        "hub_set_kill_switch",
    }.issubset({t.name for t in tools})

    bench = await CrossHarnessBenchmarkRunner().run_matrix(trials=2)
    assert bench["all_passed"] is True
    assert len(bench["matrix"]) == 4
