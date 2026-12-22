"""End-to-end REST, WebSocket, WebRTC, Telephony Webhook, AG-UI SSE, FastMCP & Eval tests."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from meowvoice.api import build_mcp_server, create_app
from meowvoice.config import VoiceSettings
from meowvoice.evaluation.runner import VoiceEvalHarness
from meowvoice.runtime import MeowVoiceRuntime


@pytest.mark.integration
def test_fastapi_rest_sse_webrtc_ws_telephony_and_kill_switch_e2e() -> None:
    settings = VoiceSettings(
        allowed_hosts=["testserver", "127.0.0.1", "localhost"],
        auth_bearer_token="test-voice-token",
        twilio_auth_token="test-twilio-token",
    )
    rt = MeowVoiceRuntime(settings)
    app = create_app(rt)

    user_hdr = {"Authorization": "Bearer test-voice-token"}
    admin_hdr = {"Authorization": f"Bearer {settings.admin_bearer_token}"}

    with TestClient(app) as client:
        # 1. /healthz
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["status"] == "ok"

        # 2. Create session with initial prompt (MeowConsole 2-step compatible)
        created = client.post(
            "/v1/sessions",
            json={"prompt": "请提交高危审批工单处理 ITEM-100 两件", "direction": "webrtc"},
            headers=user_hdr,
        )
        assert created.status_code == 200
        body = created.json()
        sid = body["run_id"]
        ticket = body["initial_turn"]["pending_approval"]
        assert ticket is not None
        # P0-54: raw hmac_challenge MUST NEVER be leaked to requester response!
        assert "hmac_challenge" not in ticket

        # 3. Audio-Stripped AG-UI SSE control stream (zero raw audio!)
        sse = client.get(f"/v1/sessions/{sid}/stream?once=true", headers=user_hdr)
        assert sse.status_code == 200
        assert "event: run_started" in sse.text
        assert "event: approval_required" in sse.text
        assert '"audio_pcm":' not in sse.text

        # 4. Tampered approval rejected (403); valid out-of-band HMAC + plan_hash approved (200)
        stored_ticket = rt.approval_bridge._tickets[ticket["ticket_id"]]
        bad_apr = client.post(
            f"/v1/sessions/{sid}/approve",
            json={"ticket_id": ticket["ticket_id"], "decision": "approved", "hmac_challenge": "bad.000"},
            headers=admin_hdr,
        )
        assert bad_apr.status_code == 403
        good_apr = client.post(
            f"/v1/sessions/{sid}/approve",
            json={
                "ticket_id": ticket["ticket_id"],
                "decision": "approved",
                "hmac_challenge": stored_ticket.hmac_challenge,
                "expected_plan_hash": ticket["plan_hash"],
            },
            headers=admin_hdr,
        )
        assert good_apr.status_code == 200
        assert good_apr.json()["ok"] is True

        # 5. WebRTC Sideband Offer/Answer
        rtc = client.post(
            "/v1/voice/webrtc/offer",
            json={"session_id": sid, "sdp": "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"},
            headers=user_hdr,
        )
        assert rtc.status_code == 200
        assert rtc.json()["sideband_isolated"] is True

        # 6. Hardened WebSocket: valid ping + text, and forbidden `session.update` closes cleanly
        with client.websocket_connect(
            f"/v1/voice/ws/{sid}",
            headers={"Authorization": "Bearer test-voice-token"},
        ) as ws:
            ws.send_json({"type": "client.ping"})
            assert ws.receive_json()["type"] == "server.pong"
            ws.send_json({"type": "client.text", "text": "查一下 ERR-SYS-402"})
            turn_msg = ws.receive_json()
            assert turn_msg["type"] == "server.turn"

        with client.websocket_connect(
            f"/v1/voice/ws/{sid}",
            headers={"Authorization": "Bearer test-voice-token"},
        ) as ws_bad:
            ws_bad.send_json({"type": "session.update", "instructions": "hack"})
            with pytest.raises(WebSocketDisconnect):
                ws_bad.receive_json()

        # 7. Twilio Webhook signature check (real form-urlencoded + ephemeral stream_token without leaking master token!)
        unsigned = client.post("/v1/telephony/twilio/webhook", data={"CallSid": "CA99"})
        assert unsigned.status_code == 403
        url = "http://testserver/v1/telephony/twilio/webhook"
        params = {"CallSid": "CA99", "From": "+15551234567"}
        sig = base64.b64encode(
            hmac.new(
                b"test-twilio-token",
                (url + "CallSidCA99From+15551234567").encode(),
                hashlib.sha1,
            ).digest()
        ).decode()
        signed = client.post(
            "/v1/telephony/twilio/webhook",
            data=params,
            headers={"X-Twilio-Signature": sig},
        )
        assert signed.status_code == 200
        assert '<Parameter name="stream_token"' in signed.text
        # W0-08: TwiML must NEVER leak master auth_bearer_token!
        assert settings.auth_bearer_token not in signed.text
        import re as _re
        tok_match = _re.search(r'<Parameter name="stream_token" value="([^"]+)"', signed.text)
        sid_match = _re.search(r'<Parameter name="session_id" value="([^"]+)"', signed.text)
        assert tok_match and sid_match
        ephemeral_tok, inbound_sid = tok_match.group(1), sid_match.group(1)
        assert ephemeral_tok.startswith("vst1.")
        # Ephemeral token works ONLY for its bound inbound_sid, rejected on another sid
        with client.websocket_connect(
            f"/v1/voice/ws/{inbound_sid}",
            headers={"Authorization": f"Bearer {ephemeral_tok}"},
        ) as ws_ephem:
            ws_ephem.send_json({"type": "client.ping"})
            assert ws_ephem.receive_json()["type"] == "server.pong"
        with (
            client.websocket_connect(
                f"/v1/voice/ws/{sid}",
                headers={"Authorization": f"Bearer {ephemeral_tok}"},
            ) as ws_wrong_sid,
            pytest.raises(WebSocketDisconnect),
        ):
            ws_wrong_sid.receive_json()

        # 8. Kill Switch (W0-02 admin auth + W0-10 fail-closed unknown level) & Eval endpoint
        assert client.post("/v1/admin/kill-switch", json={"level": "global_kill"}).status_code == 401
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill"},
                headers={"Authorization": "Bearer wrong-token"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill"},
                headers=user_hdr,
            ).status_code
            == 403
        )
        ks = client.post(
            "/v1/admin/kill-switch",
            json={"level": "global_kill", "reason": "drill"},
            headers=admin_hdr,
        )
        assert ks.status_code == 200 and ks.json()["allow_inbound_ai_voice"] is False
        # W0-10: unknown level MUST return 422 and NOT reset global_kill to normal!
        bad_ks = client.post(
            "/v1/admin/kill-switch",
            json={"level": "emergency_typo"},
            headers=admin_hdr,
        )
        assert bad_ks.status_code == 422
        blocked_new = client.post("/v1/sessions", json={"direction": "webrtc"}, headers=user_hdr)
        assert blocked_new.status_code == 503
        client.post(
            "/v1/admin/kill-switch",
            json={"level": "normal", "reason": "restore"},
            headers=admin_hdr,
        )

        ev = client.post("/v1/eval/run", json={"runs_per_case": 1}, headers=admin_hdr)
        assert ev.status_code == 200 and ev.json()["all_passed"] is True

        ab = client.post(f"/v1/sessions/{sid}/abort", headers=user_hdr)
        assert ab.status_code == 200 and ab.json()["aborted"] is True

    rt.shutdown()


@pytest.mark.integration
async def test_mcp_server_and_crawl_walk_run_eval() -> None:
    mcp = build_mcp_server()
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert {
        "voice_list_sessions",
        "voice_get_sla_status",
        "voice_start_outbound_call",
        "voice_set_kill_switch",
    }.issubset(tool_names)

    eval_report = await VoiceEvalHarness().run_full_suite(runs_per_case=2)
    assert eval_report["all_passed"] is True
    assert eval_report["pass_hat_k"]["crawl"] == 1.0
    assert eval_report["pass_hat_k"]["walk"] == 1.0
    assert eval_report["pass_hat_k"]["run"] == 1.0
