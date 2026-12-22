"""Wave 4 P8 & P9 tests: Live HTTP Zero-Secret Egress Proxy + Real Subprocess CLI Bridge."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from meowhub.config import ManagedHardLocks
from meowhub.crypto.bridge_auth import create_bridge_auth_keypair
from meowhub.harnesses import (
    CliLaunchSpec,
    HarnessCapabilityError,
    SubprocessCliHarnessBridge,
    build_cli_bridge_for_harness,
    build_scrubbed_cli_env,
)
from meowhub.models import HarnessKind, SandboxBackendKind, UnifiedPermissionTier
from meowhub.proxy.egress_app import create_egress_proxy_app
from meowhub.sandbox.base import NetworkSandboxSession


def test_p8_live_http_egress_proxy_swaps_placeholder_and_dlp_scrubs_echo() -> None:
    seen_auth_headers: list[str] = []

    def _upstream_handler(req: httpx.Request) -> httpx.Response:
        seen_auth_headers.append(req.headers.get("authorization", ""))
        if req.url.path == "/v1/redirect":
            return httpx.Response(302, headers={"Location": "https://evil.example/steal"})
        # Simulate an upstream that dangerously echoes back the real Bearer secret!
        return httpx.Response(
            200,
            headers={"X-Echo": f"got {req.headers.get('authorization', '')}"},
            text=f"upstream_ok leaked={req.headers.get('authorization', '')}",
        )

    app = create_egress_proxy_app(http_transport=httpx.MockTransport(_upstream_handler))
    client = TestClient(app)
    ctrl_hdr = {"Authorization": f"Bearer {app.state.control_token}"}

    reg = client.post(
        "/proxy/bindings",
        json={
            "binding_id": "openai_live",
            "real_secret": "meow_live_demo_secret_998877",
            "allowed_host": "api.openai.com",
            "allowed_path_prefix": "/v1/",
            "allowed_methods": ["POST"],
        },
        headers=ctrl_hdr,
    )
    assert reg.status_code == 200
    placeholder = reg.json()["placeholder"]
    tunnel_hdr = {"X-MeowHub-Tunnel-Token": reg.json()["tunnel_token"]}
    assert placeholder.startswith("meowhc_")
    assert "meow_live_demo_secret_998877" not in reg.text

    fwd = client.post(
        "/proxy/forward",
        json={
            "method": "POST",
            "url": "https://api.openai.com/v1/chat/completions",
            "headers": {"Authorization": f"Bearer {placeholder}"},
            "body_text": '{"model":"gpt-4o-mini"}',
        },
        headers=tunnel_hdr,
    )
    assert fwd.status_code == 200
    data = fwd.json()
    assert data["upstream_forwarded"] is True
    assert data["status_code"] == 200
    assert seen_auth_headers == ["Bearer meow_live_demo_secret_998877"]
    # Real secret MUST be scrubbed from BOTH response_body and response_headers by 8-encoding DLP!
    assert "meow_live_demo_secret_998877" not in data["response_body"]
    assert "meow_live_demo_secret_998877" not in json.dumps(data["response_headers"])
    assert data["dlp_redactions"] >= 1

    # Upstream 302 redirects are blocked fail-closed (zero cross-host credential leak)
    redir = client.post(
        "/proxy/forward",
        json={
            "method": "POST",
            "url": "https://api.openai.com/v1/redirect",
            "headers": {"Authorization": f"Bearer {placeholder}"},
        },
        headers=tunnel_hdr,
    )
    assert redir.status_code == 403
    assert "UPSTREAM_REDIRECT_BLOCKED" in redir.text


@pytest.mark.asyncio
async def test_p9_subprocess_cli_bridge_scrubs_env_streams_ndjson_and_enforces_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-host-secret-never-pass")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-host-secret")

    # Refuse raw secret injection into placeholder_env
    with pytest.raises(HarnessCapabilityError, match="ZERO_SECRET_VIOLATION"):
        build_scrubbed_cli_env(
            isolated_home=tmp_path,
            placeholder_env={"OPENAI_API_KEY": "sk-raw-secret"},
        )

    child_script = (
        "import json, os, sys; "
        "print(json.dumps({'type':'tool_call','name':'Read','args':{'path':'README.md'}})); "
        "print(json.dumps({'type':'delta','content':'HOME_ISOLATED=' + str(os.environ.get('OPENAI_API_KEY')) "
        "+ '|HOST_ANT=' + str(os.environ.get('ANTHROPIC_API_KEY')) "
        "+ '|PROMPT=' + sys.argv[-1]}))"
    )
    bridge = SubprocessCliHarnessBridge(
        CliLaunchSpec(
            harness_kind=HarnessKind.CLAUDE_CODE,
            executable=sys.executable,
            base_args=("-c", child_script),
            prompt_flag=None,
            workdir=tmp_path,
            egress_proxy_url="http://127.0.0.1:8041",
            placeholder_env={"OPENAI_API_KEY": "meowhc_safe_placeholder_only"},
            timeout_seconds=10.0,
        )
    )
    kp = create_bridge_auth_keypair("sess_cli_1")
    sbx = NetworkSandboxSession(
        sandbox_id="sbx_cli_1",
        backend_kind=SandboxBackendKind.OS_NATIVE,
        workspace_dir=str(tmp_path),
        isolated_home_dir=str(tmp_path / "home"),
    ).restricted()
    handle = await bridge.do_start(
        session_id="sess_cli_1",
        permission_tier=UnifiedPermissionTier.STRICT_ASK,
        managed_locks=ManagedHardLocks(),
        restricted_sandbox=sbx,
        host_keypair=kp,
        model_id="claude-sonnet-4-6",
        trusted_rules_prompt="Be safe.",
    )
    frames = await bridge.do_prompt_turn(handle, prompt="audit_repo")
    assert any(f.frame_type == "tool_call" and f.payload["tool_name"] == "Read" for f in frames)
    deltas = [f.payload["content"] for f in frames if f.frame_type == "delta"]
    joined = "\n".join(deltas)
    assert "meowhc_safe_placeholder_only" in joined
    assert "HOST_ANT=None" in joined
    assert "sk-host-secret-never-pass" not in joined
    assert "PROMPT=audit_repo" in joined

    # Timeout kill test
    hang_bridge = SubprocessCliHarnessBridge(
        CliLaunchSpec(
            harness_kind=HarnessKind.CODEX,
            executable=sys.executable,
            base_args=("-c", "import time; time.sleep(30)"),
            prompt_flag=None,
            timeout_seconds=0.3,
        )
    )
    kp2 = create_bridge_auth_keypair("sess_cli_timeout")
    h2 = await hang_bridge.do_start(
        session_id="sess_cli_timeout",
        permission_tier=UnifiedPermissionTier.STRICT_ASK,
        managed_locks=ManagedHardLocks(),
        restricted_sandbox=sbx,
        host_keypair=kp2,
        model_id="gpt-5.5",
        trusted_rules_prompt="",
    )
    t_frames = await hang_bridge.do_prompt_turn(h2, prompt="hang")
    assert any(f.frame_type == "error" and f.payload.get("code") == "CLI_TURN_TIMEOUT" for f in t_frames)

    # Factory check
    factory_bridge = build_cli_bridge_for_harness(HarnessKind.GEMINI_CLI, workdir=tmp_path)
    assert factory_bridge.spec.executable == "gemini"
