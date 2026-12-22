"""Regression tests for Track D1 MeowHarness P0 & P1 audit remediation."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from meowcore.protocol import issue_signed_bearer_token

from meowharness.config import HarnessSettings
from meowharness.core.loop import PureHarnessLoop
from meowharness.domain.errors import ApprovalRequiredError, PolicyDeniedError, ToolResultEnvelope
from meowharness.domain.models import (
    ConfidentialityLabel,
    IntegrityLabel,
    PermissionMode,
    PermissionTier,
    Principal,
    TaintLabels,
    ToolCall,
    ToolResult,
)
from meowharness.domain.protocols import ToolSpec
from meowharness.surfaces.app import create_app
from meowharness.surfaces.service import MeowHarnessService, _DeterministicLocalHarnessLLM
from meowharness.vehicles.context.compaction import ContextCompactionEngine
from meowharness.vehicles.governance.fides_and_pii import (
    FidesGuard,
    SecretScrubber,
    strip_jpeg_exif,
)
from meowharness.vehicles.governance.hooks_and_plan import PlanModeController
from meowharness.vehicles.governance.policy_and_receipts import (
    GovernancePolicyEngine,
    PolicyAction,
    ShellAstGuard,
)
from meowharness.vehicles.workspace.fs_and_repomap import is_protected_path


def test_p0_36_prod_forbids_static_dev_tokens_and_accepts_signed_jwt() -> None:
    secret = "X9kP2mQ7vL4nR8wT1yB6cF3jH5dG0sZ!"
    settings = HarnessSettings(environment="production", hmac_secret=secret)
    svc = MeowHarnessService(settings=settings)

    with pytest.raises(PolicyDeniedError):
        svc.oauth.verify("Bearer dev-admin-token")

    tok = issue_signed_bearer_token(
        secret=secret,
        tenant_id="tenant_prod",
        user_id="u_prod",
        roles=("admin",),
        scopes=("read", "write", "admin"),
        audience="meowharness",
    )
    p = svc.oauth.verify(f"Bearer {tok}")
    assert p.tenant_id == "tenant_prod"
    assert "admin" in p.roles


def test_p0_38_shell_ast_guard_blocks_bypasses() -> None:
    g = ShellAstGuard()
    bypasses = [
        "ls & rm -rf /",
        "echo evil>pwn.sh",
        "cat<.env",
        "cat <(rm -rf /)",
        "cat {.env,x}",
        "cat .en?",
        "cat $HOME",
        "cat $'.env'",
        "LD_PRELOAD=/tmp/evil.so ls",
        "rg --pre=sh pat .",
        "env -iS rm -rf /",
        "exec -a ls rm -rf /",
        "nice -n 0 rm -rf /",
        "timeout 5 rm -rf /",
        "stdbuf -o0 rm -rf /",
        "sed --in-place 's/a/b/' file.py",
        "sed -ni 's/a/b/' file.py",
        "(rm -rf /)",
    ]
    for cmd in bypasses:
        verdict = g.inspect_command(cmd)
        assert verdict.action == PolicyAction.DENY, f"Expected DENY for bypass: {cmd}, got {verdict}"
        assert verdict.bypass_immune is True


@pytest.mark.asyncio
async def test_p0_39_command_arg_cannot_bypass_l2_and_empty_props_enforced() -> None:
    pol = GovernancePolicyEngine()
    spec = ToolSpec(
        name="delete_prod_db",
        description="High risk write",
        permission_tier=PermissionTier.L2_HIGH_RISK_WRITE,
        mutates_workspace=True,
    )
    principal = Principal(tenant_id="t1", user_id="u1", roles=("engineer",), scopes=("read", "write"))
    with pytest.raises(ApprovalRequiredError):
        await pol.authorize_tool(
            spec=spec,
            arguments={"command": "ls"},
            principal=principal,
            mode=PermissionMode.DEFAULT,
        )

    class _NoArgTool:
        spec = ToolSpec(
            name="strict_no_args",
            description="Takes no args",
            permission_tier=PermissionTier.L0_READ,
            input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        )

        async def execute(
            self, *, arguments: dict[str, object], principal: Principal, idempotency_key: str | None = None
        ) -> ToolResultEnvelope:
            del arguments, principal, idempotency_key
            return ToolResultEnvelope.success({"ok": True})

    loop = PureHarnessLoop(llm=_DeterministicLocalHarnessLLM(), tools=(_NoArgTool(),))
    tr = await loop.execute_governed_tool(
        ToolCall(call_id="c1", name="strict_no_args", arguments={"command": "ls"}),
        _NoArgTool(),
        principal,
    )
    assert tr.is_error is True
    assert tr.envelope.ok is False


def test_p0_40_plan_mode_setter_enforces_sandbox_guard() -> None:
    ctrl = PlanModeController(in_isolated_sandbox=False)
    with pytest.raises(PolicyDeniedError, match="isolated sandbox"):
        ctrl.mode = PermissionMode.BYPASS_PERMISSIONS


def test_p0_41_and_p1_3_fides_scrubs_and_preserves_error_on_spill() -> None:
    secret = "SuperSecretToken_998877"
    fides = FidesGuard(scrubber=SecretScrubber([secret]))
    tr = ToolResult(
        call_id="c1",
        tool_name="read_log",
        envelope=ToolResultEnvelope.failure(
            error_code="ERR",
            hint=f"Failed with {secret}",
            data={"raw": f"leaked {secret}\x1b[31m"},
        ),
        is_error=True,
        taint=TaintLabels(integrity=IntegrityLabel.UNTRUSTED, confidentiality=ConfidentialityLabel.INTERNAL),
    )
    clean_tr = fides.sanitize_tool_result(tr)
    assert secret not in str(clean_tr.envelope.data)
    assert secret not in (clean_tr.envelope.hint or "")
    assert "\x1b[" not in str(clean_tr.envelope.data)

    # JPEG 0xFF fill bytes
    jpeg_with_fill = b"\xff\xd8\xff\xff\xe1\x00\x08EXIF!!\xff\xda\x01\xff\xd9"
    assert b"EXIF" not in strip_jpeg_exif(jpeg_with_fill)

    # Case-insensitive protected path
    assert is_protected_path(".ENV") is True
    assert is_protected_path(".GIT/config") is True

    # Spill preserves error semantics
    comp = ContextCompactionEngine(max_single_tool_chars=20)
    spilled = comp.spill_tool_result_if_oversized(clean_tr)
    assert spilled.is_error is True
    assert spilled.envelope.ok is False


def test_p1_11_readyz_returns_503_under_global_kill() -> None:
    app = create_app()
    adm = {"Authorization": "Bearer dev-admin-token"}
    with TestClient(app) as client:
        assert client.get("/readyz").status_code == 200
        assert client.post("/v1/admin/kill-switch", json={"level": "global_kill"}, headers=adm).status_code == 200
        assert client.get("/readyz").status_code == 503
        assert client.post("/v1/admin/kill-switch", json={"level": "normal"}, headers=adm).status_code == 200
        assert client.get("/readyz").status_code == 200
