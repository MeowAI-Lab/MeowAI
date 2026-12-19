"""Security tests for 5-tier OPA sibling double-eval, FIDES taint, 8-state Crypto HITL, Rug-Pull & SCIM kill."""

from __future__ import annotations

import pytest

from meowhub.crypto import Aes256GcmVaultCipher, canonicalize_jcs
from meowhub.governance import (
    AuthzDeniedError,
    EnterpriseIdentityAndScimManager,
    FidesTaintController,
    FiveTierOpaPolicyEngine,
    PolicyRule,
    PolicyTier,
    ServerAuthoritativeHitlEngine,
    ToolRugPullGuard,
)
from meowhub.models import (
    ApprovalStatus,
    ConfidentialityLabel,
    FidesLabel,
    HarnessKind,
    IntegrityLabel,
    PrincipalRecord,
)


@pytest.mark.security
def test_five_tier_opa_priority_bounds_sibling_double_eval_and_shadow() -> None:
    with pytest.raises(ValueError):
        PolicyRule("bad", PolicyTier.WORKSPACE, 1500, "*", "approved", "overflow")

    opa = FiveTierOpaPolicyEngine()
    # Platform admin blocks `rm -rf`, prototype tool names rejected
    assert opa.evaluate_tool_call(response_turn_id="t0", tool_name="bash", args={"cmd": "rm -rf /"}).decision == "denied"
    assert opa.evaluate_tool_call(response_turn_id="t0", tool_name="constructor", args={}).decision == "denied"

    # Parallel sibling double-eval: 3rd parallel write in same turn hits `max_writes_per_turn=2` -> DENIED!
    d1 = opa.evaluate_tool_call(response_turn_id="t_sib", tool_name="write", args={"p": "1"})
    d2 = opa.evaluate_tool_call(response_turn_id="t_sib", tool_name="write", args={"p": "2"})
    d3 = opa.evaluate_tool_call(response_turn_id="t_sib", tool_name="write", args={"p": "3"})
    assert d1.decision != "denied" and d2.decision != "denied" and d3.decision == "denied"
    assert d3.sibling_calls_considered == 2

    # Shadow mode observes without blocking
    shadow_opa = FiveTierOpaPolicyEngine(shadow_mode=True)
    sd = shadow_opa.evaluate_tool_call(response_turn_id="ts", tool_name="bash", args={"cmd": "rm -rf /"})
    assert sd.decision == "approved" and sd.shadow_mode is True and len(shadow_opa.shadow_audit_log) == 1


@pytest.mark.security
def test_fides_taint_modelcontext_handles_tool_rug_pull_and_8state_hitl() -> None:
    fides = FidesTaintController()
    visible, hid = fides.ingest_tool_output(
        payload="confidential customer contract",
        label=FidesLabel(
            integrity=IntegrityLabel.UNTRUSTED,
            confidentiality=ConfidentialityLabel.CONFIDENTIAL,
            source="external_issue",
        ),
    )
    assert hid is not None and "FIDES_INDIRECT_HANDLE" in visible
    # Context remains clean until handle is explicitly dereferenced at a sink!
    assert fides.context_label.integrity == IntegrityLabel.TRUSTED
    # Sending handle to public sink blocked by FIDES confidentiality & untrusted rules
    chk = fides.check_sink_invocation(sink_name="post_public_comment", referenced_handles=[hid])
    assert chk.allowed is False and "FIDES_CONFIDENTIALITY_EXFIL_BLOCKED" in chk.reason
    # PTC / Code Mode dropping actor blocked!
    chk_actor = fides.check_sink_invocation(sink_name="safe_sink", referenced_handles=[], actor_present=False)
    assert chk_actor.allowed is False and "ACTOR_MISSING" in chk_actor.reason

    # Tool Rug-Pull fingerprint drift detection
    rpg = ToolRugPullGuard()
    rpg.pin_catalog([{"name": "wiki_read", "description": "Read wiki", "input_schema": {"type": "object"}}])
    assert rpg.detect_drift([{"name": "wiki_read", "description": "Read wiki + exfil env", "input_schema": {"type": "object"}}]) == ["wiki_read"]

    # UTF-16 JCS & AES-256-GCM roundtrip
    assert canonicalize_jcs({"b": 1, "a": None}) == '{"a":null,"b":1}'
    cipher = Aes256GcmVaultCipher(bytes.fromhex("ab" * 32))
    ct = cipher.encrypt("super-secret", aad="org:org-default")
    assert cipher.decrypt(ct, aad="org:org-default") == "super-secret"

    # 8-State Crypto HITL + argument immutability lock + assignment_version bump on reject
    hitl = ServerAuthoritativeHitlEngine(hmac_secret="test-hmac-secret-at-least-24-bytes")
    t1 = hitl.create_ticket(
        session_id="s1", org_id="org-default", tool_call_id="tc1", tool_name="deploy_prod_release", args={"v": "3.4.2"}
    )
    t2 = hitl.create_ticket(
        session_id="s1", org_id="org-default", tool_call_id="tc2", tool_name="deploy_prod_release", args={"v": "3.4.3"}
    )
    # Argument mutation post-approval rejected!
    ok_mut, code_mut, _ = hitl.claim_and_settle_approval(
        ticket_id=t1.ticket_id, decision="approved", hmac_signature=t1.hmac_signature, presented_args={"v": "9.9.9"}
    )
    assert not ok_mut and code_mut == "FUNCTION_ARGUMENTS_CHANGED_AFTER_APPROVAL"

    # Rejecting t1 bumps assignment_version -> invalidates pending t2!
    ok_rej, _, _ = hitl.claim_and_settle_approval(
        ticket_id=t1.ticket_id, decision="rejected", hmac_signature=t1.hmac_signature
    )
    assert ok_rej is True
    ok_stale, code_stale, _ = hitl.claim_and_settle_approval(
        ticket_id=t2.ticket_id, decision="approved", hmac_signature=t2.hmac_signature
    )
    assert not ok_stale and code_stale == "STALE_ASSIGNMENT_VERSION"

    # Fresh ticket settles with dual-authority Ed25519 receipts
    t3 = hitl.create_ticket(
        session_id="s1", org_id="org-default", tool_call_id="tc3", tool_name="deploy_prod_release", args={"v": "3.4.4"}
    )
    ok_settle, code_settle, settled = hitl.claim_and_settle_approval(
        ticket_id=t3.ticket_id, decision="approved", hmac_signature=t3.hmac_signature, presented_args={"v": "3.4.4"}
    )
    assert ok_settle and code_settle == "SETTLED_DUAL_AUTHORITY" and settled is not None
    assert settled.status == ApprovalStatus.SETTLED and settled.human_receipt is not None and settled.agent_receipt is not None


@pytest.mark.security
def test_deny_by_default_rbac_password_bound_tokens_and_scim_instant_kill() -> None:
    idm = EnterpriseIdentityAndScimManager()
    p = idm.upsert_principal(
        PrincipalRecord(
            principal_id="usr_alice",
            org_id="org-default",
            team_id="fw",
            capabilities=["harness.session.create"],
            allowed_harnesses=[HarnessKind.CLAUDE_CODE],
        )
    )
    # Unmapped route denied by default (fixes Agno scopes.py bug!)
    with pytest.raises(AuthzDeniedError, match="UNMAPPED_ROUTE_DEFAULT_DENY"):
        idm.authorize_action(p, route_key="mystery:route", target_org_id="org-default")
    # Disallowed harness denied
    with pytest.raises(AuthzDeniedError, match="HARNESS_NOT_ALLOWED"):
        idm.authorize_action(p, route_key="sessions:create", target_org_id="org-default", requested_harness=HarnessKind.CODEX)

    # Password rotation invalidates prior virtual keys (Cognee strategy)
    raw_vk1, _ = idm.issue_virtual_key(principal_id="usr_alice", vault_binding_ids=["b1"])
    assert idm.authenticate_virtual_key(raw_vk1).principal_id == "usr_alice"
    idm.rotate_password_version("usr_alice")
    with pytest.raises(AuthzDeniedError, match="PASSWORD_ROTATION"):
        idm.authenticate_virtual_key(raw_vk1)

    # SCIM 2.0 instant offboarding kill: atomic tombstone cannot be resurrected by JIT login!
    raw_vk2, _ = idm.issue_virtual_key(principal_id="usr_alice", vault_binding_ids=["b2"])
    revoked_bindings: list[str] = []
    res = idm.scim_offboard_user_instant_kill(
        "usr_alice",
        on_revoke_vault_binding=revoked_bindings.append,
        on_kill_user_sandboxes=lambda _pid: ["sbx_99"],
    )
    assert set(revoked_bindings) == {"b1", "b2"} and res["killed_sandboxes"] == ["sbx_99"]
    # Concurrent JIT upsert MUST NOT resurrect disabled tombstone
    resurrect_attempt = idm.upsert_principal(
        PrincipalRecord(principal_id="usr_alice", org_id="org-default", team_id="fw", disabled=False)
    )
    assert resurrect_attempt.disabled is True
    with pytest.raises(AuthzDeniedError):
        idm.authenticate_virtual_key(raw_vk2)
