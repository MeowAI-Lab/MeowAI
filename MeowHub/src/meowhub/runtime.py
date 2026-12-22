"""Unified MeowHubRuntime Coordinator (zero global mutable state, full dependency injection)."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any

import httpx

from meowhub.billing import (
    AtomicBoundedRateLimiter,
    DrfFairScheduler,
    TeamBudgetPolicy,
    TeamFinOpsLedger,
    UnifiedModelRouter,
)
from meowhub.config import HubSettings
from meowhub.crypto import (
    Aes256GcmVaultCipher,
    HostBridgeKeyPair,
    PinnedKeyRegistry,
    create_bridge_auth_keypair,
)
from meowhub.governance import (
    EnterpriseIdentityAndScimManager,
    FidesTaintController,
    FiveTierOpaPolicyEngine,
    ServerAuthoritativeHitlEngine,
)
from meowhub.harnesses import ADAPTER_REGISTRY, HarnessSessionHandle
from meowhub.integrations import EnterpriseMcpKnowledgeGateway
from meowhub.models import (
    BillingAttribution,
    HarnessEventFrame,
    HarnessKind,
    PrincipalRecord,
    SandboxBackendKind,
    SessionSummary,
    UnifiedPermissionTier,
)
from meowhub.observability import (
    CrashSafeToolEffectLedger,
    DualTrackAuditTrail,
    HubKillSwitchController,
    HubTelemetryCollector,
    TraceStateSnapshot,
)
from meowhub.proxy import (
    DialTimeDnsPinningGuard,
    EightEncodingStreamRedactor,
    ZeroCredentialBroker,
)
from meowhub.sandbox import (
    K8sOneShotPrewarmPool,
    NetworkSandboxSession,
    OrphanSandboxReaper,
    create_local_isolated_sandbox,
)


@dataclass
class HostedSessionRecord:
    session_id: str
    principal_id: str
    attribution: BillingAttribution
    harness_kind: HarnessKind
    sandbox: NetworkSandboxSession
    sandbox_env: dict[str, str]
    bridge_keypair: HostBridgeKeyPair
    handle: HarnessSessionHandle
    fides: FidesTaintController
    trace_snapshot: TraceStateSnapshot
    status: str = "active"
    binding_ids: list[str] = field(default_factory=list)


class MeowHubRuntime:
    """Authoritative Multi-Harness Hosting Gateway Runtime (:8040 control + :8041 proxy)."""

    def __init__(self, settings: HubSettings | None = None) -> None:
        self.settings = settings or HubSettings()
        self.vault_cipher = Aes256GcmVaultCipher(bytes.fromhex(self.settings.vault_master_key_hex))
        self.key_registry = PinnedKeyRegistry.create_default_dev_registry()

        # Proxy plane (:8041 shared components)
        self.dns_guard = DialTimeDnsPinningGuard(
            allowed_domains={
                "api.openai.com",
                "api.anthropic.com",
                "generativelanguage.googleapis.com",
                "api.github.com",
                "s3.cn-shanghai.amazonaws.com",
            },
            resolver_override={
                "api.openai.com": ["104.18.7.192"],
                "api.anthropic.com": ["160.79.104.10"],
                "generativelanguage.googleapis.com": ["142.250.72.202"],
                "api.github.com": ["140.82.121.6"],
                "s3.cn-shanghai.amazonaws.com": ["52.219.88.10"],
            },
        )
        self.broker = ZeroCredentialBroker(
            max_body_bytes=self.settings.proxy_max_body_sub_bytes,
            max_bindings=self.settings.proxy_max_bindings,
        )
        self.dlp = EightEncodingStreamRedactor()

        # Sandbox plane
        self.reaper = OrphanSandboxReaper()
        self.k8s_pool = K8sOneShotPrewarmPool(target_standby=2)

        # Governance plane
        self.identity = EnterpriseIdentityAndScimManager()
        self.opa = FiveTierOpaPolicyEngine()
        self.hitl = ServerAuthoritativeHitlEngine(
            hmac_secret=self.settings.hmac_signing_secret,
            key_registry=self.key_registry,
        )

        # Billing, routing & observability
        self.finops = TeamFinOpsLedger()
        self.rate_limiter = AtomicBoundedRateLimiter(max_requests_per_minute=120)
        self.drf = DrfFairScheduler(total_vcpus=64.0, total_ram_gb=256.0, max_dominant_share_per_tenant=0.5)
        self.router = UnifiedModelRouter(
            zdr_enforced=self.settings.zero_data_retention,
            inference_geo=self.settings.inference_geo,
        )
        self.telemetry = HubTelemetryCollector(privacy_mode=self.settings.telemetry_privacy_mode)
        self.audit = DualTrackAuditTrail()
        self.kill_switch = HubKillSwitchController()
        self.effect_ledger = CrashSafeToolEffectLedger()
        self.mcp_gateway = EnterpriseMcpKnowledgeGateway(self.settings)

        self._sessions: dict[str, HostedSessionRecord] = {}
        self._seed_default_org()

    async def _sync_proxy_register(self, binding_id: str, real_secret: str, allowed_host: str, allowed_path_prefix: str) -> None:
        if not self.settings.egress_proxy_url:
            return
        url = f"{self.settings.egress_proxy_url.rstrip('/')}/proxy/bindings"
        try:
            async with httpx.AsyncClient(timeout=3.0, follow_redirects=False) as client:
                await client.post(
                    url,
                    json={
                        "binding_id": binding_id,
                        "real_secret": real_secret,
                        "allowed_host": allowed_host,
                        "allowed_path_prefix": allowed_path_prefix,
                    },
                    headers={"Authorization": f"Bearer {self.settings.proxy_control_token}"},
                )
        except Exception:  # noqa: BLE001
            pass

    def _sync_proxy_revoke_bg(self, binding_id: str) -> None:
        if not self.settings.egress_proxy_url:
            return
        import asyncio

        url = f"{self.settings.egress_proxy_url.rstrip('/')}/proxy/bindings/{binding_id}"
        headers = {"Authorization": f"Bearer {self.settings.proxy_control_token}"}

        async def _do_revoke() -> None:
            try:
                async with httpx.AsyncClient(timeout=3.0, follow_redirects=False) as client:
                    await client.delete(url, headers=headers)
            except Exception:  # noqa: BLE001
                pass

        try:
            loop = asyncio.get_running_loop()
            loop.create_task(_do_revoke())
        except RuntimeError:
            pass

    def _seed_default_org(self) -> None:
        """Seed neutral default org teams, principals, and monthly USD caps for local runtime bootstrap."""
        self.finops.set_team_budget(
            TeamBudgetPolicy(org_id="org-default", team_id="platform-team", monthly_hard_cap_usd=Fraction(500))
        )
        self.finops.set_team_budget(
            TeamBudgetPolicy(org_id="org-default", team_id="cloud-ops-team", monthly_hard_cap_usd=Fraction(300))
        )
        all_caps = [
            "harness.session.create",
            "harness.session.read",
            "harness.session.prompt",
            "harness.approval.resolve",
            "finops.billing.read",
            "eval.benchmark.run",
        ]
        self.identity.upsert_principal(
            PrincipalRecord(
                principal_id="usr_lead_eng",
                org_id="org-default",
                team_id="platform-team",
                kind="human",
                capabilities=all_caps,
                allowed_harnesses=list(HarnessKind),
            )
        )
        self.identity.upsert_principal(
            PrincipalRecord(
                principal_id="usr_ops_eng",
                org_id="org-default",
                team_id="cloud-ops-team",
                kind="human",
                capabilities=all_caps,
                allowed_harnesses=list(HarnessKind),
            )
        )
        self.identity.upsert_principal(
            PrincipalRecord(
                principal_id="sa:ci-release-bot",
                org_id="org-default",
                team_id="platform-team",
                kind="service_account",
                capabilities=["harness.session.create", "harness.session.read", "harness.session.prompt"],
                allowed_harnesses=[HarnessKind.CLAUDE_CODE, HarnessKind.CODEX, HarnessKind.MEOW_HARNESS],
                human_sponsor="usr_lead_eng",
            )
        )

    async def create_hosted_session(
        self,
        *,
        principal_id: str = "usr_lead_eng",
        org_id: str = "org-default",
        team_id: str = "platform-team",
        project_id: str = "default-project",
        harness_kind: HarnessKind = HarnessKind.CLAUDE_CODE,
        permission_tier: UnifiedPermissionTier = UnifiedPermissionTier.STRICT_ASK,
        model_id: str = "",
        sandbox_backend: SandboxBackendKind = SandboxBackendKind.LOCAL_ISOLATED,
        trusted_rules_prompt: str = "",
    ) -> HostedSessionRecord:
        if not self.kill_switch.state.allow_any_execution():
            raise RuntimeError("KILL_SWITCH_GLOBAL_ACTIVE")
        if not self.kill_switch.state.allow_new_sandboxes():
            raise RuntimeError("KILL_SWITCH_NEW_SANDBOXES_SHED")

        # 1. Pre-body rate limit & DRF fair-share admission
        rl = self.rate_limiter.check_and_consume(f"{org_id}:{principal_id}")
        if not rl.allowed:
            raise RuntimeError(f"RATE_LIMITED:{rl.reason}")

        tenant_key = f"{org_id}/{team_id}"
        admitted, _ = self.drf.admit_sandbox(tenant_key, vcpus=2.0, ram_gb=4.0)
        if not admitted:
            raise RuntimeError(f"DRF_NOISY_NEIGHBOR_LIMIT:{tenant_key}")

        # 2. Deny-by-Default RBAC check
        principal = self.identity._principals.get(principal_id)
        if principal is None:
            self.drf.release_sandbox(tenant_key, vcpus=2.0, ram_gb=4.0)
            raise PermissionError(f"UNKNOWN_PRINCIPAL:{principal_id}")
        try:
            self.identity.authorize_action(
                principal,
                route_key="sessions:create",
                target_org_id=org_id,
                requested_harness=harness_kind,
            )
        except Exception:
            self.drf.release_sandbox(tenant_key, vcpus=2.0, ram_gb=4.0)
            raise

        sid = f"mhs_{uuid.uuid4().hex[:12]}"
        # 3. Mint per-session Ed25519 bridge keypair (ONLY public key enters sandbox!)
        bridge_kp = create_bridge_auth_keypair(sid)

        # 4. Register zero-credential placeholders on :8041 egress broker (synthetic non-secret-prefix placeholders)
        b_gh = self.broker.register_binding(
            binding_id=f"gh_{sid}",
            real_secret=f"meow_dev_gh_demo_placeholder_{sid}",
            allowed_host="api.github.com",
            allowed_path_prefix=f"/repos/{org_id}/",
        )
        b_llm = self.broker.register_binding(
            binding_id=f"llm_{sid}",
            real_secret=f"meow_dev_llm_demo_placeholder_{sid}",
            allowed_host="api.anthropic.com",
            allowed_path_prefix="/v1/",
        )
        await self._sync_proxy_register(b_gh.binding_id, b_gh.real_secret, b_gh.allowed_host, b_gh.allowed_path_prefix)
        await self._sync_proxy_register(b_llm.binding_id, b_llm.real_secret, b_llm.allowed_host, b_llm.allowed_path_prefix)
        self.dlp.register_secret(b_gh.real_secret)
        self.dlp.register_secret(b_llm.real_secret)
        placeholders = {
            "GITHUB_TOKEN": b_gh.placeholder,
            "ANTHROPIC_API_KEY": b_llm.placeholder,
        }

        # 5. Provision zero-credential sandbox & narrow to `.restricted()` for harness!
        proxy_url = self.settings.egress_proxy_url or f"http://{self.settings.egress_proxy_host}:{self.settings.egress_proxy_port}"
        sbx, sbx_env = create_local_isolated_sandbox(
            session_id=sid,
            egress_proxy_url=proxy_url,
            bridge_public_key_env=bridge_kp.sandbox_env_fragment(),
            placeholders=placeholders,
        )
        sbx.backend_kind = sandbox_backend
        sbx.set_network_policy({"api.github.com", "api.anthropic.com", "api.openai.com"})
        self.reaper.track(sbx, session_id=sid)

        # 6. Start selected HarnessV1 adapter with `.restricted()` sandbox view
        adapter = ADAPTER_REGISTRY[harness_kind]
        try:
            handle = await adapter.do_start(
                session_id=sid,
                permission_tier=permission_tier,
                managed_locks=self.settings.managed_locks,
                restricted_sandbox=sbx.restricted(),  # Narrowed view!
                host_keypair=bridge_kp,
                model_id=model_id,
                trusted_rules_prompt=trusted_rules_prompt,
            )
        except Exception:
            self.reaper.kill_for_session(sid)
            self.broker.revoke_binding(b_gh.binding_id)
            self.broker.revoke_binding(b_llm.binding_id)
            self._sync_proxy_revoke_bg(b_gh.binding_id)
            self._sync_proxy_revoke_bg(b_llm.binding_id)
            self.drf.release_sandbox(tenant_key, vcpus=2.0, ram_gb=4.0)
            raise

        attr = BillingAttribution(
            org_id=org_id,
            cost_center="CC-RD-PLAT" if team_id == "platform-team" else "CC-RD-OPS",
            team_id=team_id,
            project_id=project_id,
            principal_id=principal_id,
            harness_id=harness_kind.value,
            model_id=handle.active_model,
        )
        trace_snap = self.telemetry.start_trace(workflow_name=f"meowhub.{harness_kind.value}")
        self.telemetry.record_span(
            name="meowhub.session.start",
            trace_id=trace_snap.trace_id,
            kind="SERVER",
            status="UNSET",
            attributes={"session.id": sid, "harness.kind": harness_kind.value, "team.id": team_id},
        )
        self.audit.append_access_decision(
            org_id=org_id,
            principal_id=principal_id,
            action="sessions:create",
            outcome="allow",
            detail=f"session={sid} harness={harness_kind.value} sandbox={sbx.sandbox_id}",
        )

        rec = HostedSessionRecord(
            session_id=sid,
            principal_id=principal_id,
            attribution=attr,
            harness_kind=harness_kind,
            sandbox=sbx,
            sandbox_env=sbx_env,
            bridge_keypair=bridge_kp,
            handle=handle,
            fides=FidesTaintController(),
            trace_snapshot=trace_snap,
            binding_ids=[b_gh.binding_id, b_llm.binding_id],
        )
        if len(self._sessions) >= 5_000:
            oldest_sid = next(iter(self._sessions))
            self._sessions.pop(oldest_sid, None)
        self._sessions[sid] = rec
        return rec

    async def prompt_session(
        self,
        session_id: str,
        *,
        prompt: str,
        trigger_prod_release_approval: bool = False,
    ) -> dict[str, Any]:
        rec = self._require_session(session_id)
        if rec.status in ("killed", "closed"):
            raise PermissionError(f"SESSION_TERMINAL_STATE:{rec.status}")
        if not self.kill_switch.state.allow_any_execution():
            raise RuntimeError("KILL_SWITCH_GLOBAL_ACTIVE")

        # 1. Phase-1 Two-Phase Fraction Budget Reservation (prevents concurrent overshoot!)
        reservation, soft_warn, downgrade_model = self.finops.reserve_llm_budget(
            attribution=rec.attribution,
            estimated_input_tokens=max(400, len(prompt) * 2),
            max_output_tokens=1000,
        )
        effective_model = downgrade_model if (soft_warn and downgrade_model) else rec.attribution.model_id

        try:
            # 2. Route via UnifiedModelRouter (Prompt Cache key + ZDR/geo)
            routed = self.router.prepare_request(
                org_id=rec.attribution.org_id,
                target_provider="anthropic" if "claude" in effective_model else "openai",
                model_id=effective_model,
                system_prefix="MeowHub-Enterprise-System-Prefix",
                frozen_tools=["read", "write", "edit", "bash", "grep", "glob"],
            )

            # 3. Query shared enterprise knowledge via MCP gateway (pre-filtered by org ACL)
            kb_hits = self.mcp_gateway.query_enterprise_knowledge(
                tenant_id=rec.attribution.org_id, question=prompt
            )

            # 4. Run HarnessV1 turn
            adapter = ADAPTER_REGISTRY[rec.harness_kind]
            frames = await adapter.do_prompt_turn(rec.handle, prompt=prompt)
        except Exception:
            self.finops.lock_reservation_fail_closed(reservation.reservation_id)
            raise

        # 5. Evaluate OPA & create cryptographic HITL ticket if prod release / approval needed
        pending_ticket_dict: dict[str, Any] | None = None
        if trigger_prod_release_approval or "发布" in prompt or "prod" in prompt.lower():
            if not self.kill_switch.state.allow_high_risk_writes():
                self.finops.lock_reservation_fail_closed(reservation.reservation_id)
                raise PermissionError("KILL_SWITCH_HIGH_RISK_WRITES_DISABLED")
            opa_res = self.opa.evaluate_tool_call(
                response_turn_id=f"turn_{rec.handle._seq}",
                tool_name="deploy_prod_release",
                args={"release": "service-v1.0.0", "target": "prod-cluster"},
            )
            if opa_res.decision == "user_approval":
                ticket = self.hitl.create_ticket(
                    session_id=session_id,
                    org_id=rec.attribution.org_id,
                    tool_call_id=f"tc_{uuid.uuid4().hex[:8]}",
                    tool_name="deploy_prod_release",
                    args={"release": "service-v1.0.0", "target": "prod-cluster"},
                )
                rec.status = "awaiting_approval"
                # NEVER broadcast raw `hmac_signature` in SSE or requester response!
                rec.handle.emit(
                    "tool_approval_request",
                    {
                        "ticket_id": ticket.ticket_id,
                        "tool_call_id": ticket.tool_call_id,
                        "tool_name": ticket.tool_name,
                        "input_digest": ticket.input_digest,
                        "plan_hash": ticket.plan_hash,
                        "action_digest": ticket.action_digest,
                        "assignment_version": ticket.assignment_version,
                        "args": ticket.args,
                    },
                )
                pending_ticket_dict = {
                    "ticket_id": ticket.ticket_id,
                    "tool_call_id": ticket.tool_call_id,
                    "tool_name": ticket.tool_name,
                    "input_digest": ticket.input_digest,
                    "plan_hash": ticket.plan_hash,
                    "action_digest": ticket.action_digest,
                    "assignment_version": ticket.assignment_version,
                    "args": ticket.args,
                }
        if pending_ticket_dict is None:
            # Emit turn completion so MeowConsole SSE never errors STREAM_INTERRUPTED_PREMATURELY!
            rec.handle.emit("durable", {"event": "run_completed", "reason": "turn_completed"})

        # 6. Phase-2 Commit exact Fraction USD usage (SERVER span + reasoning <= output) + Sandbox TCO
        actual_llm = self.finops.commit_llm_usage(
            reservation.reservation_id,
            input_uncached_tokens=320,
            cache_read_tokens=960,
            output_tokens=280,
            reasoning_tokens=80,
            span_kind="SERVER",
        )
        sbx_tco = self.finops.charge_sandbox_tco(
            attribution=rec.attribution,
            vcpu_seconds=4.0,
            ram_gb_seconds=8.0,
            egress_gb=0.002,
        )
        self.telemetry.record_span(
            name="meowhub.turn.execute",
            trace_id=rec.trace_snapshot.trace_id,
            kind="SERVER",
            status="UNSET",
            attributes={
                "session.id": session_id,
                "harness.kind": rec.harness_kind.value,
                "prompt_cache_key": routed.prompt_cache_key,
                "llm_usd_fraction": str(actual_llm),
                "sandbox_tco_fraction": str(sbx_tco),
            },
        )
        return {
            "session_id": session_id,
            "harness_kind": rec.harness_kind.value,
            "model_used": effective_model,
            "soft_budget_warn": soft_warn,
            "prompt_cache_key": routed.prompt_cache_key,
            "knowledge_hits": [k.doc_id for k in kb_hits],
            "frames": [f.model_dump() for f in frames],
            "pending_approval": pending_ticket_dict,
            "turn_llm_usd_fraction": str(actual_llm),
            "turn_sandbox_tco_fraction": str(sbx_tco),
        }

    def resolve_hitl_approval(
        self,
        session_id: str,
        *,
        ticket_id: str,
        decision: str,
        hmac_signature: str,
        presented_args: dict[str, Any] | None = None,
        approver_id: str | None = None,
    ) -> dict[str, Any]:
        rec = self._require_session(session_id)
        if rec.status in ("killed", "closed"):
            return {"ok": False, "code": f"SESSION_TERMINAL_STATE:{rec.status}"}
        if rec.status != "awaiting_approval":
            return {"ok": False, "code": f"SESSION_NOT_AWAITING_APPROVAL:{rec.status}"}
        if not self.kill_switch.state.allow_any_execution():
            return {"ok": False, "code": "KILL_SWITCH_GLOBAL_ACTIVE"}
        if decision == "approved" and not self.kill_switch.state.allow_high_risk_writes():
            return {"ok": False, "code": "KILL_SWITCH_HIGH_RISK_WRITES_DISABLED"}
        if approver_id is not None and approver_id == rec.principal_id:
            return {"ok": False, "code": "SOD_SELF_APPROVAL_DENIED"}
        ok, code, ticket = self.hitl.claim_and_settle_approval(
            ticket_id=ticket_id,
            decision=decision,
            hmac_signature=hmac_signature,
            presented_args=presented_args,
            expected_session_id=session_id,
        )
        self.audit.append_policy_mutation(
            org_id=rec.attribution.org_id,
            principal_id=approver_id or rec.principal_id,
            action="sessions:approve",
            outcome="allow" if ok else "deny",
            detail=f"ticket={ticket_id} code={code}",
        )
        if not ok or ticket is None:
            return {"ok": False, "code": code}
        rec.status = "active"
        rec.handle.emit(
            "durable",
            {
                "event": "approval_settled",
                "ticket_id": ticket.ticket_id,
                "status": ticket.status.value,
                "human_receipt_hash": ticket.human_receipt.receipt_hash if ticket.human_receipt else None,
                "agent_receipt_hash": ticket.agent_receipt.receipt_hash if ticket.agent_receipt else None,
            },
        )
        rec.handle.emit("durable", {"event": "run_completed", "reason": f"approval_{decision}"})
        return {
            "ok": True,
            "code": code,
            "status": ticket.status.value,
            "human_receipt_id": ticket.human_receipt.receipt_id if ticket.human_receipt else None,
            "agent_receipt_id": ticket.agent_receipt.receipt_id if ticket.agent_receipt else None,
            "receipt_chain_head": self.hitl.receipt_chain_head,
        }

    def scim_offboard_user(self, principal_id: str) -> dict[str, object]:
        """Instant SCIM 2.0 offboarding: tombstone + cascade revoke keys/bindings + kill sandboxes."""
        principal_rec = self.identity._principals.get(principal_id)
        target_org = principal_rec.org_id if principal_rec is not None else "org-default"

        def _kill_sandboxes(pid: str) -> list[str]:
            killed: list[str] = []
            for rec in self._sessions.values():
                if rec.principal_id == pid and rec.status not in ("killed", "closed"):
                    killed.extend(self.reaper.kill_for_session(rec.session_id))
                    for bid in rec.binding_ids:
                        self.broker.revoke_binding(bid)
                        self._sync_proxy_revoke_bg(bid)
                    rec.status = "killed"
                    self.drf.release_sandbox(f"{rec.attribution.org_id}/{rec.attribution.team_id}")
            return killed

        def _revoke_both(bid: str) -> None:
            self.broker.revoke_binding(bid)
            self._sync_proxy_revoke_bg(bid)

        res = self.identity.scim_offboard_user_instant_kill(
            principal_id,
            on_revoke_vault_binding=_revoke_both,
            on_kill_user_sandboxes=_kill_sandboxes,
        )
        self.audit.append_policy_mutation(
            org_id=target_org,
            principal_id="scim-idp",
            action="scim:offboard_instant_kill",
            outcome="executed",
            detail=json.dumps(res, ensure_ascii=False),
        )
        return res

    def close_session(self, session_id: str) -> SessionSummary:
        rec = self._require_session(session_id)
        if rec.status in ("closed", "killed"):
            return self.summarize_session(session_id)
        self.reaper.kill_for_session(session_id)
        for bid in rec.binding_ids:
            self.broker.revoke_binding(bid)
            self._sync_proxy_revoke_bg(bid)
        self.drf.release_sandbox(f"{rec.attribution.org_id}/{rec.attribution.team_id}")
        rec.status = "closed"
        rec.handle.emit("durable", {"event": "run_completed", "reason": "closed"})
        return self.summarize_session(session_id)

    def summarize_session(self, session_id: str) -> SessionSummary:
        rec = self._require_session(session_id)
        status_lit: Any = rec.status
        return SessionSummary(
            session_id=rec.session_id,
            harness_kind=rec.harness_kind,
            sandbox_backend=rec.sandbox.backend_kind,
            sandbox_id=rec.sandbox.sandbox_id,
            token_in_sandbox=rec.sandbox.token_in_sandbox,
            permission_tier=rec.handle.permission_tier,
            attribution=rec.attribution,
            status=status_lit,
            last_seq=rec.handle._seq,
            suspended_cursor_seq=rec.handle.suspended_at_seq,
            spent_usd_fraction=str(
                self.finops._effective_committed_and_reserved(
                    rec.attribution.org_id, rec.attribution.team_id
                )
            ),
        )

    def list_sessions(self) -> list[SessionSummary]:
        return [self.summarize_session(sid) for sid in self._sessions]

    def read_history(self, session_id: str, *, since_seq: int = 0) -> list[HarnessEventFrame]:
        return self._require_session(session_id).handle.do_read_history(since_seq=since_seq)

    def format_agui_sse(self, session_id: str, *, after_seq: int = 0) -> str:
        """Render durable HarnessEventFrames into MeowConsole-compatible AG-UI 1.0 SSE frames."""
        lines: list[str] = []
        for ev in self.read_history(session_id, since_seq=after_seq):
            ev_name = {
                "sync": "run_started",
                "delta": "text_delta",
                "tool_call": "tool_call",
                "tool_approval_request": "approval_required",
                "file_change": "state_delta",
                "durable": "completed" if ev.payload.get("event") == "run_completed" else "state_delta",
                "error": "error",
            }.get(ev.frame_type, "state_delta")
            wire = {
                "seq": ev.seq,
                "run_id": ev.session_id,
                "event_type": ev_name,
                "payload": ev.payload,
            }
            lines.append(f"id: {ev.seq}\nevent: {ev_name}\ndata: {json.dumps(wire, ensure_ascii=False)}\n\n")
        return "".join(lines)

    def _require_session(self, session_id: str) -> HostedSessionRecord:
        rec = self._sessions.get(session_id)
        if rec is None:
            raise KeyError(f"Hosted session not found: {session_id}")
        return rec
