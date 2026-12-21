"""Unified MeowVoice Runtime Coordinator tying together all 10 subsystems and 6 sibling templates."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from meowvoice.codecs.audio import pcm16_rms_level, synthesize_sine_pcm16
from meowvoice.codecs.video import VideoFrameSampler
from meowvoice.config import EngineMode, VoiceSettings
from meowvoice.context import (
    AntiMuteAudioCompactor,
    ExternalDstStore,
    RetainedAudioBudget,
    TwoPhaseVoiceTextHandoff,
)
from meowvoice.domain_config import VoiceDomainConfig
from meowvoice.engines import (
    DualBrainDelegator,
    EngineTurnOutput,
    NativeS2SEngine,
    OutboundHybridFunnel,
    ReconnectPolicy,
    ScriptedRealtimeVoiceModel,
    StreamingCascadeEngine,
)
from meowvoice.governance import (
    ConcurrentToolSlotPool,
    CryptoApprovalBridge,
    ExactSpeechProtocol,
    FailClosedPiiRedactor,
    GuardianAudioInspector,
    OpsKillSwitchController,
    PciPauseRecordingGate,
    VoiceConsentVerifier,
    VoiceprintIsolationGuard,
    VoiceSlaGovernor,
    build_ai_transparency_metadata,
    strip_reasoning_tags_strict,
)
from meowvoice.integrations import SixSiblingClientHub
from meowvoice.media_worker import (
    IsolatedMediaWorker,
    MutePrivacyController,
    ProvisionalVadEngine,
)
from meowvoice.models import (
    AudioCodec,
    AudioFormat,
    CallSessionSummary,
    CompactionTurn,
    PendingApprovalRequest,
    RiskTier,
    utc_now_iso,
)
from meowvoice.observability import SessionBudgetLedger, VoiceTelemetryCollector
from meowvoice.playback import PlaybackTracker
from meowvoice.transport import (
    AudioStrippedControlBus,
    CrossReplicaSessionRegistry,
    DtmfBuffer,
    ReplayProtectedTelnyxVerifier,
    WebRtcSidebandGateway,
    WsConnectionGovernor,
)


@dataclass
class VoiceSessionContext:
    session_id: str
    tenant_id: str
    direction: Literal["inbound", "outbound", "webrtc"]
    engine_mode: EngineMode
    audio_format: AudioFormat
    trace_id: str
    created_at: str = field(default_factory=utc_now_iso)
    status: Literal["active", "awaiting_approval", "rotated", "closed"] = "active"
    vad: ProvisionalVadEngine = field(default_factory=ProvisionalVadEngine)
    mute: MutePrivacyController = field(default_factory=MutePrivacyController)
    playback: PlaybackTracker = field(default_factory=PlaybackTracker)
    video: VideoFrameSampler = field(default_factory=lambda: VideoFrameSampler("init"))
    compactor: AntiMuteAudioCompactor = field(default_factory=AntiMuteAudioCompactor)
    audio_budget: RetainedAudioBudget = field(default_factory=RetainedAudioBudget)
    handoff: TwoPhaseVoiceTextHandoff = field(default_factory=lambda: TwoPhaseVoiceTextHandoff("init"))
    reconnect: ReconnectPolicy = field(default_factory=ReconnectPolicy)
    dtmf: DtmfBuffer = field(default_factory=DtmfBuffer)
    pci_gate: PciPauseRecordingGate = field(default_factory=lambda: PciPauseRecordingGate("init"))
    tool_pool: ConcurrentToolSlotPool = field(default_factory=ConcurrentToolSlotPool)
    outbound_funnel: OutboundHybridFunnel = field(default_factory=OutboundHybridFunnel)
    budget: SessionBudgetLedger = field(
        default_factory=lambda: SessionBudgetLedger(session_id="init", hard_cap_usd=VoiceSettings().session_budget_fraction)
    )
    turns: list[CompactionTurn] = field(default_factory=list)
    active_webrtc_call_id: str | None = None


class MeowVoiceRuntime:
    """Single dependency-injected runtime instance (zero global mutable os.environ/singleton races)."""

    def __init__(
        self,
        settings: VoiceSettings | None = None,
        *,
        allow_live_siblings: bool = False,
        domain_config: VoiceDomainConfig | None = None,
    ) -> None:
        self.settings = settings or VoiceSettings()
        self.domain_config = domain_config or VoiceDomainConfig()
        self.media_worker = IsolatedMediaWorker(
            max_inflight_packets=self.settings.media_worker_max_inflight_packets,
            max_inflight_bytes=self.settings.media_worker_max_inflight_bytes,
            rss_restart_mb=self.settings.media_worker_rss_restart_mb,
            openblas_threads=self.settings.openblas_num_threads,
        )
        self.session_registry = CrossReplicaSessionRegistry(replica_id=self.settings.replica_id)
        self.control_bus = AudioStrippedControlBus()
        self.webrtc = WebRtcSidebandGateway()
        self.telnyx_verifier = ReplayProtectedTelnyxVerifier(
            replay_window_seconds=self.settings.webhook_replay_window_seconds
        )
        self.ws_governor = WsConnectionGovernor(
            expected_bearer_token=self.settings.auth_bearer_token,
            stream_token_secret=self.settings.hitl_hmac_secret,
            preauth_max_payload_bytes=self.settings.ws_preauth_max_payload_bytes,
            max_pending_per_ip=self.settings.ws_max_pending_per_ip,
            reauth_interval_seconds=self.settings.ws_reauth_interval_seconds,
            hard_session_max_seconds=self.settings.ws_hard_session_max_seconds,
        )
        self.dst_store = ExternalDstStore(rotation_minutes=self.settings.session_rotation_minutes)
        self.dual_brain = DualBrainDelegator(
            self.dst_store,
            unclassified_silence_settle_ms=self.settings.unclassified_silence_settle_ms,
        )
        self.s2s_engine = NativeS2SEngine(provider="offline_s2s")
        self.cascade_engine = StreamingCascadeEngine()
        self.scripted_engine = ScriptedRealtimeVoiceModel()

        self.consent_verifier = VoiceConsentVerifier()
        self.approval_bridge = CryptoApprovalBridge(hmac_secret=self.settings.hitl_hmac_secret)
        self.guardian = GuardianAudioInspector()
        self.exact_speech = ExactSpeechProtocol(host_signing_secret=self.settings.hitl_hmac_secret)
        self.voiceprint_guard = VoiceprintIsolationGuard()
        self.kill_switch = OpsKillSwitchController()
        self.sla_governor = VoiceSlaGovernor(
            target_e2e_ms=self.settings.target_e2e_latency_ms,
            enable_first_turn_prefetch=self.settings.enable_first_turn_heavy_prefetch,
        )
        self.telemetry = VoiceTelemetryCollector(privacy_mode=self.settings.telemetry_privacy_mode)
        self.siblings = SixSiblingClientHub(self.settings, allow_live_http=allow_live_siblings)
        self._sessions: dict[str, VoiceSessionContext] = {}

    async def create_session(
        self,
        *,
        tenant_id: str = "org-default",
        direction: Literal["inbound", "outbound", "webrtc"] = "webrtc",
        engine_mode: EngineMode | None = None,
        audio_format: AudioFormat | None = None,
        session_id: str | None = None,
    ) -> VoiceSessionContext:
        if not self.kill_switch.state.allow_inbound_ai_voice():
            raise RuntimeError("KILL_SWITCH_GLOBAL_ACTIVE: transfer caller directly to human agent")
        if direction == "outbound" and not self.kill_switch.state.allow_outbound_or_l2_writes():
            raise RuntimeError("KILL_SWITCH_OUTBOUND_PAUSED: outbound calls temporarily halted")

        sid = session_id or f"vs_{uuid.uuid4().hex[:12]}"
        mode = engine_mode or self.settings.default_engine_mode
        fmt = audio_format or AudioFormat(
            codec=AudioCodec.G711_ULAW if direction in ("inbound", "outbound") else AudioCodec.PCM16,
            sample_rate_hz=8000 if direction in ("inbound", "outbound") else 24000,
        )
        ctx = VoiceSessionContext(
            session_id=sid,
            tenant_id=tenant_id,
            direction=direction,
            engine_mode=mode,
            audio_format=fmt,
            trace_id=f"tr_{uuid.uuid4().hex[:16]}",
            vad=ProvisionalVadEngine(
                audio_format=fmt,
                onset_padding_seconds=self.settings.vad_onset_padding_seconds,
            ),
            mute=MutePrivacyController(output_sample_rate_hz=fmt.sample_rate_hz),
            playback=PlaybackTracker(
                carrier_mark_interval_ms=self.settings.carrier_mark_interval_ms,
                fade_out_ms=self.settings.barge_in_fade_out_ms,
            ),
            video=VideoFrameSampler(
                session_id=sid,
                target_fps=self.settings.video_target_fps,
                phash_dedup_threshold=self.settings.video_phash_dedup_threshold,
                sliding_window_frames=self.settings.video_sliding_window_frames,
                max_frame_bytes=self.settings.video_max_frame_bytes,
                max_frames_per_session=self.settings.video_max_frames_per_session,
            ),
            compactor=AntiMuteAudioCompactor(
                retain_raw_audio_turns=self.settings.retain_raw_audio_turns,
                retention_ratio=self.settings.compaction_retention_ratio,
            ),
            audio_budget=RetainedAudioBudget(
                max_bytes=self.settings.retained_audio_max_bytes,
                max_seconds=self.settings.retained_audio_max_seconds,
                input_sample_rate_hz=fmt.sample_rate_hz,
                output_sample_rate_hz=fmt.sample_rate_hz,
            ),
            handoff=TwoPhaseVoiceTextHandoff(session_id=sid),
            reconnect=ReconnectPolicy(
                max_attempts=self.settings.reconnect_max_attempts,
                max_reconnects=self.settings.reconnect_max_session_reconnects,
                base_delay_s=self.settings.reconnect_base_delay_s,
                max_delay_s=self.settings.reconnect_max_delay_s,
                stable_reset_ms=self.settings.reconnect_stable_reset_ms,
            ),
            pci_gate=PciPauseRecordingGate(session_id=sid),
            tool_pool=ConcurrentToolSlotPool(filler_delay_ms=self.settings.tool_filler_delay_ms),
            budget=SessionBudgetLedger(
                session_id=sid, hard_cap_usd=self.settings.session_budget_fraction
            ),
        )
        self._sessions[sid] = ctx
        await self.session_registry.claim_session(sid, replica_id=self.settings.replica_id)
        await self.dst_store.get_or_create(sid, tenant_id=tenant_id)

        transparency = build_ai_transparency_metadata(
            session_id=sid,
            disclosure_enabled=self.settings.ai_voice_disclosure_enabled,
            watermark_enabled=self.settings.watermark_enabled,
            inference_geo=self.settings.inference_geo,
            zero_data_retention=self.settings.zero_data_retention,
        )
        self.control_bus.publish(
            sid,
            "run_started",
            {
                "direction": direction,
                "engine_mode": mode.value,
                "codec": fmt.codec.value,
                "sample_rate_hz": fmt.sample_rate_hz,
                "transparency": transparency,
            },
            revision=0,
        )
        self.telemetry.record_span(
            name="meowvoice.session.start",
            trace_id=ctx.trace_id,
            kind="SERVER",
            status="UNSET",
            attributes={"session.id": sid, "direction": direction, "codec": fmt.codec.value},
        )
        return ctx

    def get_session(self, session_id: str) -> VoiceSessionContext:
        ctx = self._sessions.get(session_id)
        if ctx is None:
            raise KeyError(f"Voice session not found: {session_id}")
        return ctx

    async def process_user_turn(
        self,
        session_id: str,
        *,
        utterance: str,
        user_audio: bytes | None = None,
        use_scripted: bool = False,
        front_brain_delegated: bool = False,
        silence_elapsed_ms: float = 0.0,
    ) -> dict[str, Any]:
        """Process one full realtime voice turn across security, PCI, engines, tools, compaction & OTel."""
        ctx = self.get_session(session_id)
        if not self.kill_switch.state.allow_inbound_ai_voice():
            return {
                "blocked": True,
                "reason": "KILL_SWITCH_GLOBAL_ACTIVE",
                "spoken_text": "当前语音服务已进入应急保护模式，正在为您转接人工坐席。",
            }

        # 1. Guardian audio prompt injection screen
        guard = self.guardian.inspect_transcript(utterance)
        if not guard.safe:
            self.control_bus.publish(
                session_id,
                "state_delta",
                {"guard_blocked": guard.blocked_reason},
            )
            return {
                "blocked": True,
                "reason": guard.blocked_reason,
                "spoken_text": "检测到异常指令请求，为保障设备与数据安全已拦截该操作。",
            }

        # 2. PCI-DSS automatic recording pause check & PII redaction for control plane
        pci_triggered = ctx.pci_gate.inspect_and_maybe_pause(utterance)
        safe_display_utterance = FailClosedPiiRedactor.redact(utterance)

        # 3. Persist monotonic revision BEFORE backend work (Ch13 §13.2)
        revision = await self.dst_store.persist_revision_bump(session_id)
        raw_audio = user_audio or synthesize_sine_pcm16(320.0, sample_rate_hz=ctx.audio_format.sample_rate_hz)
        ctx.pci_gate.write_recording_chunk(raw_audio)

        # 4. Outbound hybrid funnel fast path
        if ctx.engine_mode == EngineMode.OUTBOUND_HYBRID_FUNNEL:
            step = ctx.outbound_funnel.step(utterance)
            spoken, _ = strip_reasoning_tags_strict(step.spoken_text)
            if step.pci_pause_recording:
                ctx.pci_gate.pause("outbound_pci_input")
            self.control_bus.publish(
                session_id,
                "text_delta",
                {"delta": spoken, "handled_by": step.handled_by, "fsm_state": step.state.value},
                revision=revision,
            )
            return {
                "session_id": session_id,
                "revision": revision,
                "spoken_text": spoken,
                "handled_by": step.handled_by,
                "fsm_state": step.state.value,
                "pci_recording_paused": ctx.pci_gate.paused_for_pci,
                "compliance_replaced": step.compliance_replaced,
                "matched_legal_script_id": step.matched_legal_script_id,
            }

        # 5. Choose per-message effort (preserves KV cache, avoids disabling Thinking)
        effort = self.sla_governor.choose_message_effort(utterance)

        # 6. Run selected realtime engine
        engine_out: EngineTurnOutput
        if use_scripted:
            engine_out = await self.scripted_engine.process_turn(
                session_id=session_id,
                user_text=utterance,
                user_audio=raw_audio,
                audio_format=ctx.audio_format,
                effort_level=effort,
                revision=revision,
            )
        elif ctx.engine_mode == EngineMode.STREAMING_CASCADE:
            engine_out = await self.cascade_engine.process_turn(
                session_id=session_id,
                user_text=utterance,
                user_audio=raw_audio,
                audio_format=ctx.audio_format,
                effort_level=effort,
                revision=revision,
            )
        else:
            engine_out = await self.s2s_engine.process_turn(
                session_id=session_id,
                user_text=utterance,
                user_audio=raw_audio,
                audio_format=ctx.audio_format,
                effort_level=effort,
                revision=revision,
            )

        # 7. Strip reasoning tags (`strictReasoningTags=True`) so CoT is NEVER spoken aloud
        spoken_text, stripped_cot = strip_reasoning_tags_strict(engine_out.text)

        # 8. Dual-Brain delegation to 6-sibling backend if applicable (with 3-level fallback)
        citations: list[dict[str, Any]] = []
        pending_approval: PendingApprovalRequest | None = None
        tool_ms = 0.0
        if ctx.engine_mode in (
            EngineMode.DUAL_BRAIN_DELEGATION,
            EngineMode.MULTIMODAL_LIVE_TEAM,
        ):
            async def _backend_handler(
                sid: str, text: str, rev: int, meta: dict[str, Any]
            ) -> dict[str, Any]:
                wiki = await self.siblings.query_meowwiki_hot_brain(text)
                rag = await self.siblings.query_meowrag_deep(text)
                gate = await self.siblings.screen_with_meowgate(text)
                return {
                    "wiki": wiki.data,
                    "rag": rag.data,
                    "gate": gate.data,
                    "tool_ms": wiki.latency_ms + rag.latency_ms,
                    "meta": meta,
                    "rev": rev,
                    "sid": sid,
                }

            requires_l2 = (
                "审批" in utterance
                or "高危" in utterance
                or "发运" in utterance
                or "dispatch" in utterance.lower()
            )
            deleg = await self.dual_brain.delegate_with_revision_guard(
                session_id=session_id,
                transcript=utterance,
                front_brain_delegated=front_brain_delegated,
                silence_elapsed_ms=silence_elapsed_ms,
                backend_fn=_backend_handler,
                require_echo_brief=requires_l2,
            )
            if deleg.backend_result is not None:
                tool_ms = float(deleg.backend_result.get("tool_ms", 0.0))
                wiki_cits = deleg.backend_result.get("wiki", {}).get("citations", [])
                rag_cits = deleg.backend_result.get("rag", {}).get("citations", [])
                citations.extend(wiki_cits)
                citations.extend(rag_cits)
                for cit in citations:
                    self.control_bus.publish(session_id, "citation_ready", cit, revision=revision)

            # L2 cryptographic approval trigger for high-risk voice actions
            if requires_l2 and self.kill_switch.state.allow_outbound_or_l2_writes():
                pending_approval = self.approval_bridge.create_approval_ticket(
                    session_id=session_id,
                    tenant_id=ctx.tenant_id,
                    tool_call_id=f"tc_{uuid.uuid4().hex[:8]}",
                    tool_name="submit_l2_action",
                    risk_tier=RiskTier.L2_CRYPTO_APPROVAL,
                    args={"utterance": utterance[:120], "tenant_id": ctx.tenant_id},
                    voice_prompt="该高危操作已推送审批控制面，等待主管加密审批后执行。",
                )
                ctx.status = "awaiting_approval"
                self.control_bus.publish(
                    session_id,
                    "approval_required",
                    {
                        "bridge_status": "approval",
                        "ticket_id": pending_approval.ticket_id,
                        "tool_name": pending_approval.tool_name,
                        "plan_hash": pending_approval.plan_hash,
                        "action_digest": pending_approval.action_digest,
                        "hmac_challenge": pending_approval.hmac_challenge,
                        "args": pending_approval.args,
                    },
                    revision=revision,
                )

        # 9. Register outbound audio with PlaybackTracker & RetainedAudioBudget
        out_audio_bytes = b"".join(c.data for c in engine_out.audio_chunks)
        emitted_marks = ctx.playback.register_sent_audio(
            item_id=engine_out.item_id,
            content_index=engine_out.content_index,
            audio_bytes=out_audio_bytes,
            audio_format=ctx.audio_format,
            transcript_delta=spoken_text,
        )
        ctx.audio_budget.append(
            item_id=engine_out.item_id,
            direction="output",
            audio_bytes=out_audio_bytes,
            sample_rate_hz=ctx.audio_format.sample_rate_hz,
            bytes_per_sample=ctx.audio_format.bytes_per_sample,
            transcript=spoken_text,
        )

        # 10. Append turns & run Anti-Mute SYSTEM compaction if needed
        ctx.turns.append(
            CompactionTurn(
                turn_id=f"u_{revision}",
                role="user",
                text=safe_display_utterance,
                has_raw_audio=not ctx.pci_gate.paused_for_pci,
                audio_bytes=0 if ctx.pci_gate.paused_for_pci else len(raw_audio),
                revision=revision,
            )
        )
        ctx.turns.append(
            CompactionTurn(
                turn_id=engine_out.item_id,
                role="assistant",
                text=spoken_text,
                has_raw_audio=True,
                audio_bytes=len(out_audio_bytes),
                revision=revision,
            )
        )
        compact_res = ctx.compactor.compact_if_needed(ctx.turns)
        ctx.turns = compact_res.active_turns

        # 11. Exact Fraction USD budget charge (SERVER span only) & OTel Waterfall
        in_sec = ctx.audio_format.ms_for_bytes(len(raw_audio)) / 1000.0
        out_sec = ctx.audio_format.ms_for_bytes(len(out_audio_bytes)) / 1000.0
        ctx.budget.charge_audio_seconds(
            input_seconds=in_sec,
            output_seconds=out_sec,
            telephony_seconds=(in_sec + out_sec) if ctx.direction in ("inbound", "outbound") else 0.0,
            span_kind="SERVER",
        )
        waterfall = self.sla_governor.record_turn_waterfall(
            turn_id=engine_out.item_id,
            vad_endpointing_ms=210.0,
            stt_ms=110.0 if ctx.engine_mode == EngineMode.STREAMING_CASCADE else 0.0,
            rag_wiki_tool_ms=min(tool_ms, 80.0),
            llm_ttft_ms=engine_out.llm_ttft_ms,
            tts_ttfa_ms=engine_out.tts_ttfa_ms,
            transport_jitter_ms=18.0,
        )
        self.telemetry.record_waterfall_span(
            trace_id=ctx.trace_id, session_id=session_id, waterfall=waterfall
        )

        # 12. Publish Audio-Stripped AG-UI text & VRM RMS level to MeowConsole
        output_rms = pcm16_rms_level(out_audio_bytes) if ctx.audio_format.codec == AudioCodec.PCM16 else 0.25
        self.control_bus.publish(
            session_id,
            "text_delta",
            {
                "delta": spoken_text,
                "item_id": engine_out.item_id,
                "output_level_rms": output_rms,
                "stripped_reasoning_tags": stripped_cot,
                "audio_pcm": out_audio_bytes,  # Automatically stripped by AudioStrippedControlBus!
            },
            revision=revision,
        )

        return {
            "session_id": session_id,
            "item_id": engine_out.item_id,
            "revision": revision,
            "spoken_text": spoken_text,
            "effort_level": effort,
            "emitted_carrier_marks": emitted_marks,
            "output_level_rms": output_rms,
            "pci_recording_paused": pci_triggered or ctx.pci_gate.paused_for_pci,
            "citations": citations,
            "pending_approval": pending_approval.model_dump() if pending_approval else None,
            "waterfall": waterfall.model_dump(),
            "budget": ctx.budget.snapshot(),
        }

    async def handle_barge_in(
        self,
        session_id: str,
        *,
        provisional_transcript: str,
        played_ms: float | None = None,
    ) -> dict[str, Any]:
        """Handle Provisional VAD noise rollback vs confirmed barge-in with CJK truncation."""
        ctx = self.get_session(session_id)
        if played_ms is not None and ctx.playback.active_item_id:
            ctx.playback.report_browser_worklet_cursor(
                item_id=ctx.playback.active_item_id,
                rendered_samples=int(round((played_ms / 1000.0) * ctx.audio_format.sample_rate_hz)),
                sample_rate_hz=ctx.audio_format.sample_rate_hz,
            )

        # Trigger provisional pause first
        probe_audio = synthesize_sine_pcm16(80.0, sample_rate_hz=ctx.audio_format.sample_rate_hz, amplitude=0.35)
        ctx.vad.push_audio_frame(
            probe_audio,
            provisional_item_id=f"prov_{uuid.uuid4().hex[:8]}",
            assistant_is_playing=ctx.playback.is_playing,
        )
        ctx.playback.provisional_pause()

        decision = ctx.vad.resolve_provisional_transcript(provisional_transcript)
        if decision.action == "resume_playback_and_delete_item":
            ctx.playback.resume_from_provisional_pause()
            self.control_bus.publish(
                session_id,
                "state_delta",
                {"vad_action": decision.action, "false_alarm_recovered": True},
            )
            return {
                "action": decision.action,
                "false_alarm_recovered": True,
                "truncation": None,
            }

        new_rev = await self.dst_store.persist_revision_bump(session_id)
        trunc_record, fade_tail = ctx.playback.commit_barge_in_truncation(revision=new_rev)
        if trunc_record is not None:
            await self.s2s_engine.cancel_and_truncate(
                item_id=trunc_record.item_id,
                content_index=trunc_record.content_index,
                audio_end_ms=trunc_record.audio_end_ms,
            )
        ctx.vad.reset_turn()
        self.control_bus.publish(
            session_id,
            "steer_accepted",
            {
                "vad_action": "commit_barge_in",
                "new_revision": new_rev,
                "truncation": trunc_record.model_dump() if trunc_record else None,
            },
            revision=new_rev,
        )
        return {
            "action": "commit_barge_in",
            "new_revision": new_rev,
            "fade_out_tail_bytes": len(fade_tail),
            "truncation": trunc_record.model_dump() if trunc_record else None,
        }

    async def resolve_approval(
        self,
        session_id: str,
        *,
        ticket_id: str,
        decision: Literal["approved", "rejected"],
        hmac_challenge: str,
        expected_plan_hash: str | None = None,
    ) -> dict[str, Any]:
        ctx = self.get_session(session_id)
        ok, code, ticket = self.approval_bridge.verify_and_resolve(
            ticket_id=ticket_id,
            decision=decision,
            hmac_challenge=hmac_challenge,
            expected_plan_hash=expected_plan_hash,
        )
        if not ok or ticket is None:
            return {"ok": False, "code": code}

        ctx.status = "active"
        flow_res = await self.siblings.execute_meowflow_sop(
            session_id=session_id,
            action=ticket.tool_name,
            args=ticket.args,
            approved=(decision == "approved"),
        )
        spoken = (
            str(flow_res.data.get("summary", "审批已通过，操作已完成。"))
            if decision == "approved"
            else "值班主管已拒绝本次高危操作审批申请，我将为您转接人工沟通替代方案。"
        )
        self.control_bus.publish(
            session_id,
            "text_delta",
            {"delta": spoken, "approval_status": decision, "ticket_id": ticket_id},
        )
        return {"ok": True, "code": code, "spoken_text": spoken, "flow_result": flow_res.data}

    async def close_session(self, session_id: str) -> CallSessionSummary:
        ctx = self.get_session(session_id)
        ctx.status = "closed"
        ctx.playback.stop_playback()
        if ctx.active_webrtc_call_id:
            self.webrtc.hang_up(ctx.active_webrtc_call_id, ignore_ended_call=True)
        await self.session_registry.release_session(session_id, replica_id=self.settings.replica_id)
        self.control_bus.publish(session_id, "run_completed", {"reason": "closed"})
        self.control_bus.close_session_streams(session_id)
        return await self.summarize_session(session_id)

    async def summarize_session(self, session_id: str) -> CallSessionSummary:
        ctx = self.get_session(session_id)
        rev = await self.dst_store.current_revision(session_id)
        return CallSessionSummary(
            session_id=ctx.session_id,
            tenant_id=ctx.tenant_id,
            direction=ctx.direction,
            engine_mode=ctx.engine_mode.value,
            codec=ctx.audio_format.codec,
            sample_rate_hz=ctx.audio_format.sample_rate_hz,
            replica_id=self.settings.replica_id,
            revision=rev,
            status=ctx.status,
            created_at=ctx.created_at,
            cost_usd_fraction=str(ctx.budget.spent_usd),
            kill_switch_level=self.kill_switch.state.level,
        )

    async def list_sessions(self) -> list[CallSessionSummary]:
        return [await self.summarize_session(sid) for sid in self._sessions]

    def shutdown(self) -> None:
        self.media_worker.close()
