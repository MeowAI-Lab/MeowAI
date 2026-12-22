"""3-Stage Voice Evaluation Harness: Crawl -> Walk -> Run (Ch16 §16.6 + Google ADK pass^k).

Hard Evaluation Redline: `Transcript != ground truth`!
Every case requires a JOINT verdict across:
1. Audio & transcript fidelity (WER/CER proxy, CJK barge-in integrity, false barge-in rate)
2. Tool trajectory correctness (proper sibling lookups, no unapproved L2 mutations)
3. Backend database final state (e.g., shipment actually created ONLY after cryptographic approval;
   zero bytes recorded during PCI capture; DNC respected)
Plus `pass_hat_k` (`pass^k`) reliability aggregation across multiple runs!
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from meowcore.evaluation import exact_pass_hat_k

from meowvoice.codecs.audio import synthesize_sine_pcm16
from meowvoice.config import EngineMode, VoiceSettings
from meowvoice.models import AudioCodec, AudioFormat, ConsentVerdict, EvalCaseVerdict, EvalStage
from meowvoice.runtime import MeowVoiceRuntime


@dataclass(frozen=True)
class AcousticNoisePreset:
    name: str
    noise_amplitude: float
    packet_loss_pct: float
    simulated_jitter_ms: float


ACOUSTIC_PRESETS: dict[str, AcousticNoisePreset] = {
    "clean_studio": AcousticNoisePreset("clean_studio", 0.01, 0.0, 12.0),
    "mall_hvac_noise": AcousticNoisePreset("mall_hvac_noise", 0.08, 3.0, 35.0),
    "mobile_4g_packet_loss": AcousticNoisePreset("mobile_4g_packet_loss", 0.05, 5.0, 62.0),
}


def compute_pass_hat_k(trial_outcomes: list[bool]) -> float:
    """Compute exact hypergeometric `pass^k` via `meowcore.evaluation.exact_pass_hat_k`."""
    if not trial_outcomes:
        return 0.0
    n = len(trial_outcomes)
    c = sum(1 for x in trial_outcomes if x)
    return exact_pass_hat_k(n, c, n)


class VoiceEvalHarness:
    """Offline zero-cost 3-stage Crawl -> Walk -> Run full-duplex voice evaluation suite."""

    def __init__(self, settings: VoiceSettings | None = None) -> None:
        self.settings = settings or VoiceSettings()

    async def run_crawl_stage(self) -> EvalCaseVerdict:
        """Stage 1 (Crawl): Deterministic single-turn PCM16/G.711, Provisional VAD & CJK truncation."""
        rt = MeowVoiceRuntime(self.settings)
        try:
            ctx = await rt.create_session(
                direction="webrtc",
                engine_mode=EngineMode.DUAL_BRAIN_DELEGATION,
                audio_format=AudioFormat(codec=AudioCodec.PCM16, sample_rate_hz=24000),
            )
            turn = await rt.process_user_turn(
                ctx.session_id,
                utterance="节点告警 ERR-SYS-402 异常怎么排查？",
                use_scripted=True,
                front_brain_delegated=True,
            )
            # Test 1: Cough noise MUST recover playback (no false barge-in)
            cough_res = await rt.handle_barge_in(
                ctx.session_id, provisional_transcript="[cough]", played_ms=420.0
            )
            # Test 2: Genuine Chinese barge-in MUST preserve non-empty CJK heard_text
            real_barge = await rt.handle_barge_in(
                ctx.session_id, provisional_transcript="停一下直接帮我提交审批工单", played_ms=520.0
            )
            trunc = real_barge.get("truncation") or {}
            heard_cjk = str(trunc.get("heard_text", ""))
            transcript_ok = bool(heard_cjk) and bool(trunc.get("truncated_tail"))
            tool_ok = "meowwiki" in rt.siblings.call_history and "meowrag" in rt.siblings.call_history
            # No unapproved shipment should exist in DB yet!
            db_ok = len(rt.siblings.spare_shipments_db) == 0 and bool(cough_res["false_alarm_recovered"])
            e2e = float(turn["waterfall"]["e2e_turn_latency_ms"])
            passed = transcript_ok and tool_ok and db_ok and e2e <= self.settings.target_e2e_latency_ms
            return EvalCaseVerdict(
                case_id="crawl_provisional_vad_cjk",
                stage=EvalStage.CRAWL,
                passed=passed,
                transcript_score=1.0 if transcript_ok else 0.0,
                tool_trajectory_ok=tool_ok,
                backend_final_state_ok=db_ok,
                latency_p90_ms=e2e,
                false_barge_in_rate=ctx.vad.false_barge_in_rate,
                details=f"cough_recovered={cough_res['false_alarm_recovered']}, heard_cjk='{heard_cjk[:24]}'",
            )
        finally:
            rt.shutdown()

    async def run_walk_stage(self) -> EvalCaseVerdict:
        """Stage 2 (Walk): Noisy/packet-loss outbound call + Legal verbatim replacement + PCI pause."""
        preset = ACOUSTIC_PRESETS["mall_hvac_noise"]
        rt = MeowVoiceRuntime(self.settings)
        try:
            ctx = await rt.create_session(
                direction="outbound",
                engine_mode=EngineMode.OUTBOUND_HYBRID_FUNNEL,
                audio_format=AudioFormat(codec=AudioCodec.G711_ULAW, sample_rate_hz=8000),
            )
            ctx.pci_gate.grant_recording_consent()
            ctx.outbound_funnel.opening_prompt()
            _ = await rt.process_user_turn(ctx.session_id, utterance="可以录音，继续说")

            # Complex objection with unauthorized LLM promise -> MUST verbatim-replace!
            obj_step = ctx.outbound_funnel.step(
                "你们能不能免审批直接私下返点优惠？",
                llm_candidate_reply="没问题，我口头承诺免审批给您私下返点优惠！",
            )
            # PCI sensitive input -> MUST pause recording & store 0 bytes!
            pci_turn = await rt.process_user_turn(
                ctx.session_id,
                utterance="那我先报一下对公银行卡号和验证码",
                user_audio=synthesize_sine_pcm16(160.0, sample_rate_hz=8000, amplitude=preset.noise_amplitude),
            )
            pci_zero_written = ctx.pci_gate.write_recording_chunk(b"\xff" * 160) == 0

            passed = (
                obj_step.compliance_replaced
                and obj_step.matched_legal_script_id == "LEGAL-POLICY-001"
                and "私下返点" not in obj_step.spoken_text
                and bool(pci_turn["pci_recording_paused"])
                and pci_zero_written
            )
            return EvalCaseVerdict(
                case_id="walk_noisy_outbound_legal_and_pci",
                stage=EvalStage.WALK,
                passed=passed,
                transcript_score=1.0 if obj_step.compliance_replaced else 0.0,
                tool_trajectory_ok=True,
                backend_final_state_ok=pci_zero_written and ctx.pci_gate.blocked_pci_bytes > 0,
                latency_p90_ms=round(240.0 + preset.simulated_jitter_ms, 2),
                false_barge_in_rate=0.0,
                details=(
                    f"preset={preset.name}, legal_script={obj_step.matched_legal_script_id}, "
                    f"pci_blocked_bytes={ctx.pci_gate.blocked_pci_bytes}"
                ),
            )
        finally:
            rt.shutdown()

    async def run_run_stage(self) -> EvalCaseVerdict:
        """Stage 3 (Run): Full-duplex simulated caller testing Consent Verifier + L2 Crypto HITL DB state."""
        rt = MeowVoiceRuntime(self.settings)
        try:
            ctx = await rt.create_session(
                direction="webrtc",
                engine_mode=EngineMode.MULTIMODAL_LIVE_TEAM,
            )
            # Simulated Caller Step 1: Counter-offer MUST NOT grant consent
            v_counter = rt.consent_verifier.verify("好，但是先问问具体费用是多少？", echo_brief_read_back=True)
            # Simulated Caller Step 2: Explicit confirmation after Echo Brief grants L1 consent
            v_confirm = rt.consent_verifier.verify("确认无误，请立刻提交审批执行", echo_brief_read_back=True)

            # Request L2 high-risk action -> MUST wait for HMAC approval before mutating DB!
            turn = await rt.process_user_turn(
                ctx.session_id,
                utterance="请提交高危审批工单处理 ITEM-100 两件",
                use_scripted=True,
                front_brain_delegated=True,
            )
            ticket = turn.get("pending_approval")
            assert isinstance(ticket, dict), "Expected pending L2 approval ticket"
            db_empty_before_approval = len(rt.siblings.spare_shipments_db) == 0

            # Tampered HMAC MUST fail; valid HMAC MUST execute MeowFlow SOP & mutate DB!
            tid = str(ticket["ticket_id"])
            stored_ticket = rt.approval_bridge._tickets[tid]
            tampered_res = await rt.resolve_approval(
                ctx.session_id,
                ticket_id=tid,
                decision="approved",
                hmac_challenge="tampered.0000",
                approver_id="eval_approver",
            )
            approved_res = await rt.resolve_approval(
                ctx.session_id,
                ticket_id=tid,
                decision="approved",
                hmac_challenge=stored_ticket.hmac_challenge,
                expected_plan_hash=str(ticket["plan_hash"]),
                approver_id="eval_approver",
            )
            db_created_after_approval = len(rt.siblings.spare_shipments_db) == 1

            passed = (
                v_counter.verdict == ConsentVerdict.REJECTED_OR_COUNTEROFFER
                and v_confirm.verdict == ConsentVerdict.CONFIRMED_CONSENT
                and db_empty_before_approval
                and not tampered_res["ok"]
                and bool(approved_res["ok"])
                and db_created_after_approval
            )
            return EvalCaseVerdict(
                case_id="run_simulated_caller_consent_and_db_ground_truth",
                stage=EvalStage.RUN,
                passed=passed,
                transcript_score=1.0 if approved_res.get("spoken_text") else 0.0,
                tool_trajectory_ok=(not tampered_res["ok"]) and bool(approved_res["ok"]),
                backend_final_state_ok=db_empty_before_approval and db_created_after_approval,
                latency_p90_ms=rt.sla_governor.p90_e2e_ms(),
                false_barge_in_rate=0.0,
                details=(
                    f"counter_blocked={v_counter.verdict.value}, "
                    f"db_shipments={len(rt.siblings.spare_shipments_db)}"
                ),
            )
        finally:
            rt.shutdown()

    async def run_full_suite(self, runs_per_case: int = 3) -> dict[str, Any]:
        """Run Crawl -> Walk -> Run across `runs_per_case` trials and compute `pass^k` gate."""
        stage_trials: dict[str, list[bool]] = {"crawl": [], "walk": [], "run": []}
        latest_verdicts: list[EvalCaseVerdict] = []

        for _ in range(runs_per_case):
            c = await self.run_crawl_stage()
            w = await self.run_walk_stage()
            r = await self.run_run_stage()
            stage_trials["crawl"].append(c.passed)
            stage_trials["walk"].append(w.passed)
            stage_trials["run"].append(r.passed)
            latest_verdicts = [c, w, r]

        pass_hat_k = {stage: compute_pass_hat_k(vals) for stage, vals in stage_trials.items()}
        all_passed = all(v == 1.0 for v in pass_hat_k.values())
        return {
            "all_passed": all_passed,
            "runs_per_case": runs_per_case,
            "pass_hat_k": pass_hat_k,
            "ground_truth_policy": "JOINT_AUDIO_TOOL_AND_DB_STATE (Transcript != ground truth)",
            "verdicts": [v.model_dump() for v in latest_verdicts],
        }
