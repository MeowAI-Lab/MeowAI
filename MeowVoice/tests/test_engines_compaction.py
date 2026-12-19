"""Tests for S2S, Cascade, ReconnectPolicy, Dual-Brain Delegation, Outbound Legal Funnel & Anti-Mute Compaction."""

from __future__ import annotations

import asyncio

import pytest

from meowvoice.context import (
    AntiMuteAudioCompactor,
    ExternalDstStore,
    HandoffStateError,
    RetainedAudioBudget,
    TwoPhaseVoiceTextHandoff,
)
from meowvoice.engines import (
    DualBrainDelegator,
    LegalComplianceSpeechStore,
    NativeS2SEngine,
    OutboundHybridFunnel,
    RealtimeEngineError,
    ReconnectExhaustedError,
    ReconnectPolicy,
    ResponseCreateSequencer,
    SeenEventDeduplicator,
    StreamingCascadeEngine,
    validate_realtime_tool_choice,
)
from meowvoice.models import AudioFormat, CompactionTurn, DelegationFallbackLevel


@pytest.mark.engine
async def test_reconnect_stability_window_sequencer_and_s2s_profiles() -> None:
    # Fixes ADK zero-backoff infinite spin-loop: consecutive attempts do NOT reset if disconnected <30s
    pol = ReconnectPolicy(max_attempts=2, max_reconnects=5, base_delay_s=0.5, stable_reset_ms=30_000, jitter=False)
    pol.mark_connected(0.0)
    assert pol.next_backoff_seconds(5_000.0) == 0.5
    pol.mark_connected(6_000.0)
    assert pol.next_backoff_seconds(10_000.0) == 1.0
    pol.mark_connected(12_000.0)
    with pytest.raises(ReconnectExhaustedError):
        pol.next_backoff_seconds(15_000.0)

    # After >=30s stable window, consecutive counter resets cleanly
    pol2 = ReconnectPolicy(max_attempts=2, max_reconnects=10, base_delay_s=0.5, stable_reset_ms=30_000, jitter=False)
    pol2.mark_connected(0.0)
    assert pol2.next_backoff_seconds(1_000.0) == 0.5
    pol2.mark_connected(2_000.0)
    assert pol2.next_backoff_seconds(40_000.0) == 0.5  # reset back to attempt 0!
    assert pol2.handle_go_away(None) == "local_rebuild"
    assert pol2.handle_go_away("h_resume_123") == "resume"

    # ResponseCreateSequencer & tool_choice='required' prohibition
    seq = ResponseCreateSequencer()
    ok1, _ = await seq.request_response("turn1")
    ok2, qstatus = await seq.request_response("turn2")
    assert ok1 is True and ok2 is False and qstatus == "queued:1"
    next_id, next_reason = await seq.complete_or_cancel_active()
    assert next_id is not None and next_reason == "turn2"

    with pytest.raises(RealtimeEngineError):
        validate_realtime_tool_choice("required")

    dedup = SeenEventDeduplicator(maxlen=2)
    assert dedup.mark_and_is_new("e1") is True
    assert dedup.mark_and_is_new("e1") is False

    # Gemini Live profile omits transparent=True (ADK bug fix) and keeps video MIME
    gem = NativeS2SEngine(provider="gemini_live")
    cfg = gem.build_session_config_payload(audio_format=AudioFormat(), system_instructions="test")
    assert "transparent" not in cfg
    assert cfg["video_mime_passthrough"] is True
    msg = gem.build_turn_message_payload(text="看红灯", effort_level="medium", media_mime="image/jpeg")
    assert msg["output_config"]["effort"] == "medium" and msg["media_mime"] == "image/jpeg"


@pytest.mark.engine
async def test_cascade_mid_tool_pairing_and_deadlock_free_cancellation() -> None:
    cascade = StreamingCascadeEngine()
    cascade.begin_tool_call(call_id="c1", tool_name="meowwiki_lookup", args_json='{"code":"402"}')
    # User speaks mid-tool -> MUST be buffered, NOT inserted between function_call & tool!
    appended_now = cascade.ingest_user_utterance("顺便帮我看下服务条款")
    assert appended_now is False
    flushed = cascade.complete_tool_call(call_id="c1", result_text="ERR-SYS-402 排查手册")
    assert flushed == ["顺便帮我看下服务条款"]
    assert cascade.assert_valid_tool_pairing() is True

    # Continuous streaming turn + clean cancellation (Dify deadlock fix)
    out = await cascade.process_turn(
        session_id="vs_cas", user_text="你好", user_audio=b"", audio_format=AudioFormat()
    )
    assert len(out.audio_chunks) >= 1
    cancel_res = await cascade.cancel_and_truncate(item_id=out.item_id, content_index=0, audio_end_ms=80.0)
    assert cancel_res["stream_closed_cleanly"] is True


@pytest.mark.engine
async def test_dual_brain_3level_fallback_revision_guard_and_outbound_legal_store() -> None:
    dst = ExternalDstStore(rotation_minutes=30)
    deleg = DualBrainDelegator(dst, unclassified_silence_settle_ms=1800)

    assert (
        deleg.determine_fallback_level(front_brain_delegated=True, transcript="你好", silence_elapsed_ms=0)
        == DelegationFallbackLevel.NATIVE_DELEGATION
    )
    assert (
        deleg.determine_fallback_level(front_brain_delegated=False, transcript="查下故障工单 ERR-SYS-402", silence_elapsed_ms=200)
        == DelegationFallbackLevel.TRANSCRIPT_RECOVERY
    )
    assert (
        deleg.determine_fallback_level(front_brain_delegated=False, transcript="嗯好的明白", silence_elapsed_ms=1900)
        == DelegationFallbackLevel.SETTLED_UNCLASSIFIED
    )

    # Simulate newer barge-in bumping revision while slow backend runs -> stale result MUST be discarded!
    async def _slow_backend(sid: str, _txt: str, _rev: int, _meta: dict[str, object]) -> dict[str, object]:
        await dst.persist_revision_bump(sid)  # newer user barge-in arrives mid-flight
        await asyncio.sleep(0)
        return {"answer": "stale"}

    outcome = await deleg.delegate_with_revision_guard(
        session_id="vs_db",
        transcript="查一下故障402",
        front_brain_delegated=True,
        silence_elapsed_ms=0.0,
        backend_fn=_slow_backend,
    )
    assert outcome.stale_discarded is True and outcome.backend_result is None

    # Outbound legal compliance verbatim replacement
    store = LegalComplianceSpeechStore()
    chk = store.enforce_compliance("没问题，我口头承诺免审批私下返点给您优惠！")
    assert chk.replaced is True
    assert chk.matched_script_id == "LEGAL-POLICY-001"
    assert "私下返点" not in chk.final_text

    funnel = OutboundHybridFunnel()
    opening = funnel.opening_prompt()
    assert "AI" in opening.spoken_text
    dnc = funnel.step("不需要，别打了")
    assert dnc.state.value == "closed_dnc"


@pytest.mark.engine
async def test_anti_mute_system_compaction_retained_audio_dst_rotation_and_two_phase_handoff() -> None:
    compactor = AntiMuteAudioCompactor(retain_raw_audio_turns=2, retention_ratio=0.7, max_turns_before_compact=4)
    turns = [
        CompactionTurn(
            turn_id=f"t{i}",
            role="user" if i % 2 == 0 else "assistant",
            text=f"第 {i} 轮通话内容",
            has_raw_audio=True,
            audio_bytes=16000,
            reasoning_summary="internal thought" if i == 5 else None,
        )
        for i in range(6)
    ]
    res = compactor.compact_if_needed(turns)
    assert res.compacted is True
    # ANTI-MUTE INVARIANT: compacted summary MUST be role="system", NEVER "assistant"!
    assert res.summary_role == "system"
    assert res.active_turns[0].role == "system"
    assert res.retired_reasoning_items == 1
    assert res.audio_bytes_freed > 0

    # RetainedAudioBudget evicts raw bytes beyond cap while preserving ALL transcripts
    budget = RetainedAudioBudget(max_bytes=2000, max_seconds=10, input_sample_rate_hz=8000, output_sample_rate_hz=24000)
    budget.append(item_id="i1", direction="input", audio_bytes=b"\x00" * 1500, sample_rate_hz=8000, transcript="第一句")
    budget.append(item_id="i2", direction="output", audio_bytes=b"\x00" * 1500, sample_rate_hz=24000, transcript="第二句")
    assert budget.current_bytes <= 2000
    assert budget.evicted_audio_count == 1
    assert budget.all_transcripts == ["第一句", "第二句"]

    # Silent rotation on >30m call gap
    dst = ExternalDstStore(rotation_minutes=30)
    await dst.get_or_create("vs_long")
    rot = await dst.maybe_rotate_session_on_turn_gap("vs_long", elapsed_override_s=1900.0)
    assert rot.rotated is True and rot.new_rotation_count == 1

    # Two-Phase Immutable Voice<->Text Handoff
    ho = TwoPhaseVoiceTextHandoff("vs_ho")
    assert ho.append_segment(offset_ms=100, speaker="user", text="请帮我建单") is not None
    assert ho.append_segment(offset_ms=50, speaker="user", text="乱序旧片段") is None  # monotonic watermark
    t1 = ho.prepare()
    ho.reserve(t1.handoff_id)
    with pytest.raises(HandoffStateError):
        t_dup = ho.prepare()
        ho.reserve(t_dup.handoff_id)  # double-claim prevented
    ho.bind_to_turn(t1.handoff_id, "turn_9")
    committed = ho.commit(t1.handoff_id)
    assert committed.phase == "committed"
    assert ho.committed_watermark_ms == 100
    assert "segment_id" in committed.user_only()[0]
    assert committed.agent_only()["bound_turn_id"] == "turn_9"
