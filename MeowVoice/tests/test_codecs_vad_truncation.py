"""Unit & invariant tests for codecs, VideoFrameSampler, Provisional VAD, PlaybackTracker, MutePrivacy & MediaWorker."""

from __future__ import annotations

import pytest

from meowvoice.codecs import (
    OddBytePcmCarryover,
    VideoFrameDoSError,
    VideoFrameSampler,
    alaw_to_pcm16,
    apply_linear_fade_out_pcm16,
    convert_audio_bytes,
    pcm16_rms_level,
    pcm16_to_alaw,
    pcm16_to_ulaw,
    preencoded_opus_silence_frame,
    resample_pcm16,
    synthesize_sine_pcm16,
    ulaw_to_pcm16,
)
from meowvoice.media_worker import (
    BackpressureRejectedError,
    IsolatedMediaWorker,
    MuteControlQueueSaturatedError,
    MutePrivacyController,
    ProvisionalVadEngine,
)
from meowvoice.models import AudioCodec, AudioFormat, VisualAssetOrigin
from meowvoice.playback import PlaybackTracker, truncate_transcript_cjk_safe


@pytest.mark.unit
def test_g711_ulaw_alaw_roundtrip_and_6x_duration_immunity() -> None:
    # 8kHz G.711: 160 bytes MUST equal exactly 20.0ms (prevents OpenAI SDK 6x PCM16 24kHz mismatch)
    g711_fmt = AudioFormat(codec=AudioCodec.G711_ULAW, sample_rate_hz=8000, channels=1)
    pcm24_fmt = AudioFormat(codec=AudioCodec.PCM16, sample_rate_hz=24000, channels=1)
    assert g711_fmt.ms_for_bytes(160) == 20.0
    assert pcm24_fmt.ms_for_bytes(960) == 20.0

    pcm_8k = synthesize_sine_pcm16(40.0, sample_rate_hz=8000, freq_hz=440.0, amplitude=0.4)
    ulaw = pcm16_to_ulaw(pcm_8k)
    assert len(ulaw) == 320  # 40ms @ 8kHz = 320 bytes
    dec_u = ulaw_to_pcm16(ulaw)
    assert len(dec_u) == len(pcm_8k)
    assert pcm16_rms_level(dec_u) > 0.2

    alaw = pcm16_to_alaw(pcm_8k)
    dec_a = alaw_to_pcm16(alaw)
    assert len(dec_a) == len(pcm_8k)
    assert pcm16_rms_level(dec_a) > 0.2

    # Resample 8kHz -> 24kHz PCM16 -> G.711 u-law
    pcm_24k = resample_pcm16(pcm_8k, 8000, 24000)
    assert abs(pcm24_fmt.ms_for_bytes(len(pcm_24k)) - 40.0) <= 1.0
    back_ulaw = convert_audio_bytes(pcm_24k, pcm24_fmt, g711_fmt)
    assert abs(g711_fmt.ms_for_bytes(len(back_ulaw)) - 40.0) <= 1.0


@pytest.mark.unit
def test_odd_byte_pcm_carryover_and_30ms_fade_out() -> None:
    carry = OddBytePcmCarryover()
    raw = synthesize_sine_pcm16(40.0, sample_rate_hz=16000, amplitude=0.5)
    # Split on odd byte boundary
    out1 = carry.feed(raw[:101])
    assert len(out1) == 100
    assert carry.has_pending_byte
    out2 = carry.feed(raw[101:])
    assert not carry.has_pending_byte
    assert out1 + out2 == raw

    faded = apply_linear_fade_out_pcm16(raw, sample_rate_hz=16000, fade_ms=30)
    assert len(faded) == len(raw)
    # Tail samples must decay smoothly toward 0 (anti-pop)
    assert pcm16_rms_level(faded[-64:]) < pcm16_rms_level(raw[-64:])


@pytest.mark.unit
def test_video_sampler_fps_phash_dos_and_evidence_segregation() -> None:
    sampler = VideoFrameSampler(
        session_id="vs_vid",
        target_fps=1.0,
        phash_dedup_threshold=0.98,
        sliding_window_frames=2,
        max_frame_bytes=4096,
        max_dimension=1280,
        max_decode_ms=100.0,
        max_frames_per_session=3,
    )
    frame_a = bytes(range(256)) * 4
    frame_b = bytes(reversed(range(256))) * 4

    f1 = sampler.ingest_frame(
        frame_bytes=frame_a, width=640, height=480, timestamp_ms=0.0, origin=VisualAssetOrigin.EVIDENCE_SNAPSHOT
    )
    assert f1 is not None
    # FPS throttle drops <1000ms frame
    assert (
        sampler.ingest_frame(frame_bytes=frame_b, width=640, height=480, timestamp_ms=200.0) is None
    )
    # Identical frame after 1.5s dropped by >98% pHash dedup
    assert (
        sampler.ingest_frame(frame_bytes=frame_a, width=640, height=480, timestamp_ms=1500.0) is None
    )
    # AI diagram stored in isolated bucket, NEVER mixed into real evidence snapshots
    diag = sampler.ingest_frame(
        frame_bytes=frame_b,
        width=640,
        height=480,
        timestamp_ms=2500.0,
        origin=VisualAssetOrigin.AI_DIAGRAM,
    )
    assert diag is not None
    assert len(sampler.evidence_snapshots) == 1
    assert len(sampler.ai_diagrams) == 1
    assert sampler.evidence_snapshots[0].origin == VisualAssetOrigin.EVIDENCE_SNAPSHOT

    # 4-layer DoS caps
    with pytest.raises(VideoFrameDoSError):
        sampler.ingest_frame(frame_bytes=b"x" * 5000, width=640, height=480, timestamp_ms=4000.0)
    with pytest.raises(VideoFrameDoSError):
        sampler.ingest_frame(frame_bytes=frame_b, width=4096, height=480, timestamp_ms=4000.0)
    with pytest.raises(VideoFrameDoSError):
        sampler.ingest_frame(
            frame_bytes=frame_b, width=640, height=480, timestamp_ms=4000.0, decode_duration_ms=250.0
        )


@pytest.mark.unit
def test_provisional_vad_preroll_cough_recovery_and_cjk_truncation() -> None:
    fmt = AudioFormat(codec=AudioCodec.PCM16, sample_rate_hz=16000)
    vad = ProvisionalVadEngine(audio_format=fmt, onset_padding_seconds=0.25)

    # Feed 250ms quiet pre-roll frames before loud onset
    quiet = synthesize_sine_pcm16(125.0, sample_rate_hz=16000, amplitude=0.005)
    vad.push_audio_frame(quiet, provisional_item_id="p0", assistant_is_playing=True)
    vad.push_audio_frame(quiet, provisional_item_id="p0", assistant_is_playing=True)

    loud = synthesize_sine_pcm16(80.0, sample_rate_hz=16000, amplitude=0.35)
    d1 = vad.push_audio_frame(loud, provisional_item_id="p1", assistant_is_playing=True)
    assert d1.action == "provisional_pause"
    # Pre-roll audio must include the earlier quiet padding to avoid Silero onset clipping
    assert len(d1.onset_padded_audio) > len(loud)

    # Cough resolves -> resume seamlessly without clipping sentence
    d2 = vad.resolve_provisional_transcript("[cough]")
    assert d2.action == "resume_playback_and_delete_item"
    assert d2.false_alarm_recovered is True

    # Real speech commits hard barge-in
    d3 = vad.push_audio_frame(loud, provisional_item_id="p2", assistant_is_playing=True)
    assert d3.action == "provisional_pause"
    d4 = vad.resolve_provisional_transcript("等一下我直接报故障码")
    assert d4.action == "commit_barge_in"

    # CJK-safe truncation MUST NOT wipe Chinese sentence (fixes Google ADK `\S+` bug)
    cn = "请先断开二号支路空开确认电源指示灯是否恢复常绿，然后回报给我。"
    heard, tail = truncate_transcript_cjk_safe(cn, audio_end_ms=1200.0, total_audio_ms=3000.0)
    assert len(heard) >= 6
    assert len(tail) >= 6
    assert heard + tail == cn


@pytest.mark.unit
def test_playback_tracker_worklet_carrier_marks_bounds_and_gc() -> None:
    tracker = PlaybackTracker(carrier_mark_interval_ms=160, fade_out_ms=30)
    g711 = AudioFormat(codec=AudioCodec.G711_ULAW, sample_rate_hz=8000)
    # Send 480ms of G.711 audio (3840 bytes) -> emits 3 carrier marks (160, 320, 480ms)
    marks = tracker.register_sent_audio(
        item_id="a1",
        content_index=1,  # Non-zero content_index preserved (fixes Vercel contentIndex=0 bug)
        audio_bytes=b"\x7f" * 3840,
        audio_format=g711,
        transcript_delta="您好，MeowVoice 语音助手正在为您查询服务状态。",
    )
    assert marks == ["a1:m1", "a1:m2", "a1:m3"]
    assert tracker.acknowledge_carrier_mark("a1:m2") == 320.0

    rec, _ = tracker.commit_barge_in_truncation(revision=5)
    assert rec is not None
    assert rec.content_index == 1
    assert 0.0 <= rec.audio_end_ms <= rec.server_sent_ms
    assert rec.audio_end_ms == 320.0
    assert rec.heard_text != ""
    # GC cleared item immediately (fixes OpenAI SDK `_states` memory leak & Vercel stale scheduledItem)
    assert tracker.tracked_item_count == 0
    assert tracker.active_item_id is None


@pytest.mark.security
async def test_mute_privacy_hard_reset_queue_saturation_and_media_worker_backpressure() -> None:
    mute = MutePrivacyController(max_control_queue=4, output_sample_rate_hz=24000)
    res = mute.set_muted(True, current_seq=10)
    assert res.is_muted and res.generation == 1 and res.buffers_reset
    payload, is_sil = mute.filter_outbound_mic_frame(seq=11, frame_bytes=b"\x01\x02" * 40)
    assert is_sil and payload == preencoded_opus_silence_frame()

    # Unmute enforces CaptureBoundary (frames <= boundary remain suppressed!)
    mute.set_muted(False, current_seq=12)
    _, still_sil = mute.filter_outbound_mic_frame(seq=12, frame_bytes=b"\x01\x02" * 40)
    assert still_sil is True
    _, live_sil = mute.filter_outbound_mic_frame(seq=13, frame_bytes=b"\x01\x02" * 40)
    assert live_sil is False

    # Bluetooth HFP/HSP switch re-queries output rate and resets DSP
    assert mute.handle_bluetooth_profile_switch(48000) == 48000
    assert mute.output_sample_rate_hz == 48000

    # Saturated mute control queue MUST terminate session (never drop mute command!)
    mute.simulate_control_queue_backlog(4)
    with pytest.raises(MuteControlQueueSaturatedError):
        mute.set_muted(True, current_seq=14)
    assert mute.session_terminated is True

    # MediaWorker off-loop transcode & byte backpressure
    worker = IsolatedMediaWorker(max_inflight_packets=2, max_inflight_bytes=200)
    try:
        src = AudioFormat(codec=AudioCodec.PCM16, sample_rate_hz=8000)
        dst = AudioFormat(codec=AudioCodec.G711_ULAW, sample_rate_hz=8000)
        ok = await worker.transcode(b"\x00\x00" * 50, src, dst)
        assert len(ok.data) == 50
        with pytest.raises(BackpressureRejectedError):
            await worker.transcode(b"\x00\x00" * 200, src, dst)  # 400B > 200B cap
    finally:
        worker.close()
