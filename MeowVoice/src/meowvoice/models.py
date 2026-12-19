"""Canonical typed data models for MeowVoice realtime media, state, HITL, compliance, and eval."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class AudioCodec(StrEnum):
    PCM16 = "pcm16"
    G711_ULAW = "g711_ulaw"
    G711_ALAW = "g711_alaw"
    OPUS_FRAME = "opus_frame"


class AudioFormat(BaseModel):
    """Explicit negotiated audio format (prevents OpenAI SDK 6x G.711 duration bug)."""

    codec: AudioCodec = AudioCodec.PCM16
    sample_rate_hz: int = 24000
    channels: int = 1

    @property
    def bytes_per_sample(self) -> int:
        if self.codec == AudioCodec.PCM16:
            return 2
        if self.codec in (AudioCodec.G711_ULAW, AudioCodec.G711_ALAW):
            return 1
        return 1

    def bytes_for_ms(self, duration_ms: float) -> int:
        if self.codec == AudioCodec.OPUS_FRAME:
            # Nominal 24 kbps Opus framing estimate for budget accounting
            return max(1, int(round(3.0 * duration_ms)))
        samples = int(round(self.sample_rate_hz * (duration_ms / 1000.0)))
        return samples * self.channels * self.bytes_per_sample

    def ms_for_bytes(self, byte_count: int) -> float:
        if byte_count <= 0:
            return 0.0
        if self.codec == AudioCodec.OPUS_FRAME:
            return round(byte_count / 3.0, 3)
        samples = byte_count / (self.channels * self.bytes_per_sample)
        return round((samples / self.sample_rate_hz) * 1000.0, 3)


class AudioChunk(BaseModel):
    """Single realtime audio packet carrying exact codec & sequence metadata."""

    seq: int
    data: bytes
    audio_format: AudioFormat = Field(default_factory=AudioFormat)
    item_id: str | None = None
    content_index: int = 0
    timestamp_ms: int = 0
    is_synthetic_silence: bool = False


class VisualAssetOrigin(StrEnum):
    """Strict physical separation between real server-captured evidence vs AI diagrams (Ch13 §13.2)."""

    EVIDENCE_SNAPSHOT = "evidence_snapshot"
    AI_DIAGRAM = "ai_diagram"


class VideoFrameArtifact(BaseModel):
    """Low-FPS sampled visual frame with pHash deduplication & provenance tag."""

    frame_id: str
    session_id: str
    origin: VisualAssetOrigin
    mime_type: str = "image/jpeg"
    width: int
    height: int
    phash: str
    size_bytes: int
    captured_at: str = Field(default_factory=utc_now_iso)
    caption: str = ""
    data_sha256: str = ""


class RiskTier(StrEnum):
    L0_READ = "L0_READ"
    L1_VOICE_CONSENT = "L1_VOICE_CONSENT"
    L2_CRYPTO_APPROVAL = "L2_CRYPTO_APPROVAL"
    L3_CRITICAL_ADMIN = "L3_CRITICAL_ADMIN"


class KillSwitchLevel(StrEnum):
    NORMAL = "normal"
    DEGRADED_AUDIO_ONLY = "degraded_audio_only"  # Level 1: shed video/avatar
    READ_ONLY_INBOUND = "read_only_inbound"  # Level 2: pause outbound + L2/L3 writes
    GLOBAL_KILL = "global_kill"  # Level 3: emergency transfer to human


class ToolPriority(StrEnum):
    URGENT = "urgent"
    NORMAL = "normal"


class VadProvisionalState(StrEnum):
    IDLE = "idle"
    PROVISIONAL_PAUSED = "provisional_paused"
    CONFIRMED_SPEECH = "confirmed_speech"


class DelegationFallbackLevel(StrEnum):
    NATIVE_DELEGATION = "level1_native_delegation"
    TRANSCRIPT_RECOVERY = "level2_transcript_recovery"
    SETTLED_UNCLASSIFIED = "level3_settled_unclassified"


class ConsentVerdict(StrEnum):
    CONFIRMED_CONSENT = "confirmed_consent"
    REJECTED_OR_COUNTEROFFER = "rejected_or_counteroffer"
    AMBIGUOUS_NEED_CLARIFICATION = "ambiguous_need_clarification"


class VoiceConsentResult(BaseModel):
    verdict: ConsentVerdict
    reason: str
    quoted_utterance: str
    requires_echo_brief: bool = False
    verified_without_tools: bool = True


class EchoBrief(BaseModel):
    """Structured read-back summary for messy spoken dictation (Ch13 §13.2)."""

    brief_id: str
    verbatim_quotes: list[str]
    extracted_fields: dict[str, Any]
    proposed_action: str
    confirmed: bool = False


class PlaybackTruncationRecord(BaseModel):
    item_id: str
    content_index: int
    server_sent_ms: float
    audio_end_ms: float
    full_text: str
    heard_text: str
    truncated_tail: str
    revision: int


class CompactionTurn(BaseModel):
    """Single conversation turn tracked by AntiMuteAudioCompactor."""

    turn_id: str
    role: Literal["system", "user", "assistant", "tool"]
    text: str
    has_raw_audio: bool = False
    audio_bytes: int = 0
    reasoning_summary: str | None = None
    tool_call_id: str | None = None
    revision: int = 0
    created_at: str = Field(default_factory=utc_now_iso)


class DialogStateTracker(BaseModel):
    """External DST persisted outside LLM context (Ch05 §5.3)."""

    session_id: str
    tenant_id: str = "org-default"
    current_intent: str = "general_support"
    entity_id: str | None = None
    verified_slots: dict[str, Any] = Field(default_factory=dict)
    consent_records: list[str] = Field(default_factory=list)
    recording_consented: bool = False
    pci_recording_paused: bool = False
    revision: int = 0
    rotation_count: int = 0
    updated_at: str = Field(default_factory=utc_now_iso)


class LatencyWaterfall(BaseModel):
    """Per-turn stage wall-clock breakdown aligned with 800ms conversational threshold."""

    turn_id: str
    vad_endpointing_ms: float = 0.0
    stt_ms: float = 0.0
    rag_wiki_tool_ms: float = 0.0
    llm_ttft_ms: float = 0.0
    tts_ttfa_ms: float = 0.0
    transport_jitter_ms: float = 0.0
    e2e_turn_latency_ms: float = 0.0
    within_800ms_sla: bool = True


class VoiceControlEvent(BaseModel):
    """Audio-Stripped AG-UI 1.0 compatible event pushed to MeowConsole SSE bus."""

    seq: int
    session_id: str
    event_type: str
    timestamp: str = Field(default_factory=utc_now_iso)
    revision: int = 0
    payload: dict[str, Any] = Field(default_factory=dict)


class PendingApprovalRequest(BaseModel):
    """L2/L3 approval ticket bridged to MeowConsole cryptographic control plane."""

    ticket_id: str
    session_id: str
    tenant_id: str
    tool_call_id: str
    tool_name: str
    risk_tier: RiskTier
    args: dict[str, Any]
    plan_hash: str
    action_digest: str
    expected_version: int = 1
    policy_version: str = "v1"
    hmac_challenge: str
    expires_at: str
    voice_prompt: str
    status: Literal["pending", "approved", "rejected", "expired"] = "pending"


class CallSessionSummary(BaseModel):
    session_id: str
    tenant_id: str
    direction: Literal["inbound", "outbound", "webrtc"]
    engine_mode: str
    codec: AudioCodec
    sample_rate_hz: int
    replica_id: str
    revision: int
    status: Literal["active", "awaiting_approval", "rotated", "closed"]
    created_at: str
    cost_usd_fraction: str = "0"
    kill_switch_level: KillSwitchLevel = KillSwitchLevel.NORMAL


class EvalStage(StrEnum):
    CRAWL = "crawl"
    WALK = "walk"
    RUN = "run"


class EvalCaseVerdict(BaseModel):
    """Joint verdict enforcing Transcript != ground truth (Ch16 §16.6)."""

    case_id: str
    stage: EvalStage
    passed: bool
    transcript_score: float
    tool_trajectory_ok: bool
    backend_final_state_ok: bool
    latency_p90_ms: float
    false_barge_in_rate: float
    details: str
