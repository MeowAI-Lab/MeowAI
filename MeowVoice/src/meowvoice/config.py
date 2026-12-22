"""Strict configuration with security, privacy, SLA, and zero-Docker local defaults."""

from __future__ import annotations

from enum import StrEnum
from fractions import Fraction

from meowcore.config_base import MeowBaseSettings, validate_production_secret
from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import SettingsConfigDict


class RuntimeProfile(StrEnum):
    LOCAL_ZERO_DOCKER = "local_zero_docker"
    PRODUCTION = "production"


class EngineMode(StrEnum):
    S2S_NATIVE = "s2s_native"
    STREAMING_CASCADE = "streaming_cascade"
    DUAL_BRAIN_DELEGATION = "dual_brain_delegation"
    MULTIMODAL_LIVE_TEAM = "multimodal_live_team"
    OUTBOUND_HYBRID_FUNNEL = "outbound_hybrid_funnel"


class SttDeploymentMode(StrEnum):
    LOCAL_ONLY = "local_only"
    CLOUD_EXPLICIT = "cloud_explicit"


class VoiceSettings(MeowBaseSettings):
    """All runtime knobs for MeowVoice (:8030), inheriting MeowCore fail-closed invariants."""

    model_config = SettingsConfigDict(
        env_prefix="MEOWVOICE_",
        env_file=".env",
        extra="ignore",
    )

    # Service identity & profile
    service_name: str = "meowvoice"
    environment: str = "dev"
    host: str = "127.0.0.1"
    port: int = 8030
    replica_id: str = "meowvoice-local-1"
    profile: RuntimeProfile = RuntimeProfile.LOCAL_ZERO_DOCKER
    default_engine_mode: EngineMode = EngineMode.DUAL_BRAIN_DELEGATION

    # Data residency & compliance
    zero_data_retention: bool = True
    inference_geo: str = "cn-shanghai"
    ai_voice_disclosure_enabled: bool = True
    watermark_enabled: bool = True
    telemetry_privacy_mode: str = "metadata_only"  # NEVER dump base64 audio to OTel spans

    # Privacy redline: NEVER silently fallback from local STT to cloud STT (DeepSeek audit rule)
    stt_deployment_mode: SttDeploymentMode = SttDeploymentMode.LOCAL_ONLY
    allow_silent_local_to_cloud_stt_fallback: bool = False

    # SLA & latency governance (Ch17 §17.1-17.2 counter-intuitive voice SLA)
    target_e2e_latency_ms: int = 800
    enable_first_turn_heavy_prefetch: bool = False  # MUST remain False (0.65s -> 0.92s p90 TTFT trap)
    enable_async_lightweight_wiki_prefetch: bool = True
    enable_speculative_cache_prewarm: bool = True
    tool_filler_delay_ms: int = 1200
    llm_max_retries: int = 0  # Prevent realtime retry storms multiplying bills

    # VAD & interruption parameters
    vad_onset_padding_seconds: float = 0.25  # Pre-roll buffer preventing Silero cold-start onset clipping
    provisional_vad_confirm_ms: int = 320
    barge_in_fade_out_ms: int = 30
    carrier_mark_interval_ms: int = 160
    unclassified_silence_settle_ms: int = 1800  # Paradigm A Level-3 fallback

    # Audio context compaction & memory bounds (Codex + Pydantic AI + Ch05 §5.3)
    retain_raw_audio_turns: int = 2
    compaction_retention_ratio: float = 0.7
    retained_audio_max_bytes: int = 64 * 1024 * 1024  # 64 MiB hard cap
    retained_audio_max_seconds: int = 180
    session_rotation_minutes: int = 30

    # Video frame sampling DoS guardrails (Ch13 §13.1 + PyAV 4-layer cap)
    video_target_fps: float = 1.0
    video_phash_dedup_threshold: float = 0.98
    video_sliding_window_frames: int = 2
    video_max_frame_bytes: int = 512 * 1024
    video_max_frames_per_session: int = 300

    # Media worker isolation & backpressure (Codex + SurfSense)
    media_worker_max_inflight_packets: int = 64
    media_worker_max_inflight_bytes: int = 2 * 1024 * 1024  # 2 MiB
    media_worker_rss_restart_mb: int = 400
    openblas_num_threads: int = 1

    # Reconnection policy (Pydantic AI + OpenClaw 30s stability reset window)
    reconnect_max_attempts: int = 3
    reconnect_max_session_reconnects: int = 50
    reconnect_base_delay_s: float = 0.5
    reconnect_max_delay_s: float = 30.0
    reconnect_stable_reset_ms: int = 30_000

    # WebSocket & Telephony security bounds (OpenClaw + Open WebUI)
    ws_preauth_max_payload_bytes: int = 128 * 1024  # 128 KiB
    ws_max_pending_per_ip: int = 8
    ws_reauth_interval_seconds: int = 60
    ws_hard_session_max_seconds: int = 3600  # 1h hard cap
    allowed_hosts: list[str] = Field(
        default_factory=lambda: [
            "127.0.0.1",
            "localhost",
            "testserver",
            "host.docker.internal",
            "meowvoice",
            "meowvoice.internal",
        ]
    )
    trusted_proxy_ips: list[str] = Field(default_factory=list)
    ws_allowed_origins: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:3000",
            "http://localhost:3000",
            "http://127.0.0.1:8030",
            "http://localhost:8030",
        ]
    )
    auth_bearer_token: str = Field(
        default="meowvoice-dev-token",
        validation_alias=AliasChoices("MEOWVOICE_AUTH_BEARER_TOKEN", "MEOWVOICE_BEARER_TOKEN", "auth_bearer_token"),
    )
    admin_bearer_token: str = Field(
        default="meowvoice-dev-admin-token",
        validation_alias=AliasChoices("MEOWVOICE_ADMIN_BEARER_TOKEN", "MEOWVOICE_ADMIN_TOKEN", "admin_bearer_token"),
    )
    bearer_hmac_secret: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWVOICE_BEARER_HMAC_SECRET", "bearer_hmac_secret"),
    )
    hitl_hmac_secret: str = "meowconsole-dev-hmac-secret-change-in-prod"
    twilio_auth_token: str = "twilio-dev-auth-token"
    plivo_auth_token: str = "plivo-dev-auth-token"
    telnyx_public_key_hex: str = ""
    webhook_replay_window_seconds: int = 300  # 5 minutes

    # Exact Fraction USD hard budget per session (default $1.50)
    session_budget_usd: str = "1.50"

    # Optional external storage (used in production profile)
    redis_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWVOICE_REDIS_URL", "REDIS_URL", "redis_url"),
    )
    database_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWVOICE_DATABASE_URL", "DATABASE_URL", "database_url"),
    )

    # 6 Sibling template URLs (accept both prefixed MEOWVOICE_* and shared Docker Compose env vars)
    meowwiki_url: str = Field(
        default="http://127.0.0.1:8020",
        validation_alias=AliasChoices("MEOWVOICE_MEOWWIKI_URL", "MEOWWIKI_URL", "meowwiki_url"),
    )
    meowrag_url: str = Field(
        default="http://127.0.0.1:8000",
        validation_alias=AliasChoices("MEOWVOICE_MEOWRAG_URL", "MEOWRAG_URL", "meowrag_url"),
    )
    meowgate_url: str = Field(
        default="http://127.0.0.1:8095",
        validation_alias=AliasChoices("MEOWVOICE_MEOWGATE_URL", "MEOWGATE_URL", "meowgate_url"),
    )
    meowflow_url: str = Field(
        default="http://127.0.0.1:8010",
        validation_alias=AliasChoices("MEOWVOICE_MEOWFLOW_URL", "MEOWFLOW_URL", "meowflow_url"),
    )
    meowharness_url: str = Field(
        default="http://127.0.0.1:8090",
        validation_alias=AliasChoices("MEOWVOICE_MEOWHARNESS_URL", "MEOWHARNESS_URL", "meowharness_url"),
    )
    meowconsole_url: str = Field(
        default="http://127.0.0.1:3000",
        validation_alias=AliasChoices("MEOWVOICE_MEOWCONSOLE_URL", "MEOWCONSOLE_URL", "meowconsole_url"),
    )

    @field_validator("video_target_fps")
    @classmethod
    def _validate_fps(cls, v: float) -> float:
        if not (0.25 <= v <= 2.0):
            raise ValueError(
                "video_target_fps must stay within [0.25, 2.0] FPS to prevent ViT compute explosion"
            )
        return v

    @field_validator("llm_max_retries")
    @classmethod
    def _validate_retries(cls, v: int) -> int:
        if v != 0:
            raise ValueError("llm_max_retries MUST be 0 in realtime voice to prevent billing storms")
        return v

    @model_validator(mode="after")
    def _validate_privacy_invariants(self) -> VoiceSettings:
        if self.allow_silent_local_to_cloud_stt_fallback:
            raise ValueError(
                "PRIVACY REDLINE: Silent local->cloud STT fallback is permanently forbidden"
            )
        if self.telemetry_privacy_mode != "metadata_only":
            raise ValueError(
                "PRIVACY REDLINE: telemetry_privacy_mode must remain 'metadata_only' (no raw audio in spans)"
            )
        # Validate Fraction budget syntax
        budget = Fraction(self.session_budget_usd)
        if budget <= 0:
            raise ValueError("session_budget_usd must be positive")
        effective_env = "production" if self.profile == RuntimeProfile.PRODUCTION else self.environment
        validate_production_secret(
            self.hitl_hmac_secret, field_name="hitl_hmac_secret", environment=effective_env, min_length=32
        )
        validate_production_secret(
            self.auth_bearer_token, field_name="auth_bearer_token", environment=effective_env, min_length=24
        )
        validate_production_secret(
            self.admin_bearer_token, field_name="admin_bearer_token", environment=effective_env, min_length=24
        )
        validate_production_secret(
            self.twilio_auth_token, field_name="twilio_auth_token", environment=effective_env, min_length=16
        )
        validate_production_secret(
            self.plivo_auth_token, field_name="plivo_auth_token", environment=effective_env, min_length=16
        )
        if self.bearer_hmac_secret is not None:
            validate_production_secret(
                self.bearer_hmac_secret, field_name="bearer_hmac_secret", environment=effective_env, min_length=32
            )
        return self

    @property
    def effective_bearer_hmac_secret(self) -> str:
        return self.bearer_hmac_secret or self.hmac_secret or self.hitl_hmac_secret

    @property
    def session_budget_fraction(self) -> Fraction:
        return Fraction(self.session_budget_usd)
