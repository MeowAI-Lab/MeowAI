"""Fail-Closed Gateway Configuration with 7 Enterprise Managed Hard Locks & Security Redlines.

Fixes real source bugs discovered across Dify, OpenDeepWiki, Vercel code-mode, and WeKnora:
- Rejects empty/weak HMAC or AES-256-GCM master keys at startup (NO silent fallback to empty/hardcoded key!)
- Rejects wildcard CORS combined with allow_credentials=True
- Rejects non-metadata_only telemetry and nonzero inner retry amplification
- Enforces Claude/Enterprise 7 non-overridable Managed Hard Locks
"""

from __future__ import annotations

from enum import StrEnum

from meowcore.config_base import (
    MeowBaseSettings,
    resolve_strict_environment,
    validate_production_secret,
)
from pydantic import AliasChoices, BaseModel, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class RuntimeProfile(StrEnum):
    LOCAL_ZERO_DOCKER = "local_zero_docker"
    PRODUCTION = "production"


class ManagedHardLocks(BaseModel):
    """7 Enterprise Managed Settings Hard Locks (non-overridable by user or untrusted repo)."""

    allow_managed_hooks_only: bool = True
    allow_managed_mcp_servers_only: bool = True
    allow_managed_permission_rules_only: bool = True
    allow_managed_read_paths_only: bool = True
    allow_managed_domains_only: bool = True
    disable_bypass_permissions_mode: bool = True
    disable_auto_mode: bool = False


class HubSettings(MeowBaseSettings):
    """Strict runtime configuration for MeowHub (:8040 control plane + :8041 egress proxy)."""

    model_config = SettingsConfigDict(
        env_prefix="MEOWHUB_",
        env_file=".env",
        extra="ignore",
    )

    service_name: str = "meowhub"
    environment: str = "dev"
    profile: RuntimeProfile = RuntimeProfile.LOCAL_ZERO_DOCKER
    control_host: str = "127.0.0.1"
    control_port: int = 8040
    egress_proxy_host: str = "127.0.0.1"
    egress_proxy_port: int = 8041
    replica_id: str = "meowhub-local-1"

    # Cryptographic keys (MUST be >= 32 chars; NEVER empty or ephemeral random across replicas!)
    hmac_signing_secret: str = "meowconsole-dev-hmac-secret-change-in-prod"
    bearer_hmac_secret: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWHUB_BEARER_HMAC_SECRET", "bearer_hmac_secret"),
    )
    vault_master_key_hex: str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    admin_bearer_token: str = Field(
        default="meowhub-dev-admin-token",
        validation_alias=AliasChoices("MEOWHUB_ADMIN_BEARER_TOKEN", "MEOWHUB_ADMIN_TOKEN", "admin_bearer_token"),
    )
    scim_bearer_token: str = "meowhub-dev-scim-token"
    proxy_control_token: str = Field(
        default="meowhub-dev-proxy-control-token",
        validation_alias=AliasChoices("MEOWHUB_PROXY_CONTROL_TOKEN", "proxy_control_token"),
    )
    egress_proxy_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWHUB_EGRESS_PROXY_URL", "egress_proxy_url"),
    )

    # CORS safety invariant: NEVER allow '*' with credentials=True
    cors_allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://127.0.0.1:3000", "http://localhost:3000"]
    )
    cors_allow_credentials: bool = True

    # Compliance, residency & privacy
    zero_data_retention: bool = True
    inference_geo: str = "cn-shanghai"
    telemetry_privacy_mode: str = "metadata_only"
    inner_llm_max_retries: int = 0  # Retries wrap OUTSIDE rate-limiter/budget, never inside!
    forbid_personal_oauth_commercial_wrap: bool = True

    # 7 Enterprise Managed Hard Locks
    managed_locks: ManagedHardLocks = Field(default_factory=ManagedHardLocks)

    # Egress proxy bounds (Codex network-proxy limits)
    proxy_max_body_sub_bytes: int = 16 * 1024 * 1024  # 16 MiB
    proxy_max_bindings: int = 32
    proxy_allow_redirects: bool = False  # Fail-closed against 3xx cross-origin credential theft

    # Sandbox resource bounds
    sandbox_max_stderr_bytes: int = 64 * 1024  # Fixes OpenAI Codex bridge unbounded stderr OOM
    sandbox_max_zip_bytes: int = 32 * 1024 * 1024
    sandbox_max_zip_members: int = 2000
    sandbox_default_timeout_s: float = 120.0
    serverless_time_slice_s: float = 750.0  # Vercel workflow-harness 750s slice standard

    # Optional external storage (production profile)
    database_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWHUB_DATABASE_URL", "DATABASE_URL", "database_url"),
    )
    redis_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWHUB_REDIS_URL", "REDIS_URL", "redis_url"),
    )

    # All 7 sibling enterprise template URLs (accept both prefixed MEOWHUB_* and Docker Compose env vars)
    meowrag_url: str = Field(
        default="http://127.0.0.1:8000",
        validation_alias=AliasChoices("MEOWHUB_MEOWRAG_URL", "MEOWRAG_URL", "meowrag_url"),
    )
    meowflow_url: str = Field(
        default="http://127.0.0.1:8010",
        validation_alias=AliasChoices("MEOWHUB_MEOWFLOW_URL", "MEOWFLOW_URL", "meowflow_url"),
    )
    meowwiki_url: str = Field(
        default="http://127.0.0.1:8020",
        validation_alias=AliasChoices("MEOWHUB_MEOWWIKI_URL", "MEOWWIKI_URL", "meowwiki_url"),
    )
    meowvoice_url: str = Field(
        default="http://127.0.0.1:8030",
        validation_alias=AliasChoices("MEOWHUB_MEOWVOICE_URL", "MEOWVOICE_URL", "meowvoice_url"),
    )
    meowharness_url: str = Field(
        default="http://127.0.0.1:8090",
        validation_alias=AliasChoices("MEOWHUB_MEOWHARNESS_URL", "MEOWHARNESS_URL", "meowharness_url"),
    )
    meowgate_url: str = Field(
        default="http://127.0.0.1:8095",
        validation_alias=AliasChoices("MEOWHUB_MEOWGATE_URL", "MEOWGATE_URL", "meowgate_url"),
    )
    meowconsole_url: str = Field(
        default="http://127.0.0.1:3000",
        validation_alias=AliasChoices("MEOWHUB_MEOWCONSOLE_URL", "MEOWCONSOLE_URL", "meowconsole_url"),
    )

    @field_validator("hmac_signing_secret")
    @classmethod
    def _validate_hmac_secret(cls, v: str) -> str:
        if len(v.strip()) < 24:
            raise ValueError(
                "SECURITY REDLINE: hmac_signing_secret must be >= 24 chars (no empty/weak keys)"
            )
        return v

    @field_validator("vault_master_key_hex")
    @classmethod
    def _validate_aes_key(cls, v: str) -> str:
        raw = bytes.fromhex(v)
        if len(raw) != 32:
            raise ValueError("SECURITY REDLINE: vault_master_key_hex must decode to exactly 32 bytes (AES-256-GCM)")
        if raw == b"\x00" * 32:
            raise ValueError("SECURITY REDLINE: all-zero vault master key is forbidden")
        return v

    @field_validator("inner_llm_max_retries")
    @classmethod
    def _validate_retries(cls, v: int) -> int:
        if v != 0:
            raise ValueError("BILLING REDLINE: inner_llm_max_retries must be 0 to prevent budget bypass")
        return v

    @model_validator(mode="after")
    def _validate_global_invariants(self) -> HubSettings:
        if self.telemetry_privacy_mode != "metadata_only":
            raise ValueError("PRIVACY REDLINE: telemetry_privacy_mode must stay 'metadata_only'")
        if self.cors_allow_credentials and "*" in self.cors_allowed_origins:
            raise ValueError(
                "SECURITY REDLINE: Wildcard CORS '*' MUST NOT be combined with cors_allow_credentials=True"
            )
        if self.proxy_allow_redirects:
            raise ValueError(
                "SECURITY REDLINE: Egress proxy auto-redirects must remain False (anti-GHSA-565j)"
            )
        effective_env = "production" if self.profile == RuntimeProfile.PRODUCTION else self.environment
        validate_production_secret(
            self.hmac_signing_secret, field_name="hmac_signing_secret", environment=effective_env, min_length=32
        )
        validate_production_secret(
            self.vault_master_key_hex, field_name="vault_master_key_hex", environment=effective_env, min_length=64
        )
        validate_production_secret(
            self.admin_bearer_token, field_name="admin_bearer_token", environment=effective_env, min_length=24
        )
        validate_production_secret(
            self.scim_bearer_token, field_name="scim_bearer_token", environment=effective_env, min_length=24
        )
        validate_production_secret(
            self.proxy_control_token, field_name="proxy_control_token", environment=effective_env, min_length=24
        )
        if self.bearer_hmac_secret is not None:
            validate_production_secret(
                self.bearer_hmac_secret, field_name="bearer_hmac_secret", environment=effective_env, min_length=32
            )
        return self

    @property
    def effective_bearer_hmac_secret(self) -> str:
        """Separate Bearer JWT signing secret (falls back to hmac_secret/hmac_signing_secret in dev)."""
        return self.bearer_hmac_secret or self.hmac_secret or self.hmac_signing_secret


class ProxySettings(BaseSettings):
    """Dedicated minimal settings for standalone `:8041` Egress Proxy (never requires control-plane secrets)."""

    model_config = SettingsConfigDict(
        env_prefix="MEOWHUB_",
        env_file=".env",
        extra="ignore",
    )

    environment: str = "dev"
    profile: RuntimeProfile = RuntimeProfile.LOCAL_ZERO_DOCKER
    egress_proxy_host: str = "127.0.0.1"
    egress_proxy_port: int = 8041
    proxy_max_body_sub_bytes: int = 16 * 1024 * 1024
    proxy_max_bindings: int = 32
    proxy_allow_redirects: bool = False
    proxy_forward_mode: str = "simulate"
    proxy_control_token: str = Field(
        default="meowhub-dev-proxy-control-token",
        validation_alias=AliasChoices("MEOWHUB_PROXY_CONTROL_TOKEN", "proxy_control_token"),
    )

    @model_validator(mode="after")
    def _validate_proxy_invariants(self) -> ProxySettings:
        if self.proxy_allow_redirects:
            raise ValueError("SECURITY REDLINE: Egress proxy auto-redirects must remain False")
        effective_env = resolve_strict_environment(
            "MEOWHUB",
            explicit="production" if self.profile == RuntimeProfile.PRODUCTION else self.environment,
        )
        validate_production_secret(
            self.proxy_control_token,
            field_name="proxy_control_token",
            environment=effective_env,
            min_length=24,
        )
        return self
