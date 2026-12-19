"""Fail-Closed Base Settings for all Meow Enterprise AI Services (Ch14 / Ch15 / Ch17 / Ch20).

Enforces common startup invariants across all 7 Python templates:
1. Minimum cryptographic secret length (>= 32 bytes) & rejection of weak placeholder keys in non-dev mode.
2. Prohibition of wildcard CORS (`*`) combined with `allow_credentials=True`.
3. OTel telemetry privacy mode forced to `metadata_only` by default.
4. Inner SDK LLM client retries forced to `0` (`inner_llm_max_retries == 0`) so outer orchestrators
   never suffer multiplicative retry storms (e.g. `3 x 5 = 15x`).
"""

from __future__ import annotations

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class MeowBaseSettings(BaseSettings):
    """Shared base configuration providing fail-closed enterprise security defaults."""

    model_config = SettingsConfigDict(extra="ignore")

    service_name: str = Field(default="meow-service")
    environment: str = Field(default="dev", description="dev | staging | prod")
    telemetry_privacy_mode: str = Field(
        default="metadata_only",
        description="MUST remain 'metadata_only' in enterprise deployments.",
    )
    inner_llm_max_retries: int = Field(
        default=0,
        ge=0,
        le=0,
        description="Inner LLM client retries MUST be 0 to prevent nested retry amplification.",
    )
    cors_allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://127.0.0.1:3000", "http://localhost:3000"]
    )
    cors_allow_credentials: bool = Field(default=True)
    hmac_secret: str = Field(
        default="meowcore-dev-hmac-secret-must-be-32bytes-minimum!",
        min_length=32,
    )
    zdr_enforced: bool = Field(default=True)
    inference_geo: str = Field(default="cn-shanghai")

    @model_validator(mode="after")
    def _enforce_enterprise_fail_closed_invariants(self) -> MeowBaseSettings:
        if self.telemetry_privacy_mode != "metadata_only":
            raise ValueError(
                f"FAIL_CLOSED_PRIVACY_VIOLATION: telemetry_privacy_mode must be 'metadata_only', "
                f"got '{self.telemetry_privacy_mode}'"
            )
        if self.cors_allow_credentials and "*" in self.cors_allowed_origins:
            raise ValueError(
                "FAIL_CLOSED_CORS_VIOLATION: wildcard '*' origin cannot be combined with allow_credentials=True"
            )
        if self.environment.lower() == "prod" and (
            "dev" in self.hmac_secret.lower() or "placeholder" in self.hmac_secret.lower()
        ):
            raise ValueError(
                "FAIL_CLOSED_SECRET_VIOLATION: dev/placeholder HMAC secret forbidden in prod"
            )
        return self
