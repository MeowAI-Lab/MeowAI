"""Fail-Closed Base Settings for all Meow Enterprise AI Services (Ch14 / Ch15 / Ch17 / Ch20).

Enforces common startup invariants across all 7 Python templates:
1. Minimum cryptographic secret length (>= 32 bytes) & rejection of weak placeholder keys in non-dev mode.
2. Prohibition of wildcard CORS (`*`) combined with `allow_credentials=True`.
3. OTel telemetry privacy mode forced to `metadata_only` by default.
4. Inner SDK LLM client retries forced to `0` (`inner_llm_max_retries == 0`) so outer orchestrators
   never suffer multiplicative retry storms (e.g. `3 x 5 = 15x`).
"""

from __future__ import annotations

import os
import re
from typing import Any

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_LOCAL_HOSTS: frozenset[str] = frozenset(
    {"localhost", "127.0.0.1", "testserver", "::1", "host.docker.internal"}
)


def resolve_allowed_hosts(
    service_name: str,
    *,
    extra_hosts: tuple[str, ...] = (),
    env_vars: tuple[str, ...] = (),
) -> frozenset[str]:
    """Build DNS-rebinding allowlist combining localhost, container service names, and env overrides.

    Allows inter-container Docker Compose calls (e.g. `http://meowflow:8010`) without returning 403,
    while still blocking untrusted external Host headers (`evil.example`).
    """
    svc = service_name.strip().lower()
    hosts: set[str] = set(DEFAULT_LOCAL_HOSTS)
    if svc:
        hosts.update({svc, f"{svc}.local", f"{svc}.internal"})
    for h in extra_hosts:
        cleaned = h.strip().lower()
        if cleaned:
            hosts.add(cleaned)
    svc_env = svc.upper().replace("-", "_")
    all_env_vars = ("MEOW_ALLOWED_HOSTS", f"{svc_env}_ALLOWED_HOSTS", *env_vars)
    for var in all_env_vars:
        raw = os.environ.get(var, "")
        if not raw:
            continue
        for item in raw.split(","):
            cleaned = item.strip().lower()
            if cleaned:
                hosts.add(cleaned)
    return frozenset(hosts)

DEV_ENVIRONMENTS: frozenset[str] = frozenset(
    {"dev", "development", "local", "test", "testing", "local_zero_docker"}
)

_WEAK_SECRET_TOKEN_RE = re.compile(
    r"(?:^|[-_.:/\s])("
    r"dev|placeholder|changeme|change[-_]in[-_]prod|replace[-_]?with|"
    r"example|your[-_](?:secret|key|token|password)|dummy|insecure"
    r")(?:$|[-_.:/\s])",
    re.IGNORECASE,
)

_ANGLE_PLACEHOLDER_RE = re.compile(r"<[^>\s]{2,}>")

_KNOWN_WEAK_DEFAULTS: frozenset[str] = frozenset(
    {
        "meowcore-dev-hmac-secret-must-be-32bytes-minimum!",
        "meowconsole-dev-hmac-secret-change-in-prod",
        "replace-with-32-byte-random-hmac-secret-in-prod!!",
        "replace-with-32-byte-random-session-secret-in-prod!!",
        "meowai-dev-password",
        "meowai-minio-secret",
        "meowvoice-dev-token",
        "meowhub-dev-admin-token",
        "meowhub-dev-scim-token",
        "twilio-dev-auth-token",
        "plivo-dev-auth-token",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    }
)


def _is_low_entropy_secret(cleaned: str) -> bool:
    """Reject trivially low-entropy secrets (e.g. 'a'*40, 'ab'*20, short repeating patterns)."""
    if len(set(cleaned)) < 8:
        return True
    n = len(cleaned)
    for period in range(1, min(9, (n // 3) + 1)):
        repeated = (cleaned[:period] * ((n // period) + 1))[:n]
        if cleaned == repeated:
            return True
    return False


def assert_single_worker_for_sqlite(
    *,
    database_url: str | None = None,
    sqlite_path: str | None = None,
    workers: int | None = None,
) -> None:
    """Fail-Closed startup guard preventing multi-worker SQLite lock/write corruption (Wave A-04)."""
    if database_url and database_url.strip():
        return
    if sqlite_path is not None and str(sqlite_path).strip() == ":memory:":
        return
    detected = workers
    if detected is None:
        raw = (
            os.environ.get("WEB_CONCURRENCY")
            or os.environ.get("UVICORN_WORKERS")
            or os.environ.get("GUNICORN_WORKERS")
            or "1"
        ).strip()
        try:
            detected = int(raw)
        except ValueError:
            detected = 1
    if detected > 1:
        raise ValueError(
            f"FAIL_CLOSED_SQLITE_MULTI_WORKER: detected {detected} workers without DATABASE_URL. "
            "SQLite WAL is single-process only; configure PostgreSQL DATABASE_URL or set workers=1."
        )


def is_dev_environment(environment: str) -> bool:
    """Return True only for explicitly local/dev/test environments."""
    return environment.strip().lower() in DEV_ENVIRONMENTS


def resolve_strict_environment(
    service_prefix: str | None = None,
    *,
    explicit: str | None = None,
) -> str:
    """Resolve effective environment across service-specific and global env vars with anti-downgrade precedence.

    If ANY configured env var (`explicit`, `<PREFIX>_ENVIRONMENT`, `<PREFIX>_ENV`, `<PREFIX>_PROFILE`,
    `MEOW_ENV`, `MEOW_ENVIRONMENT`) is non-dev (e.g. `production` or `staging`), returns that non-dev value
    so a global `MEOW_ENV=production` can never be silently downgraded by a default `"dev"`.
    """
    candidates: list[str] = []
    if explicit and explicit.strip():
        candidates.append(explicit.strip())
    if service_prefix and service_prefix.strip():
        norm_prefix = service_prefix.strip().upper().rstrip("_").replace("-", "_")
        for suffix in ("ENVIRONMENT", "ENV", "PROFILE"):
            val = os.environ.get(f"{norm_prefix}_{suffix}", "").strip()
            if val:
                candidates.append(val)
    for global_var in ("MEOW_ENV", "MEOW_ENVIRONMENT"):
        val = os.environ.get(global_var, "").strip()
        if val:
            candidates.append(val)

    for cand in candidates:
        if not is_dev_environment(cand):
            return cand
    return candidates[0] if candidates else "dev"


def validate_production_secret(
    secret: str,
    *,
    field_name: str,
    environment: str,
    min_length: int = 32,
) -> None:
    """Fail-closed validation forbidding weak/default/placeholder secrets outside dev/test."""
    if is_dev_environment(environment):
        return
    cleaned = secret.strip()
    if len(cleaned) < min_length:
        raise ValueError(
            f"FAIL_CLOSED_SECRET_VIOLATION: {field_name} must be >= {min_length} chars in '{environment}'"
        )
    lowered = cleaned.lower()
    if (
        lowered in _KNOWN_WEAK_DEFAULTS
        or _WEAK_SECRET_TOKEN_RE.search(cleaned)
        or _ANGLE_PLACEHOLDER_RE.search(cleaned)
    ):
        raise ValueError(
            f"FAIL_CLOSED_SECRET_VIOLATION: dev/placeholder {field_name} forbidden in '{environment}'"
        )
    if _is_low_entropy_secret(cleaned):
        raise ValueError(
            f"FAIL_CLOSED_SECRET_VIOLATION: low-entropy {field_name} forbidden in '{environment}'"
        )


class MeowBaseSettings(BaseSettings):
    """Shared base configuration providing fail-closed enterprise security defaults."""

    model_config = SettingsConfigDict(extra="ignore")

    service_name: str = Field(default="meow-service")
    environment: str = Field(default="dev", description="dev | staging | production")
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

    @model_validator(mode="before")
    @classmethod
    def _apply_global_meow_env_fallbacks(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        updated = dict(data)
        prefix = str(cls.model_config.get("env_prefix") or "").strip().upper()
        norm_prefix = prefix.rstrip("_") if prefix else None

        # Anti-downgrade environment resolution across explicit/service/profile/MEOW_ENV
        explicit_env = updated.get("environment")
        explicit_profile = updated.get("profile")
        if explicit_env is None:
            resolved_env = resolve_strict_environment(
                norm_prefix,
                explicit=str(explicit_profile) if explicit_profile is not None else None,
            )
            updated["environment"] = resolved_env
        elif explicit_profile is not None and not is_dev_environment(str(explicit_profile)) and is_dev_environment(
            str(explicit_env)
        ):
            updated["environment"] = str(explicit_profile)
        elif is_dev_environment(str(explicit_env)):
            # Respect global MEOW_ENV=production anti-downgrade if no explicit non-dev override
            global_env = resolve_strict_environment(norm_prefix)
            if not is_dev_environment(global_env):
                updated["environment"] = global_env

        # Shared global MEOW_* fallbacks when service-prefixed env var & explicit kwarg are absent
        fallback_map = (
            ("hmac_secret", "MEOW_HMAC_SECRET"),
            ("telemetry_privacy_mode", "MEOW_TELEMETRY_PRIVACY_MODE"),
            ("zdr_enforced", "MEOW_ZDR_ENFORCED"),
            ("inference_geo", "MEOW_INFERENCE_GEO"),
        )
        for field_name, global_var in fallback_map:
            if field_name not in updated or updated[field_name] is None:
                val = os.environ.get(global_var)
                if val is not None and val.strip() != "":
                    updated[field_name] = val.strip()
        return updated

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
        validate_production_secret(
            self.hmac_secret,
            field_name="hmac_secret",
            environment=self.environment,
            min_length=32,
        )
        return self
