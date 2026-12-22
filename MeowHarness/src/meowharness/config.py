"""MeowHarness ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings."""

from __future__ import annotations

from meowcore.config_base import MeowBaseSettings
from pydantic import AliasChoices, Field
from pydantic_settings import SettingsConfigDict


class HarnessSettings(MeowBaseSettings):
    model_config = SettingsConfigDict(env_prefix="MEOWHARNESS_", env_file=".env", extra="ignore")

    service_name: str = "meowharness"
    host: str = "127.0.0.1"
    port: int = 8090
    sqlite_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWHARNESS_SQLITE_PATH", "sqlite_path"),
    )
    workspace_root: str | None = None
    admin_token: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWHARNESS_ADMIN_TOKEN", "admin_token"),
    )
    in_isolated_sandbox: bool = False
    redis_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWHARNESS_REDIS_URL", "REDIS_URL", "redis_url"),
    )
