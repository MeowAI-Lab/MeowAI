"""MeowFlow ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings."""

from __future__ import annotations

from meowcore.config_base import MeowBaseSettings
from pydantic import AliasChoices, Field
from pydantic_settings import SettingsConfigDict


class FlowSettings(MeowBaseSettings):
    model_config = SettingsConfigDict(env_prefix="MEOWFLOW_", env_file=".env", extra="ignore")

    service_name: str = "meowflow"
    host: str = "127.0.0.1"
    port: int = 8010
    sqlite_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWFLOW_SQLITE_PATH", "sqlite_path"),
    )
    database_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWFLOW_DATABASE_URL", "DATABASE_URL", "database_url"),
    )
    redis_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWFLOW_REDIS_URL", "REDIS_URL", "redis_url"),
    )
