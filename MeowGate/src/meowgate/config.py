"""MeowGate ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings."""

from __future__ import annotations

from meowcore.config_base import MeowBaseSettings
from pydantic import AliasChoices, Field
from pydantic_settings import SettingsConfigDict


class GateSettings(MeowBaseSettings):
    model_config = SettingsConfigDict(env_prefix="MEOWGATE_", env_file=".env", extra="ignore")

    service_name: str = "meowgate"
    host: str = "127.0.0.1"
    port: int = 8095
    sqlite_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWGATE_SQLITE_PATH", "sqlite_path"),
    )
    admin_token: str = Field(
        default="meowgate-dev-admin-token",
        validation_alias=AliasChoices("MEOWGATE_ADMIN_TOKEN", "admin_token"),
    )
