"""MeowWiki ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings."""

from __future__ import annotations

from meowcore.config_base import MeowBaseSettings
from pydantic import AliasChoices, Field
from pydantic_settings import SettingsConfigDict


class WikiSettings(MeowBaseSettings):
    model_config = SettingsConfigDict(env_prefix="MEOWWIKI_", env_file=".env", extra="ignore")

    service_name: str = "meowwiki"
    host: str = "127.0.0.1"
    port: int = 8020
    jwt_secret: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWWIKI_JWT_SECRET", "jwt_secret"),
    )
    sqlite_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWWIKI_SQLITE_PATH", "sqlite_path"),
    )
    database_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWWIKI_DATABASE_URL", "DATABASE_URL", "database_url"),
    )
    redis_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWWIKI_REDIS_URL", "REDIS_URL", "redis_url"),
    )
    vault_export_root: str | None = None
