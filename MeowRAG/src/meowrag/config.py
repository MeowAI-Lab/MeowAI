"""MeowRAG ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings."""

from __future__ import annotations

from meowcore.config_base import MeowBaseSettings
from pydantic import AliasChoices, Field
from pydantic_settings import SettingsConfigDict


class RAGSettings(MeowBaseSettings):
    model_config = SettingsConfigDict(env_prefix="MEOWRAG_", env_file=".env", extra="ignore")

    service_name: str = "meowrag"
    host: str = "127.0.0.1"
    port: int = 8000
    jwt_secret: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_JWT_SECRET", "jwt_secret"),
    )
    sqlite_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_SQLITE_PATH", "sqlite_path"),
    )
    database_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_DATABASE_URL", "DATABASE_URL", "database_url"),
    )
    redis_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_REDIS_URL", "REDIS_URL", "redis_url"),
    )
    meowwiki_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_MEOWWIKI_URL", "MEOWWIKI_URL", "meowwiki_url"),
    )
