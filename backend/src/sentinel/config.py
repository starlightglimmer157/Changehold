"""Application settings, read from ``SENTINEL_*`` environment variables."""

from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", frozen=True)

    # Defaults to the restrictive value so a missing variable cannot enable
    # development-only features.
    environment: Literal["development", "production"] = "production"
