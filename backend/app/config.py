"""Centralized, secret-safe application settings."""

from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Read runtime configuration from environment variables or .env."""

    database_url: SecretStr | None = None

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Cache settings so configuration is loaded consistently."""
    return Settings()


def get_database_url() -> str:
    """Return a SQLAlchemy-compatible PostgreSQL URL without logging it."""
    value = get_settings().database_url
    if value is None or not value.get_secret_value().strip():
        raise RuntimeError("DATABASE_URL is not configured")

    url = value.get_secret_value().strip()
    # Normalize provider URLs to the explicitly installed psycopg driver.
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url.removeprefix("postgres://")
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url.removeprefix("postgresql://")
    return url
