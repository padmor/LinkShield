"""Centralized, secret-safe application settings.

This module is the single place where backend configuration is read and
where the database URL is prepared for SQLAlchemy.
"""

from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Read runtime configuration from environment variables or the local .env file."""

    # SecretStr prevents accidental display of the database URL in representations.
    database_url: SecretStr | None = None

    # Keep the optional threat-intelligence key secret and out of source control.
    phishtank_app_key: SecretStr | None = None

    # Load local development settings from .env; real environment variables take priority.
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Load settings once and reuse them throughout the running process."""
    return Settings()


def get_database_url() -> str:
    """Return a SQLAlchemy-compatible PostgreSQL URL without logging its value."""
    value = get_settings().database_url

    # Fail early with a safe message if the required setting is absent or blank.
    if value is None or not value.get_secret_value().strip():
        raise RuntimeError("DATABASE_URL is not configured")

    url = value.get_secret_value().strip()

    # Normalize provider URLs to the explicitly installed psycopg driver.
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url.removeprefix("postgres://")
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url.removeprefix("postgresql://")

    return url
