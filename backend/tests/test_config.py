"""Unit tests for safe PostgreSQL configuration handling."""

import pytest

from app.config import get_database_url, get_settings


@pytest.fixture(autouse=True)
def clear_settings_cache():
    """Ensure each test reads only its own environment configuration."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_missing_database_url_fails_without_exposing_a_secret(monkeypatch):
    """Require explicit database configuration before connecting."""
    monkeypatch.delenv("DATABASE_URL", raising=False)

    with pytest.raises(RuntimeError, match="DATABASE_URL is not configured"):
        get_database_url()


def test_postgres_scheme_is_normalized_for_psycopg(monkeypatch):
    """Convert a provider's postgres:// URL to the selected SQLAlchemy driver."""
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@host/db?sslmode=require")

    assert get_database_url() == (
        "postgresql+psycopg://user:pass@host/db?sslmode=require"
    )


def test_postgresql_scheme_is_normalized_for_psycopg(monkeypatch):
    """Normalize the standard postgresql:// scheme as well."""
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@host/db")

    assert get_database_url() == "postgresql+psycopg://user:pass@host/db"


def test_existing_psycopg_scheme_is_preserved(monkeypatch):
    """Avoid modifying an already driver-qualified connection URL."""
    url = "postgresql+psycopg://user:pass@host/db"
    monkeypatch.setenv("DATABASE_URL", url)

    assert get_database_url() == url
