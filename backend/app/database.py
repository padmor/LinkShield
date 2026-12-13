"""Database engine and session management."""

from collections.abc import Generator
from functools import lru_cache

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_database_url


@lru_cache
def get_engine():
    """Create one pooled engine; credentials are never printed."""
    return create_engine(get_database_url(), pool_pre_ping=True)


@lru_cache
def get_session_factory():
    """Reuse a session factory for request-scoped database sessions."""
    return sessionmaker(bind=get_engine(), autoflush=False, autocommit=False)


def get_db() -> Generator[Session, None, None]:
    """Yield and always close a session for a database-backed API request."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()
