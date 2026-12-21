"""Database engine and session management.

The engine owns the connection pool. Individual API operations should use
short-lived sessions obtained from the session factory.
"""

from collections.abc import Generator
from functools import lru_cache

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_database_url


@lru_cache
def get_engine():
    """Create and cache one SQLAlchemy engine for the application process."""
    # pool_pre_ping checks pooled connections before use and helps detect stale ones.
    return create_engine(get_database_url(), pool_pre_ping=True)


@lru_cache
def get_session_factory():
    """Create a reusable factory for request-scoped database sessions."""
    # Disable autoflush and autocommit so callers control transaction boundaries.
    return sessionmaker(bind=get_engine(), autoflush=False, autocommit=False)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session and close it even if the request raises an error."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        # Always release the session's connection back to the pool.
        session.close()
