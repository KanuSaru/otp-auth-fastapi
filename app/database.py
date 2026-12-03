"""Database setup with SQLAlchemy 2.0 (SQLite)."""

from collections.abc import Generator
from datetime import datetime, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings

engine_kwargs: dict = {}
if settings.database_url.startswith("sqlite"):
    # check_same_thread=False: FastAPI serves requests on several threads, and by default
    # SQLite only lets a connection be used on the thread that created it.
    engine_kwargs["connect_args"] = {"check_same_thread": False}
    if settings.database_url in ("sqlite://", "sqlite:///:memory:"):
        # In-memory database (tests): one shared connection so every session
        # sees the same tables.
        engine_kwargs["poolclass"] = StaticPool

engine = create_engine(settings.database_url, **engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    """Base class every model inherits from."""


def utcnow() -> datetime:
    """The current date and time in UTC, without a time zone.

    SQLite doesn't store time zones, so the app always works with "naive"
    UTC datetimes to keep comparisons consistent.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that opens one session per request and closes it at the end."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Creates the tables if they don't exist."""
    from app import models  # noqa: F401  (registers the models in Base.metadata)

    Base.metadata.create_all(bind=engine)
