"""Configuración de la base de datos con SQLAlchemy 2.0 (SQLite)."""

from collections.abc import Generator
from datetime import datetime, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings

engine_kwargs: dict = {}
if settings.database_url.startswith("sqlite"):
    # check_same_thread=False: FastAPI atiende peticiones en varios hilos y SQLite,
    # por defecto, solo permite usar la conexión en el hilo que la creó.
    engine_kwargs["connect_args"] = {"check_same_thread": False}
    if settings.database_url in ("sqlite://", "sqlite:///:memory:"):
        # Base en memoria (tests): una sola conexión compartida para que todas
        # las sesiones vean las mismas tablas.
        engine_kwargs["poolclass"] = StaticPool

engine = create_engine(settings.database_url, **engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    """Clase base de la que heredan todos los modelos."""


def utcnow() -> datetime:
    """Fecha y hora actual en UTC, sin zona horaria.

    SQLite no guarda la zona horaria, así que trabajamos siempre con
    datetimes "naive" en UTC para que las comparaciones sean consistentes.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


def get_db() -> Generator[Session, None, None]:
    """Dependencia de FastAPI que abre una sesión por petición y la cierra al final."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Crea las tablas si no existen."""
    from app import models  # noqa: F401  (registra los modelos en Base.metadata)

    Base.metadata.create_all(bind=engine)
