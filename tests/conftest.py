"""Fixtures compartidas de pytest.

Las variables de entorno se fijan ANTES de importar la app, porque la
configuración se lee al importar ``app.config``.
"""

import os

os.environ["SECRET_KEY"] = "test-secret-key-que-tiene-mas-de-32-caracteres"
os.environ["DATABASE_URL"] = "sqlite://"  # base de datos en memoria
os.environ["ENVIRONMENT"] = "test"
os.environ["EMAIL_BACKEND"] = "console"
os.environ["BCRYPT_ROUNDS"] = "4"  # bcrypt más rápido solo para los tests

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.rate_limit import limiter  # noqa: E402
from app.services import email_service  # noqa: E402

PASSWORD = "Segura123"
EMAIL = "erick@example.com"


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    """Base de datos y rate limiter limpios en cada test."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    limiter.reset()
    # Sin espera entre OTPs en los tests (un test concreto la activa).
    monkeypatch.setattr(settings, "otp_resend_cooldown_seconds", 0)
    yield


@pytest.fixture
def db():
    """Sesión de base de datos para los tests unitarios."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def outbox(monkeypatch):
    """Reemplaza el envío real de correos y guarda los mensajes en una lista.

    Cada elemento es un dict con ``to``, ``name`` y ``code``.
    """
    sent: list[dict] = []

    def fake_send(to_email: str, full_name: str, code: str) -> None:
        """Guarda el correo en la lista en vez de enviarlo."""
        sent.append({"to": to_email, "name": full_name, "code": code})

    monkeypatch.setattr(email_service, "send_otp_email", fake_send)
    return sent


@pytest.fixture
def client():
    """Cliente HTTP de pruebas de FastAPI."""
    with TestClient(app) as c:
        yield c


def register(client, email=EMAIL, password=PASSWORD, full_name="Erick Donado"):
    """Registra un usuario y devuelve la respuesta."""
    return client.post("/auth/register", json={"email": email, "password": password, "full_name": full_name})


def login_and_get_token(client, outbox, email=EMAIL, password=PASSWORD) -> str:
    """Hace el flujo completo login -> OTP -> verify y devuelve el JWT."""
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    code = outbox[-1]["code"]
    r = client.post("/auth/verify-otp", json={"email": email, "code": code})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture
def token(client, outbox) -> str:
    """Token JWT válido de un usuario registrado."""
    register(client)
    return login_and_get_token(client, outbox)
