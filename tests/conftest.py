"""Shared pytest fixtures.

The environment variables are set BEFORE importing the app, because the
settings are read when ``app.config`` is imported.
"""

import os

os.environ["SECRET_KEY"] = "test-secret-key-that-is-longer-than-32-characters"
os.environ["DATABASE_URL"] = "sqlite://"  # in-memory database
os.environ["ENVIRONMENT"] = "test"
os.environ["EMAIL_BACKEND"] = "console"
os.environ["BCRYPT_ROUNDS"] = "4"  # faster bcrypt, for the tests only

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.rate_limit import limiter  # noqa: E402
from app.services import email_service  # noqa: E402

PASSWORD = "Secure123"
EMAIL = "erick@example.com"


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    """A clean database and rate limiter for every test."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    limiter.reset()
    # No wait between OTPs in the tests (one specific test turns it on).
    monkeypatch.setattr(settings, "otp_resend_cooldown_seconds", 0)
    yield


@pytest.fixture
def db():
    """Database session for the unit tests."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def outbox(monkeypatch):
    """Replaces real email sending and keeps the messages in a list.

    Each item is a dict with ``to``, ``name`` and ``code``.
    """
    sent: list[dict] = []

    def fake_send(to_email: str, full_name: str, code: str) -> None:
        """Keeps the email in the list instead of sending it."""
        sent.append({"to": to_email, "name": full_name, "code": code})

    monkeypatch.setattr(email_service, "send_otp_email", fake_send)
    return sent


@pytest.fixture
def client():
    """FastAPI test HTTP client."""
    with TestClient(app) as c:
        yield c


def register(client, email=EMAIL, password=PASSWORD, full_name="Erick Donado"):
    """Registers a user and returns the response."""
    return client.post("/auth/register", json={"email": email, "password": password, "full_name": full_name})


def login_and_get_token(client, outbox, email=EMAIL, password=PASSWORD) -> str:
    """Runs the full login -> OTP -> verify flow and returns the JWT."""
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    code = outbox[-1]["code"]
    r = client.post("/auth/verify-otp", json={"email": email, "code": code})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture
def token(client, outbox) -> str:
    """A valid JWT for a registered user."""
    register(client)
    return login_and_get_token(client, outbox)
