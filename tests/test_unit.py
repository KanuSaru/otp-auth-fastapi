"""Unit tests: isolated security, OTP and rate-limiting functions."""

from datetime import timedelta

import jwt
import pytest
from pydantic import ValidationError
from starlette.requests import Request

from app.config import settings
from app.database import utcnow
from app.middleware import is_protected
from app.models import OTPCode, User
from app.rate_limit import RateLimiter, client_ip
from app.schemas import UserRegister
from app.security import create_access_token, decode_access_token, hash_password, verify_password
from app.services import otp_service


@pytest.fixture
def user(db) -> User:
    """A user saved straight to the database."""
    u = User(email="unit@example.com", password_hash=hash_password("Secure123"), full_name="Unit Test")
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


# ---------- Passwords ----------

def test_password_hash_and_verify():
    """The hash accepts the right password and rejects a wrong one."""
    hashed = hash_password("Secure123")
    assert hashed != "Secure123"
    assert verify_password("Secure123", hashed)
    assert not verify_password("Other1234", hashed)


def test_password_hash_uses_random_salt():
    """Two hashes of the same password differ (bcrypt's random salt)."""
    assert hash_password("Secure123") != hash_password("Secure123")


def test_register_schema_rejects_weak_password():
    """The password must have letters and numbers."""
    with pytest.raises(ValidationError):
        UserRegister(email="a@example.com", password="onlyLetters", full_name="Ana")
    with pytest.raises(ValidationError):
        UserRegister(email="not-an-email", password="Secure123", full_name="Ana")


# ---------- JWT ----------

def test_jwt_contains_expected_claims():
    """The token includes sub, exp, iat and jti, and decodes correctly."""
    token, expires_at = create_access_token(42)
    payload = decode_access_token(token)
    assert payload["sub"] == "42"
    assert {"exp", "iat", "jti"} <= payload.keys()
    assert expires_at > utcnow()


def test_jwt_expired_is_rejected(monkeypatch):
    """An expired token raises ExpiredSignatureError."""
    monkeypatch.setattr(settings, "access_token_expire_minutes", -1)
    token, _ = create_access_token(1)
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(token)


def test_jwt_with_wrong_signature_is_rejected():
    """A token signed with another key is invalid."""
    forged = jwt.encode({"sub": "1", "jti": "x", "type": "access", "exp": 9999999999}, "another-fake-key-longer-than-32-characters", algorithm="HS256")
    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(forged)


# ---------- OTP ----------

def test_generated_otp_has_six_digits():
    """The code always has 6 numeric digits."""
    for _ in range(50):
        code = otp_service.generate_otp_code()
        assert len(code) == 6 and code.isdigit()


def test_otp_is_stored_hashed_with_15_minute_expiry(db, user):
    """The database keeps the HMAC, not the code, and it expires in 15 minutes."""
    code = otp_service.create_otp(db, user)
    stored = db.query(OTPCode).filter_by(user_id=user.id).one()
    assert stored.code != code
    assert stored.code == otp_service.hash_otp(code)
    minutes = (stored.expires_at - stored.created_at).total_seconds() / 60
    assert minutes == pytest.approx(15, abs=0.01)


def test_otp_can_only_be_used_once(db, user):
    """A correct code works only once."""
    code = otp_service.create_otp(db, user)
    assert otp_service.verify_otp(db, user, code) is True
    assert otp_service.verify_otp(db, user, code) is False


def test_expired_otp_is_rejected(db, user):
    """An expired code is rejected even if correct."""
    code = otp_service.create_otp(db, user)
    otp = db.query(OTPCode).filter_by(user_id=user.id).one()
    otp.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert otp_service.verify_otp(db, user, code) is False


def test_otp_is_invalidated_after_max_attempts(db, user):
    """After 5 failed attempts the code is cancelled, even the right one."""
    code = otp_service.create_otp(db, user)
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(settings.otp_max_attempts):
        assert otp_service.verify_otp(db, user, wrong) is False
    assert otp_service.verify_otp(db, user, code) is False


def test_new_otp_invalidates_previous(db, user):
    """Generating a new code invalidates the previous one."""
    old = otp_service.create_otp(db, user)
    new = otp_service.create_otp(db, user)
    if old != new:  # (a one-in-a-million chance they match)
        assert otp_service.verify_otp(db, user, old) is False
    assert otp_service.verify_otp(db, user, new) is True


# ---------- Rate limiting and middleware ----------

def test_rate_limiter_blocks_after_limit():
    """Allows N requests in the window and blocks the next one."""
    rl = RateLimiter()
    assert all(rl.hit("k", limit=3, window_seconds=60) == 0 for _ in range(3))
    assert rl.hit("k", limit=3, window_seconds=60) > 0
    assert rl.hit("other-key", limit=3, window_seconds=60) == 0


def test_protected_paths():
    """The middleware protects only the listed routes."""
    assert is_protected("/users/profile")
    assert is_protected("/auth/logout")
    assert is_protected("/auth/refresh")
    assert not is_protected("/auth/login")
    assert not is_protected("/users-public")


# ---------- Startup checks ----------

def test_production_refuses_the_compose_placeholder_key(monkeypatch):
    """The placeholder SECRET_KEY from docker-compose.yml can't be used in production."""
    import asyncio

    from app.config import INSECURE_KEY_PREFIX
    from app.main import app, lifespan

    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "email_backend", "brevo_api")
    monkeypatch.setattr(settings, "secret_key", INSECURE_KEY_PREFIX + "-0123456789abcdef0123456789")

    async def start():
        async with lifespan(app):
            pass

    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        asyncio.run(start())


# ---------- Client IP behind a proxy ----------

def _request(headers=(), peer="192.0.2.1"):
    """A bare Starlette request with the given headers and TCP peer."""
    raw = [(k.lower().encode(), v.encode()) for k, v in headers]
    return Request({"type": "http", "headers": raw, "client": (peer, 1234)})


def test_client_ip_counts_proxy_hops_from_the_right(monkeypatch):
    """The N-th X-Forwarded-For entry from the right; the TCP peer when there is none."""
    xff = [("X-Forwarded-For", "6.6.6.6, 203.0.113.7, 10.1.1.1")]
    monkeypatch.setattr(settings, "trusted_proxy_hops", 1)
    assert client_ip(_request(xff)) == "10.1.1.1"
    monkeypatch.setattr(settings, "trusted_proxy_hops", 2)
    assert client_ip(_request(xff)) == "203.0.113.7"
    # Header missing or shorter than the hop count: the TCP peer.
    assert client_ip(_request()) == "192.0.2.1"
    monkeypatch.setattr(settings, "trusted_proxy_hops", 5)
    assert client_ip(_request(xff)) == "192.0.2.1"
    monkeypatch.setattr(settings, "trusted_proxy_hops", 0)
    assert client_ip(_request(xff)) == "192.0.2.1"


def test_proxy_hops_default_depends_on_environment(monkeypatch):
    """Unset TRUSTED_PROXY_HOPS: 1 in production (behind a host's proxy), else 0."""
    monkeypatch.setattr(settings, "trusted_proxy_hops", None)
    monkeypatch.setattr(settings, "environment", "production")
    assert settings.proxy_hops == 1
    monkeypatch.setattr(settings, "environment", "development")
    assert settings.proxy_hops == 0
