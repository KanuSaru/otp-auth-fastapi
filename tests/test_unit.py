"""Tests unitarios: funciones aisladas de seguridad, OTP y rate limiting."""

from datetime import timedelta

import jwt
import pytest
from pydantic import ValidationError

from app.config import settings
from app.database import utcnow
from app.middleware import is_protected
from app.models import OTPCode, User
from app.rate_limit import RateLimiter
from app.schemas import UserRegister
from app.security import create_access_token, decode_access_token, hash_password, verify_password
from app.services import otp_service


@pytest.fixture
def user(db) -> User:
    """Usuario guardado directamente en la base de datos."""
    u = User(email="unit@example.com", password_hash=hash_password("Segura123"), full_name="Unit Test")
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


# ---------- Contraseñas ----------

def test_password_hash_and_verify():
    """El hash valida la contraseña correcta y rechaza una incorrecta."""
    hashed = hash_password("Segura123")
    assert hashed != "Segura123"
    assert verify_password("Segura123", hashed)
    assert not verify_password("Otra1234", hashed)


def test_password_hash_uses_random_salt():
    """Dos hashes de la misma contraseña son distintos (sal aleatoria de bcrypt)."""
    assert hash_password("Segura123") != hash_password("Segura123")


def test_register_schema_rejects_weak_password():
    """La contraseña debe tener letras y números."""
    with pytest.raises(ValidationError):
        UserRegister(email="a@example.com", password="soloLetras", full_name="Ana")
    with pytest.raises(ValidationError):
        UserRegister(email="no-es-un-correo", password="Segura123", full_name="Ana")


# ---------- JWT ----------

def test_jwt_contains_expected_claims():
    """El token incluye sub, exp, iat y jti, y se decodifica correctamente."""
    token, expires_at = create_access_token(42)
    payload = decode_access_token(token)
    assert payload["sub"] == "42"
    assert {"exp", "iat", "jti"} <= payload.keys()
    assert expires_at > utcnow()


def test_jwt_expired_is_rejected(monkeypatch):
    """Un token vencido lanza ExpiredSignatureError."""
    monkeypatch.setattr(settings, "access_token_expire_minutes", -1)
    token, _ = create_access_token(1)
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(token)


def test_jwt_with_wrong_signature_is_rejected():
    """Un token firmado con otra llave es inválido."""
    forged = jwt.encode({"sub": "1", "jti": "x", "type": "access", "exp": 9999999999}, "otra-llave-falsa-con-mas-de-32-caracteres", algorithm="HS256")
    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(forged)


# ---------- OTP ----------

def test_generated_otp_has_six_digits():
    """El código siempre tiene 6 dígitos numéricos."""
    for _ in range(50):
        code = otp_service.generate_otp_code()
        assert len(code) == 6 and code.isdigit()


def test_otp_is_stored_hashed_with_15_minute_expiry(db, user):
    """En la base de datos queda el HMAC, no el código, y vence en 15 minutos."""
    code = otp_service.create_otp(db, user)
    stored = db.query(OTPCode).filter_by(user_id=user.id).one()
    assert stored.code != code
    assert stored.code == otp_service.hash_otp(code)
    minutes = (stored.expires_at - stored.created_at).total_seconds() / 60
    assert minutes == pytest.approx(15, abs=0.01)


def test_otp_can_only_be_used_once(db, user):
    """Un código correcto funciona una sola vez."""
    code = otp_service.create_otp(db, user)
    assert otp_service.verify_otp(db, user, code) is True
    assert otp_service.verify_otp(db, user, code) is False


def test_expired_otp_is_rejected(db, user):
    """Un código vencido no se acepta aunque sea correcto."""
    code = otp_service.create_otp(db, user)
    otp = db.query(OTPCode).filter_by(user_id=user.id).one()
    otp.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert otp_service.verify_otp(db, user, code) is False


def test_otp_is_invalidated_after_max_attempts(db, user):
    """Tras 5 intentos fallidos el código queda anulado, incluso el correcto."""
    code = otp_service.create_otp(db, user)
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(settings.otp_max_attempts):
        assert otp_service.verify_otp(db, user, wrong) is False
    assert otp_service.verify_otp(db, user, code) is False


def test_new_otp_invalidates_previous(db, user):
    """Al generar un código nuevo, el anterior deja de servir."""
    old = otp_service.create_otp(db, user)
    new = otp_service.create_otp(db, user)
    if old != new:  # (probabilidad 1 en un millón de que coincidan)
        assert otp_service.verify_otp(db, user, old) is False
    assert otp_service.verify_otp(db, user, new) is True


# ---------- Rate limiting y middleware ----------

def test_rate_limiter_blocks_after_limit():
    """Permite N peticiones en la ventana y bloquea la siguiente."""
    rl = RateLimiter()
    assert all(rl.hit("k", limit=3, window_seconds=60) == 0 for _ in range(3))
    assert rl.hit("k", limit=3, window_seconds=60) > 0
    assert rl.hit("otra-clave", limit=3, window_seconds=60) == 0


def test_protected_paths():
    """El middleware protege solo las rutas indicadas."""
    assert is_protected("/users/profile")
    assert is_protected("/auth/logout")
    assert is_protected("/auth/refresh")
    assert not is_protected("/auth/login")
    assert not is_protected("/users-publico")
