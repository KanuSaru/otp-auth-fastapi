"""Generación y validación de códigos OTP.

Flujo:
1. ``create_otp`` invalida los códigos anteriores del usuario, genera uno
   nuevo de 6 dígitos con PyOTP y guarda su HMAC con fecha de expiración.
2. ``verify_otp`` busca el código vigente, controla expiración e intentos y
   lo marca como usado si coincide (un OTP solo sirve una vez).
"""

import hashlib
import hmac
import math
from datetime import timedelta

import pyotp
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import settings
from app.database import utcnow
from app.models import OTPCode, User

OTP_DIGITS = 6


def generate_otp_code() -> str:
    """Genera un código numérico de 6 dígitos con PyOTP.

    Se crea un secreto aleatorio nuevo (``random_base32`` usa el módulo
    ``secrets``, criptográficamente seguro) y se toma el valor TOTP actual.
    La expiración real NO depende de la ventana TOTP sino de ``expires_at``
    en la base de datos, que se controla en ``verify_otp``.
    """
    secret = pyotp.random_base32()
    return pyotp.TOTP(secret, digits=OTP_DIGITS).now()


def hash_otp(code: str) -> str:
    """Calcula el HMAC-SHA256 del código usando SECRET_KEY como llave.

    Con HMAC (y no un SHA-256 simple) no basta con robar la base de datos para
    probar los 1.000.000 de códigos posibles: también se necesita la llave.
    """
    return hmac.new(settings.secret_key.encode(), code.encode(), hashlib.sha256).hexdigest()


def _active_otp(db: Session, user: User) -> OTPCode | None:
    """Devuelve el OTP más reciente sin usar del usuario (o None)."""
    stmt = (
        select(OTPCode)
        .where(OTPCode.user_id == user.id, OTPCode.used.is_(False))
        .order_by(OTPCode.created_at.desc(), OTPCode.id.desc())
        .limit(1)
    )
    return db.scalars(stmt).first()


def seconds_until_new_otp_allowed(db: Session, user: User) -> int:
    """Segundos que faltan para poder generar otro OTP (0 si ya se puede).

    Evita que alguien bombardee el correo de un usuario con códigos.
    """
    last = db.scalars(
        select(OTPCode).where(OTPCode.user_id == user.id).order_by(OTPCode.created_at.desc()).limit(1)
    ).first()
    if last is None:
        return 0
    elapsed = (utcnow() - last.created_at).total_seconds()
    return max(0, math.ceil(settings.otp_resend_cooldown_seconds - elapsed))


def has_pending_otp(db: Session, user: User) -> bool:
    """Indica si el usuario tiene un OTP vigente, es decir, un login a medio camino."""
    otp = _active_otp(db, user)
    return otp is not None and otp.expires_at > utcnow()


def create_otp(db: Session, user: User) -> str:
    """Crea un OTP nuevo para el usuario y devuelve el código en texto plano.

    El texto plano solo existe en memoria para enviarlo por correo; en la base
    de datos queda únicamente su HMAC.
    """
    # Invalida cualquier código anterior: solo el último enviado es válido.
    db.execute(
        update(OTPCode).where(OTPCode.user_id == user.id, OTPCode.used.is_(False)).values(used=True)
    )
    code = generate_otp_code()
    now = utcnow()
    db.add(
        OTPCode(
            user_id=user.id,
            code=hash_otp(code),
            expires_at=now + timedelta(minutes=settings.otp_expire_minutes),
            created_at=now,
        )
    )
    db.commit()
    return code


def verify_otp(db: Session, user: User, code: str) -> bool:
    """Verifica el código OTP de un usuario.

    Devuelve False (sin decir por qué) si no hay código vigente, si expiró,
    si se agotaron los intentos o si no coincide. Dar un único mensaje
    genérico no le da pistas a un atacante.
    """
    otp = _active_otp(db, user)
    if otp is None:
        return False

    if otp.expires_at <= utcnow() or otp.attempts >= settings.otp_max_attempts:
        otp.used = True
        db.commit()
        return False

    # compare_digest compara en tiempo constante (evita ataques de tiempo).
    if not hmac.compare_digest(otp.code, hash_otp(code)):
        otp.attempts += 1
        if otp.attempts >= settings.otp_max_attempts:
            otp.used = True  # demasiados intentos: el código queda anulado
        db.commit()
        return False

    # Marcado atómico como usado: si dos peticiones llegan a la vez con el
    # mismo código, solo una logra cambiar used de False a True.
    result = db.execute(
        update(OTPCode).where(OTPCode.id == otp.id, OTPCode.used.is_(False)).values(used=True)
    )
    db.commit()
    return result.rowcount == 1
