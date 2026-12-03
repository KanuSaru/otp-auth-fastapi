"""OTP code generation and checking.

Flow:
1. ``create_otp`` invalidates the user's earlier codes, generates a new
   6-digit one with PyOTP and stores its HMAC with an expiry time.
2. ``verify_otp`` finds the current code, checks expiry and attempts, and
   marks it used if it matches (an OTP works only once).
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
    """Generates a 6-digit numeric code with PyOTP.

    A new random secret is created (``random_base32`` uses the cryptographically
    secure ``secrets`` module) and its current TOTP value is taken. The real
    expiry does NOT depend on the TOTP window but on ``expires_at`` in the
    database, which ``verify_otp`` checks.
    """
    secret = pyotp.random_base32()
    return pyotp.TOTP(secret, digits=OTP_DIGITS).now()


def hash_otp(code: str) -> str:
    """Computes the code's HMAC-SHA256 with SECRET_KEY as the key.

    With HMAC (rather than a plain SHA-256), stealing the database isn't
    enough to try all 1,000,000 possible codes: the key is needed too.
    """
    return hmac.new(settings.secret_key.encode(), code.encode(), hashlib.sha256).hexdigest()


def _active_otp(db: Session, user: User) -> OTPCode | None:
    """Returns the user's most recent unused OTP (or None)."""
    stmt = (
        select(OTPCode)
        .where(OTPCode.user_id == user.id, OTPCode.used.is_(False))
        .order_by(OTPCode.created_at.desc(), OTPCode.id.desc())
        .limit(1)
    )
    return db.scalars(stmt).first()


def seconds_until_new_otp_allowed(db: Session, user: User) -> int:
    """Seconds left before another OTP can be generated (0 if it can now).

    Stops anyone from flooding a user's inbox with codes.
    """
    last = db.scalars(
        select(OTPCode).where(OTPCode.user_id == user.id).order_by(OTPCode.created_at.desc()).limit(1)
    ).first()
    if last is None:
        return 0
    elapsed = (utcnow() - last.created_at).total_seconds()
    return max(0, math.ceil(settings.otp_resend_cooldown_seconds - elapsed))


def has_pending_otp(db: Session, user: User) -> bool:
    """Whether the user has a valid OTP, i.e. a sign-in halfway through."""
    otp = _active_otp(db, user)
    return otp is not None and otp.expires_at > utcnow()


def create_otp(db: Session, user: User) -> str:
    """Creates a new OTP for the user and returns the plain code.

    The plain code only exists in memory to be emailed; the database keeps
    only its HMAC.
    """
    # Invalidate any earlier code: only the latest one sent is valid.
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
    """Checks a user's OTP code.

    Returns False (without saying why) if there's no valid code, it expired,
    the attempts ran out or it doesn't match. A single generic answer gives
    an attacker no hints.
    """
    otp = _active_otp(db, user)
    if otp is None:
        return False

    if otp.expires_at <= utcnow() or otp.attempts >= settings.otp_max_attempts:
        otp.used = True
        db.commit()
        return False

    # compare_digest compares in constant time (prevents timing attacks).
    if not hmac.compare_digest(otp.code, hash_otp(code)):
        otp.attempts += 1
        if otp.attempts >= settings.otp_max_attempts:
            otp.used = True  # too many attempts: the code is cancelled
        db.commit()
        return False

    # Atomic mark-as-used: if two requests arrive at once with the same code,
    # only one manages to change used from False to True.
    result = db.execute(
        update(OTPCode).where(OTPCode.id == otp.id, OTPCode.used.is_(False)).values(used=True)
    )
    db.commit()
    return result.rowcount == 1
