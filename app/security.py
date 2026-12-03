"""Security helpers: password hashing and JWTs."""

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from app.config import settings


# ---------- Passwords ----------

def hash_password(password: str) -> str:
    """Returns the bcrypt hash of a password.

    bcrypt adds a random salt to every hash, so two users with the same
    password get different hashes.
    """
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=settings.bcrypt_rounds)).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Compares a password with its bcrypt hash in constant time."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        # A malformed hash counts as a wrong password.
        return False


# A "dummy" hash to spend the same time when the email doesn't exist, so an
# attacker can't tell whether an email is registered by timing the login.
DUMMY_PASSWORD_HASH = hash_password("dummy-password-for-timing-1")


# ---------- JWT ----------

def create_access_token(user_id: int) -> tuple[str, datetime]:
    """Creates a signed JWT for the user.

    Claims:
        sub: the user's id (as text, per the standard).
        iat: when it was issued.
        exp: when it expires (PyJWT checks it automatically).
        jti: a unique token id, so every token is different.
        type: "access".

    Returns:
        A tuple (token, expiry in UTC without a time zone).
    """
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {
        "sub": str(user_id),
        "iat": now,
        "exp": expires,
        "jti": uuid.uuid4().hex,
        "type": "access",
    }
    token = jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)
    return token, expires.replace(tzinfo=None)


def decode_access_token(token: str) -> dict:
    """Checks a JWT's signature and expiry and returns its contents.

    Raises:
        jwt.ExpiredSignatureError: if the token has expired.
        jwt.InvalidTokenError: if the signature or format is invalid.
    """
    payload = jwt.decode(
        token,
        settings.secret_key,
        algorithms=[settings.jwt_algorithm],  # a fixed list: prevents the "alg=none" attack
        options={"require": ["exp", "sub", "jti"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Invalid token type")
    return payload


def hash_token(token: str) -> str:
    """The token's SHA-256, which is what ``login_sessions`` stores."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
