"""Utilidades de seguridad: hashing de contraseñas y tokens JWT."""

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from app.config import settings


# ---------- Contraseñas ----------

def hash_password(password: str) -> str:
    """Genera el hash bcrypt de una contraseña.

    bcrypt incluye una sal aleatoria en cada hash, por lo que dos usuarios con
    la misma contraseña tendrán hashes distintos.
    """
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=settings.bcrypt_rounds)).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Compara una contraseña con su hash bcrypt en tiempo constante."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        # Hash con formato inválido: se trata como contraseña incorrecta.
        return False


# Hash "falso" para gastar el mismo tiempo cuando el correo no existe. Así un
# atacante no puede saber si un correo está registrado midiendo el tiempo de
# respuesta del login.
DUMMY_PASSWORD_HASH = hash_password("dummy-password-for-timing-1")


# ---------- JWT ----------

def create_access_token(user_id: int) -> tuple[str, datetime]:
    """Crea un JWT firmado para el usuario.

    Claims incluidos:
        sub: id del usuario (como texto, según el estándar).
        iat: momento de emisión.
        exp: momento de expiración (lo valida PyJWT automáticamente).
        jti: identificador único del token, hace que cada token sea distinto.
        type: "access".

    Returns:
        Tupla (token, fecha de expiración en UTC sin zona horaria).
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
    """Valida firma y expiración de un JWT y devuelve su contenido.

    Raises:
        jwt.ExpiredSignatureError: si el token ya expiró.
        jwt.InvalidTokenError: si la firma o el formato son inválidos.
    """
    payload = jwt.decode(
        token,
        settings.secret_key,
        algorithms=[settings.jwt_algorithm],  # lista fija: evita el ataque "alg=none"
        options={"require": ["exp", "sub", "jti"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Tipo de token inválido")
    return payload


def hash_token(token: str) -> str:
    """SHA-256 del token, que es lo que se guarda en ``login_sessions``."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
