"""Endpoints de autenticación: registro, login con OTP, tokens y logout.

Flujo de inicio de sesión en dos pasos (2FA):

    POST /auth/login       (email + contraseña)  -> se envía OTP al correo
    POST /auth/verify-otp  (email + código)      -> se entrega el JWT
"""

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.middleware import get_current_session
from app.models import LoginSession, OTPCode, User
from app.rate_limit import rate_limit
from app.schemas import MessageOut, OTPResend, OTPVerify, TokenOut, UserLogin, UserOut, UserRegister
from app.security import DUMMY_PASSWORD_HASH, create_access_token, hash_password, hash_token, verify_password
from app.services import email_service, otp_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["Autenticación"])

INVALID_CREDENTIALS = "Credenciales inválidas"
INVALID_OTP = "Código inválido o expirado"


# ---------- Funciones auxiliares ----------

def _get_user_by_email(db: Session, email: str) -> User | None:
    """Busca un usuario por correo (ya normalizado a minúsculas)."""
    return db.scalars(select(User).where(User.email == email)).first()


def _issue_token(db: Session, user: User) -> TokenOut:
    """Crea un JWT y registra su sesión en ``login_sessions``."""
    token, expires_at = create_access_token(user.id)
    db.add(LoginSession(user_id=user.id, token=hash_token(token), expires_at=expires_at))
    db.commit()
    return TokenOut(access_token=token, expires_in=settings.access_token_expire_minutes * 60)


def _send_new_otp(db: Session, user: User) -> None:
    """Genera un OTP y lo envía por correo.

    Si el correo falla, se borra el código recién creado (para que no cuente
    para el tiempo de espera) y se responde 503.
    """
    code = otp_service.create_otp(db, user)
    try:
        email_service.send_otp_email(user.email, user.full_name, code)
    except email_service.EmailDeliveryError:
        latest = db.scalars(
            select(OTPCode).where(OTPCode.user_id == user.id).order_by(OTPCode.id.desc()).limit(1)
        ).first()
        if latest is not None:
            db.delete(latest)
            db.commit()
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "No se pudo enviar el código de verificación. Intenta de nuevo en unos minutos.",
        )


# ---------- Endpoints ----------

@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit(5, 60))],
    responses={409: {"description": "El correo ya está registrado"}, 422: {"description": "Datos inválidos"}},
)
def register(data: UserRegister, db: Session = Depends(get_db)) -> User:
    """Registra un usuario nuevo.

    El formato del correo se valida con ``EmailStr`` y la contraseña se guarda
    con bcrypt. La propiedad del correo queda comprobada en el primer login,
    porque sin acceso a la bandeja no se puede obtener el OTP.
    """
    if _get_user_by_email(db, data.email):
        raise HTTPException(status.HTTP_409_CONFLICT, "El correo ya está registrado")

    user = User(email=data.email, password_hash=hash_password(data.password), full_name=data.full_name)
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        # Dos registros simultáneos con el mismo correo: la restricción UNIQUE lo frena.
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "El correo ya está registrado")
    db.refresh(user)
    logger.info("Usuario registrado id=%s", user.id)
    return user


@router.post(
    "/login",
    response_model=MessageOut,
    dependencies=[Depends(rate_limit(5, 60))],
    responses={
        401: {"description": "Credenciales inválidas"},
        429: {"description": "Demasiados intentos o código solicitado hace muy poco"},
        503: {"description": "No se pudo enviar el correo"},
    },
)
def login(data: UserLogin, db: Session = Depends(get_db)) -> MessageOut:
    """Paso 1 del login: valida email y contraseña y envía un OTP al correo.

    Si el correo no existe se responde exactamente igual que con contraseña
    incorrecta (y tardando lo mismo), para no revelar qué correos existen.
    """
    user = _get_user_by_email(db, data.email)
    password_ok = verify_password(data.password, user.password_hash if user else DUMMY_PASSWORD_HASH)
    if user is None or not password_ok:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_CREDENTIALS)

    wait = otp_service.seconds_until_new_otp_allowed(db, user)
    if wait:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"Ya se envió un código. Espera {wait} segundos para pedir otro.",
            headers={"Retry-After": str(wait)},
        )

    _send_new_otp(db, user)
    return MessageOut(message=f"Código enviado al correo. Es válido por {settings.otp_expire_minutes} minutos.")


@router.post(
    "/verify-otp",
    response_model=TokenOut,
    dependencies=[Depends(rate_limit(5, 60))],
    responses={401: {"description": "Código inválido o expirado"}, 429: {"description": "Demasiados intentos"}},
)
def verify_otp(data: OTPVerify, db: Session = Depends(get_db)) -> TokenOut:
    """Paso 2 del login: verifica el OTP y entrega un token JWT.

    El código es de un solo uso, vence a los 15 minutos y se anula tras 5
    intentos fallidos.
    """
    user = _get_user_by_email(db, data.email)
    if user is None or not otp_service.verify_otp(db, user, data.code):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_OTP)
    logger.info("Login completado user_id=%s", user.id)
    return _issue_token(db, user)


@router.post(
    "/resend-otp",
    response_model=MessageOut,
    dependencies=[Depends(rate_limit(3, 60))],
    responses={429: {"description": "Demasiadas solicitudes"}},
)
def resend_otp(data: OTPResend, db: Session = Depends(get_db)) -> MessageOut:
    """Reenvía un OTP nuevo si el usuario tiene un login pendiente.

    Solo funciona si la persona ya pasó el paso 1 (contraseña correcta) en los
    últimos minutos; así nadie puede llenar de correos a un usuario cualquiera.
    La respuesta es siempre la misma para no revelar si el correo existe.
    """
    generic = MessageOut(
        message=(
            "Si hay un inicio de sesión pendiente para ese correo, se envió un código nuevo. "
            f"Debes esperar {settings.otp_resend_cooldown_seconds} segundos entre solicitudes."
        )
    )
    user = _get_user_by_email(db, data.email)
    if user is None or not otp_service.has_pending_otp(db, user):
        return generic
    if otp_service.seconds_until_new_otp_allowed(db, user):
        return generic
    _send_new_otp(db, user)
    return generic


@router.post(
    "/refresh",
    response_model=TokenOut,
    responses={401: {"description": "Token inválido, expirado o revocado"}},
)
def refresh(session: LoginSession = Depends(get_current_session), db: Session = Depends(get_db)) -> TokenOut:
    """Entrega un token nuevo y revoca el actual (requiere un token vigente).

    Revocar el token viejo evita que queden dos tokens válidos a la vez.
    """
    session.revoked = True
    user = db.get(User, session.user_id)
    return _issue_token(db, user)  # _issue_token hace commit de ambos cambios


@router.post(
    "/logout",
    response_model=MessageOut,
    responses={401: {"description": "Token inválido, expirado o revocado"}},
)
def logout(session: LoginSession = Depends(get_current_session), db: Session = Depends(get_db)) -> MessageOut:
    """Cierra la sesión: el token queda revocado aunque su ``exp`` no haya llegado."""
    session.revoked = True
    db.commit()
    return MessageOut(message="Sesión cerrada correctamente")
