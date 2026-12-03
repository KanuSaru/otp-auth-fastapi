"""Authentication endpoints: sign-up, OTP sign-in, tokens and logout.

Two-step sign-in (2FA):

    POST /auth/login       (email + password)  -> an OTP is emailed
    POST /auth/verify-otp  (email + code)      -> the JWT is returned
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
from app.schemas import MessageOut, OTPResend, OTPSentOut, OTPVerify, TokenOut, UserLogin, UserOut, UserRegister
from app.security import DUMMY_PASSWORD_HASH, create_access_token, hash_password, hash_token, verify_password
from app.services import email_service, otp_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["Authentication"])

INVALID_CREDENTIALS = "Invalid credentials"
INVALID_OTP = "Invalid or expired code"


# ---------- Helpers ----------

def _get_user_by_email(db: Session, email: str) -> User | None:
    """Finds a user by email (already lowercased)."""
    return db.scalars(select(User).where(User.email == email)).first()


def _issue_token(db: Session, user: User) -> TokenOut:
    """Creates a JWT and records its session in ``login_sessions``."""
    token, expires_at = create_access_token(user.id)
    db.add(LoginSession(user_id=user.id, token=hash_token(token), expires_at=expires_at))
    db.commit()
    return TokenOut(access_token=token, expires_in=settings.access_token_expire_minutes * 60)


def _otp_sent(message: str) -> OTPSentOut:
    """Builds the answer for a sent code with the configured timings."""
    return OTPSentOut(
        message=message,
        expires_in=settings.otp_expire_minutes * 60,
        resend_after=settings.otp_resend_cooldown_seconds,
    )


def _send_new_otp(db: Session, user: User) -> None:
    """Generates an OTP and emails it.

    If the email fails, the new code is deleted (so it doesn't count toward
    the cooldown) and the answer is 503.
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
            "The verification code couldn't be sent. Try again in a few minutes.",
        )


# ---------- Endpoints ----------

@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit(5, 60))],
    responses={409: {"description": "The email is already registered"}, 422: {"description": "Invalid data"}},
)
def register(data: UserRegister, db: Session = Depends(get_db)) -> User:
    """Registers a new user.

    The email's format is checked with ``EmailStr`` and the password is stored
    with bcrypt. Ownership of the email is proven at the first sign-in, since
    the OTP can't be obtained without access to the inbox.
    """
    if _get_user_by_email(db, data.email):
        raise HTTPException(status.HTTP_409_CONFLICT, "The email is already registered")

    user = User(email=data.email, password_hash=hash_password(data.password), full_name=data.full_name)
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        # Two simultaneous sign-ups with the same email: the UNIQUE constraint stops the second.
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "The email is already registered")
    db.refresh(user)
    logger.info("User registered id=%s", user.id)
    return user


@router.post(
    "/login",
    response_model=OTPSentOut,
    dependencies=[Depends(rate_limit(5, 60))],
    responses={
        401: {"description": "Invalid credentials"},
        429: {"description": "Too many attempts, or a code was requested too recently"},
        503: {"description": "The email couldn't be sent"},
    },
)
def login(data: UserLogin, db: Session = Depends(get_db)) -> OTPSentOut:
    """Sign-in step 1: checks email and password and emails an OTP.

    An unknown email gets exactly the same answer as a wrong password (and
    takes the same time), so it doesn't reveal which emails exist.

    If a code was sent less than a minute ago the answer is 429 with
    ``Retry-After`` and ``X-OTP-Pending: true``: the earlier code still works,
    so a client can go straight to the code step. (The password was already
    checked, so this reveals nothing to someone without it.)
    """
    user = _get_user_by_email(db, data.email)
    password_ok = verify_password(data.password, user.password_hash if user else DUMMY_PASSWORD_HASH)
    if user is None or not password_ok:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_CREDENTIALS)

    wait = otp_service.seconds_until_new_otp_allowed(db, user)
    if wait:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"A code was already sent. Wait {wait} seconds to ask for another.",
            headers={"Retry-After": str(wait), "X-OTP-Pending": "true"},
        )

    _send_new_otp(db, user)
    return _otp_sent(f"Code sent by email. It's valid for {settings.otp_expire_minutes} minutes.")


@router.post(
    "/verify-otp",
    response_model=TokenOut,
    dependencies=[Depends(rate_limit(5, 60))],
    responses={401: {"description": "Invalid or expired code"}, 429: {"description": "Too many attempts"}},
)
def verify_otp(data: OTPVerify, db: Session = Depends(get_db)) -> TokenOut:
    """Sign-in step 2: checks the OTP and returns a JWT.

    The code works once, expires after 15 minutes and is cancelled after 5
    failed attempts.
    """
    user = _get_user_by_email(db, data.email)
    if user is None or not otp_service.verify_otp(db, user, data.code):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_OTP)
    logger.info("Sign-in completed user_id=%s", user.id)
    return _issue_token(db, user)


@router.post(
    "/resend-otp",
    response_model=OTPSentOut,
    dependencies=[Depends(rate_limit(3, 60))],
    responses={429: {"description": "Too many requests"}},
)
def resend_otp(data: OTPResend, db: Session = Depends(get_db)) -> OTPSentOut:
    """Sends a new OTP if the user has a sign-in in progress.

    It only works if the person passed step 1 (correct password) in the last
    few minutes, so nobody can flood an arbitrary user's inbox. The answer is
    always the same so it doesn't reveal whether the email exists.
    """
    generic = _otp_sent(
        "If a sign-in is in progress for that email, a new code was sent. "
        f"Requests must be {settings.otp_resend_cooldown_seconds} seconds apart."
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
    responses={401: {"description": "Invalid, expired or revoked token"}},
)
def refresh(session: LoginSession = Depends(get_current_session), db: Session = Depends(get_db)) -> TokenOut:
    """Returns a new token and revokes the current one (needs a valid token).

    Revoking the old token means two valid tokens never exist at once.
    """
    session.revoked = True
    user = db.get(User, session.user_id)
    return _issue_token(db, user)  # _issue_token commits both changes


@router.post(
    "/logout",
    response_model=MessageOut,
    responses={401: {"description": "Invalid, expired or revoked token"}},
)
def logout(session: LoginSession = Depends(get_current_session), db: Session = Depends(get_db)) -> MessageOut:
    """Signs out: the token is revoked even if its ``exp`` hasn't arrived."""
    session.revoked = True
    db.commit()
    return MessageOut(message="Signed out")
