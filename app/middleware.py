"""Authentication middleware and dependencies.

The token is checked in two layers:

1. ``JWTAuthMiddleware`` (middleware): intercepts EVERY request to a
   protected route. It checks for the ``Authorization: Bearer`` header,
   that the JWT's signature is valid and that it hasn't expired. If any of
   that fails, it answers 401 before the route runs.
2. ``get_current_session`` (dependency): looks up the ``login_sessions``
   table to confirm the session wasn't closed (logout) and loads the user.
   It's separate because it needs FastAPI's database session.
"""

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware

from app.database import get_db, utcnow
from app.models import LoginSession, User
from app.security import decode_access_token, hash_token

# Routes that require a token, matched by exact prefix ("/users" or "/users/...").
PROTECTED_PATHS = ("/users", "/auth/refresh", "/auth/logout")

AUTH_HEADERS = {"WWW-Authenticate": "Bearer"}


def is_protected(path: str) -> bool:
    """Whether a route requires authentication."""
    return any(path == p or path.startswith(p + "/") for p in PROTECTED_PATHS)


def _unauthorized(detail: str) -> JSONResponse:
    """Standard 401 response."""
    return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content={"detail": detail}, headers=AUTH_HEADERS)


class JWTAuthMiddleware(BaseHTTPMiddleware):
    """Checks the JWT on protected routes and stores its data in ``request.state``."""

    async def dispatch(self, request: Request, call_next):
        """Runs on every request, before the route."""
        if request.method == "OPTIONS" or not is_protected(request.url.path):
            return await call_next(request)

        auth = request.headers.get("Authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return _unauthorized("Not authenticated")

        try:
            payload = decode_access_token(token)
        except jwt.ExpiredSignatureError:
            return _unauthorized("The token has expired")
        except jwt.InvalidTokenError:
            return _unauthorized("Invalid token")

        # The route can read these without decoding the token again.
        request.state.user_id = int(payload["sub"])
        request.state.token = token
        return await call_next(request)


# Only there so Swagger (/docs) shows the "Authorize" button.
bearer_scheme = HTTPBearer(auto_error=False, description="JWT obtained from /auth/verify-otp")


def get_current_session(
    request: Request,
    db: Session = Depends(get_db),
    _credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> LoginSession:
    """Returns the active session tied to the request's token.

    Raises:
        HTTPException 401: if the middleware didn't validate a token, if the
        session was revoked (logout/refresh) or if the user no longer exists.
    """
    token = getattr(request.state, "token", None)
    user_id = getattr(request.state, "user_id", None)
    if token is None or user_id is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated", headers=AUTH_HEADERS)

    session = db.scalars(select(LoginSession).where(LoginSession.token == hash_token(token))).first()
    if (
        session is None
        or session.revoked
        or session.user_id != user_id
        or session.expires_at <= utcnow()
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or closed session", headers=AUTH_HEADERS)

    if db.get(User, user_id) is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User not found", headers=AUTH_HEADERS)
    return session


def get_current_user(session: LoginSession = Depends(get_current_session), db: Session = Depends(get_db)) -> User:
    """Returns the signed-in user."""
    return db.get(User, session.user_id)
