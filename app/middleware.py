"""Middleware y dependencias de autenticación.

La validación del token se hace en dos capas:

1. ``JWTAuthMiddleware`` (middleware): intercepta TODAS las peticiones a
   rutas protegidas. Revisa que venga el header ``Authorization: Bearer``,
   que la firma del JWT sea válida y que no haya expirado. Si algo falla,
   responde 401 antes de llegar a la ruta.
2. ``get_current_session`` (dependencia): consulta la tabla
   ``login_sessions`` para confirmar que la sesión no fue cerrada (logout)
   y carga el usuario. Va aparte porque necesita la sesión de base de datos
   de FastAPI.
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

# Rutas que exigen token. Se compara por prefijo exacto ("/users" o "/users/...").
PROTECTED_PATHS = ("/users", "/auth/refresh", "/auth/logout")

AUTH_HEADERS = {"WWW-Authenticate": "Bearer"}


def is_protected(path: str) -> bool:
    """Indica si una ruta requiere autenticación."""
    return any(path == p or path.startswith(p + "/") for p in PROTECTED_PATHS)


def _unauthorized(detail: str) -> JSONResponse:
    """Respuesta 401 estándar."""
    return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content={"detail": detail}, headers=AUTH_HEADERS)


class JWTAuthMiddleware(BaseHTTPMiddleware):
    """Valida el JWT de las rutas protegidas y guarda sus datos en ``request.state``."""

    async def dispatch(self, request: Request, call_next):
        """Se ejecuta en cada petición antes de la ruta."""
        if request.method == "OPTIONS" or not is_protected(request.url.path):
            return await call_next(request)

        auth = request.headers.get("Authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return _unauthorized("No autenticado")

        try:
            payload = decode_access_token(token)
        except jwt.ExpiredSignatureError:
            return _unauthorized("El token ha expirado")
        except jwt.InvalidTokenError:
            return _unauthorized("Token inválido")

        # La ruta podrá leer estos datos sin volver a decodificar el token.
        request.state.user_id = int(payload["sub"])
        request.state.token = token
        return await call_next(request)


# Solo sirve para que Swagger (/docs) muestre el botón "Authorize".
bearer_scheme = HTTPBearer(auto_error=False, description="Token JWT obtenido en /auth/verify-otp")


def get_current_session(
    request: Request,
    db: Session = Depends(get_db),
    _credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> LoginSession:
    """Devuelve la sesión activa asociada al token de la petición.

    Raises:
        HTTPException 401: si el middleware no validó un token, si la sesión
        fue revocada (logout/refresh) o si el usuario ya no existe.
    """
    token = getattr(request.state, "token", None)
    user_id = getattr(request.state, "user_id", None)
    if token is None or user_id is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "No autenticado", headers=AUTH_HEADERS)

    session = db.scalars(select(LoginSession).where(LoginSession.token == hash_token(token))).first()
    if (
        session is None
        or session.revoked
        or session.user_id != user_id
        or session.expires_at <= utcnow()
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sesión inválida o cerrada", headers=AUTH_HEADERS)

    if db.get(User, user_id) is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Usuario no encontrado", headers=AUTH_HEADERS)
    return session


def get_current_user(session: LoginSession = Depends(get_current_session), db: Session = Depends(get_db)) -> User:
    """Devuelve el usuario autenticado."""
    return db.get(User, session.user_id)
