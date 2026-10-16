"""Endpoints del perfil de usuario (requieren token)."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.database import get_db
from app.middleware import get_current_session, get_current_user
from app.models import LoginSession, User
from app.schemas import UserOut, UserUpdate
from app.security import hash_password, verify_password

router = APIRouter(prefix="/users", tags=["Usuarios"])


@router.get("/profile", response_model=UserOut, responses={401: {"description": "No autenticado"}})
def get_profile(user: User = Depends(get_current_user)) -> User:
    """Devuelve el perfil del usuario autenticado."""
    return user


@router.put(
    "/profile",
    response_model=UserOut,
    responses={400: {"description": "Datos inválidos o contraseña actual incorrecta"}, 401: {"description": "No autenticado"}},
)
def update_profile(
    data: UserUpdate,
    user: User = Depends(get_current_user),
    session: LoginSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> User:
    """Actualiza el nombre y/o la contraseña.

    Para cambiar la contraseña se exige la actual. Al cambiarla se cierran
    todas las demás sesiones del usuario (la actual sigue activa).
    """
    if data.full_name is None and data.new_password is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "No hay campos para actualizar")

    if data.full_name is not None:
        name = data.full_name.strip()
        if len(name) < 2:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "El nombre es demasiado corto")
        user.full_name = name

    if data.new_password is not None:
        if not data.current_password or not verify_password(data.current_password, user.password_hash):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "La contraseña actual es incorrecta")
        user.password_hash = hash_password(data.new_password)
        db.execute(
            update(LoginSession)
            .where(LoginSession.user_id == user.id, LoginSession.id != session.id)
            .values(revoked=True)
        )

    db.commit()
    db.refresh(user)
    return user
