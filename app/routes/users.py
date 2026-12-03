"""User profile endpoints (they need a token)."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.database import get_db
from app.middleware import get_current_session, get_current_user
from app.models import LoginSession, User
from app.schemas import UserOut, UserUpdate
from app.security import hash_password, verify_password

router = APIRouter(prefix="/users", tags=["Users"])


@router.get("/profile", response_model=UserOut, responses={401: {"description": "Not authenticated"}})
def get_profile(user: User = Depends(get_current_user)) -> User:
    """Returns the signed-in user's profile."""
    return user


@router.put(
    "/profile",
    response_model=UserOut,
    responses={400: {"description": "Invalid data or wrong current password"}, 401: {"description": "Not authenticated"}},
)
def update_profile(
    data: UserUpdate,
    user: User = Depends(get_current_user),
    session: LoginSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> User:
    """Updates the name, the password, or both.

    Changing the password requires the current one. Changing it closes all
    the user's other sessions (the current one stays active).
    """
    if data.full_name is None and data.new_password is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "No fields to update")

    if data.full_name is not None:
        name = data.full_name.strip()
        if len(name) < 2:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "The name is too short")
        user.full_name = name

    if data.new_password is not None:
        if not data.current_password or not verify_password(data.current_password, user.password_hash):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "The current password is wrong")
        user.password_hash = hash_password(data.new_password)
        db.execute(
            update(LoginSession)
            .where(LoginSession.user_id == user.id, LoginSession.id != session.id)
            .values(revoked=True)
        )

    db.commit()
    db.refresh(user)
    return user
