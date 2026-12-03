"""Pydantic schemas (input validation and output format).

Each schema includes examples that show up in the automatic docs (``/docs``).
"""

import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


def _validate_password_strength(value: str) -> str:
    """Checks that the password has letters and numbers and fits in bcrypt.

    bcrypt only uses the first 72 bytes of a password, so longer passwords
    are rejected instead of being silently cut.
    """
    if len(value.encode("utf-8")) > 72:
        raise ValueError("The password can't be longer than 72 bytes")
    if not re.search(r"[A-Za-z]", value) or not re.search(r"\d", value):
        raise ValueError("The password must contain at least one letter and one number")
    return value


# ---------- Input ----------

class UserRegister(BaseModel):
    """Data to register a user."""

    email: EmailStr
    password: str = Field(..., min_length=8, max_length=72)
    full_name: str = Field(..., min_length=2, max_length=120)

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"email": "erick@example.com", "password": "Secure123", "full_name": "Erick Donado"}
        }
    )

    @field_validator("password")
    @classmethod
    def check_password(cls, value: str) -> str:
        """Applies the password strength rules."""
        return _validate_password_strength(value)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Stores the email in lowercase so capitals can't create duplicates."""
        return value.lower()

    @field_validator("full_name")
    @classmethod
    def strip_name(cls, value: str) -> str:
        """Removes extra spaces from the name."""
        value = value.strip()
        if len(value) < 2:
            raise ValueError("The name is too short")
        return value


class UserLogin(BaseModel):
    """Sign-in credentials (step 1)."""

    email: EmailStr
    password: str = Field(..., min_length=1, max_length=72)

    model_config = ConfigDict(json_schema_extra={"example": {"email": "erick@example.com", "password": "Secure123"}})

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Lowercases the email."""
        return value.lower()


class OTPVerify(BaseModel):
    """The OTP code received by email (step 2)."""

    email: EmailStr
    code: str = Field(..., pattern=r"^\d{6}$", description="6-digit code")

    model_config = ConfigDict(json_schema_extra={"example": {"email": "erick@example.com", "code": "123456"}})

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Lowercases the email."""
        return value.lower()


class OTPResend(BaseModel):
    """Request to resend the OTP."""

    email: EmailStr

    model_config = ConfigDict(json_schema_extra={"example": {"email": "erick@example.com"}})

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Lowercases the email."""
        return value.lower()


class UserUpdate(BaseModel):
    """Editable profile fields.

    Changing the password also requires the current password.
    """

    full_name: str | None = Field(None, min_length=2, max_length=120)
    current_password: str | None = Field(None, max_length=72)
    new_password: str | None = Field(None, min_length=8, max_length=72)

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"full_name": "Erick F. Donado", "current_password": "Secure123", "new_password": "NewPassword456"}
        }
    )

    @field_validator("new_password")
    @classmethod
    def check_new_password(cls, value: str | None) -> str | None:
        """Applies the same strength rules as registration."""
        return _validate_password_strength(value) if value is not None else value


# ---------- Output ----------

class UserOut(BaseModel):
    """The user's public data (never includes the password hash)."""

    id: int
    email: EmailStr
    full_name: str
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(
        from_attributes=True,
        json_schema_extra={
            "example": {
                "id": 1,
                "email": "erick@example.com",
                "full_name": "Erick Donado",
                "created_at": "2026-10-16T18:00:00",
                "updated_at": "2026-10-16T18:00:00",
            }
        },
    )


class TokenOut(BaseModel):
    """JWT returned after verifying the OTP or refreshing."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(..., description="Seconds until the token expires")

    model_config = ConfigDict(
        json_schema_extra={"example": {"access_token": "eyJhbGciOi...", "token_type": "bearer", "expires_in": 1800}}
    )


class MessageOut(BaseModel):
    """Generic response with a message."""

    message: str

    model_config = ConfigDict(json_schema_extra={"example": {"message": "Done"}})


class OTPSentOut(MessageOut):
    """Answer to a sign-in or resend: the message plus the code's timings."""

    expires_in: int = Field(..., description="Seconds until the code expires")
    resend_after: int = Field(..., description="Seconds before another code can be requested")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"message": "Code sent by email. It's valid for 15 minutes.", "expires_in": 900, "resend_after": 60}
        }
    )
