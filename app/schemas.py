"""Esquemas Pydantic (validación de entrada y formato de salida).

Cada esquema incluye ejemplos que aparecen en la documentación automática
(``/docs``).
"""

import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


def _validate_password_strength(value: str) -> str:
    """Valida que la contraseña tenga letras y números y quepa en bcrypt.

    bcrypt solo usa los primeros 72 bytes de la contraseña, por eso se
    rechazan contraseñas más largas en lugar de truncarlas en silencio.
    """
    if len(value.encode("utf-8")) > 72:
        raise ValueError("La contraseña no puede superar 72 bytes")
    if not re.search(r"[A-Za-z]", value) or not re.search(r"\d", value):
        raise ValueError("La contraseña debe contener al menos una letra y un número")
    return value


# ---------- Entrada ----------

class UserRegister(BaseModel):
    """Datos para registrar un usuario."""

    email: EmailStr
    password: str = Field(..., min_length=8, max_length=72)
    full_name: str = Field(..., min_length=2, max_length=120)

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"email": "erick@example.com", "password": "Segura123", "full_name": "Erick Donado"}
        }
    )

    @field_validator("password")
    @classmethod
    def check_password(cls, value: str) -> str:
        """Aplica las reglas de fortaleza de contraseña."""
        return _validate_password_strength(value)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Guarda el correo en minúsculas para evitar duplicados por mayúsculas."""
        return value.lower()

    @field_validator("full_name")
    @classmethod
    def strip_name(cls, value: str) -> str:
        """Elimina espacios sobrantes del nombre."""
        value = value.strip()
        if len(value) < 2:
            raise ValueError("El nombre es demasiado corto")
        return value


class UserLogin(BaseModel):
    """Credenciales de inicio de sesión (paso 1)."""

    email: EmailStr
    password: str = Field(..., min_length=1, max_length=72)

    model_config = ConfigDict(json_schema_extra={"example": {"email": "erick@example.com", "password": "Segura123"}})

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Normaliza el correo a minúsculas."""
        return value.lower()


class OTPVerify(BaseModel):
    """Código OTP recibido por correo (paso 2)."""

    email: EmailStr
    code: str = Field(..., pattern=r"^\d{6}$", description="Código de 6 dígitos")

    model_config = ConfigDict(json_schema_extra={"example": {"email": "erick@example.com", "code": "123456"}})

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Normaliza el correo a minúsculas."""
        return value.lower()


class OTPResend(BaseModel):
    """Solicitud de reenvío de OTP."""

    email: EmailStr

    model_config = ConfigDict(json_schema_extra={"example": {"email": "erick@example.com"}})

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Normaliza el correo a minúsculas."""
        return value.lower()


class UserUpdate(BaseModel):
    """Campos editables del perfil.

    Para cambiar la contraseña hay que enviar también la contraseña actual.
    """

    full_name: str | None = Field(None, min_length=2, max_length=120)
    current_password: str | None = Field(None, max_length=72)
    new_password: str | None = Field(None, min_length=8, max_length=72)

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"full_name": "Erick F. Donado", "current_password": "Segura123", "new_password": "NuevaClave456"}
        }
    )

    @field_validator("new_password")
    @classmethod
    def check_new_password(cls, value: str | None) -> str | None:
        """Aplica las mismas reglas de fortaleza que en el registro."""
        return _validate_password_strength(value) if value is not None else value


# ---------- Salida ----------

class UserOut(BaseModel):
    """Datos públicos del usuario (nunca incluye el hash de la contraseña)."""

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
    """Token JWT entregado tras verificar el OTP o refrescar."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(..., description="Segundos hasta que expira el token")

    model_config = ConfigDict(
        json_schema_extra={"example": {"access_token": "eyJhbGciOi...", "token_type": "bearer", "expires_in": 1800}}
    )


class MessageOut(BaseModel):
    """Respuesta genérica con un mensaje."""

    message: str

    model_config = ConfigDict(json_schema_extra={"example": {"message": "Operación exitosa"}})
