"""Configuración centralizada de la aplicación.

Todas las variables se leen del entorno (o del archivo ``.env``) usando
pydantic-settings. Así ningún secreto queda escrito en el código.
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Variables de entorno de la aplicación.

    Cada atributo corresponde a una variable de entorno con el mismo nombre
    en mayúsculas (por ejemplo ``secret_key`` -> ``SECRET_KEY``).
    """

    # env_ignore_empty: una variable definida pero vacía usa el valor por defecto.
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore", env_ignore_empty=True)

    # --- General ---
    app_name: str = "OTP Auth API"
    environment: Literal["development", "production", "test"] = "development"

    # --- Base de datos ---
    database_url: str = "sqlite:///./auth.db"

    # --- JWT ---
    # Obligatoria: sin SECRET_KEY la app no arranca (evita usar una clave por defecto insegura).
    secret_key: str = Field(..., min_length=32)
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30

    # --- Contraseñas ---
    bcrypt_rounds: int = Field(12, ge=4, le=16)  # costo de bcrypt (los tests usan 4 para ir rápido)

    # --- OTP ---
    otp_expire_minutes: int = Field(15, ge=1, le=15)  # el parcial exige máximo 15 minutos
    otp_max_attempts: int = 5          # intentos fallidos antes de invalidar el código
    otp_resend_cooldown_seconds: int = 60  # espera mínima entre dos códigos

    # --- Rate limiting ---
    rate_limit_enabled: bool = True

    # --- Correo ---
    # smtp      -> smtplib (Gmail, Brevo SMTP, etc.)
    # brevo_api -> API HTTPS de Brevo (útil en hostings que bloquean SMTP)
    # console   -> imprime el correo en consola (SOLO desarrollo local)
    email_backend: Literal["smtp", "brevo_api", "console"] = "console"
    email_from: str = "no-reply@example.com"
    email_from_name: str = "OTP Auth API"

    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_use_ssl: bool = False  # True para el puerto 465 (SSL directo); False usa STARTTLS
    smtp_timeout: int = 10

    brevo_api_key: str = ""


@lru_cache
def get_settings() -> Settings:
    """Devuelve una única instancia de configuración (cacheada)."""
    return Settings()


settings = get_settings()
