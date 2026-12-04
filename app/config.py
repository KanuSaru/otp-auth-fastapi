"""The application's settings, in one place.

Every value is read from the environment (or the ``.env`` file) with
pydantic-settings, so no secret is ever written in the code.
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Start of the placeholder SECRET_KEY in docker-compose.yml; refused in production.
INSECURE_KEY_PREFIX = "insecure-docker-compose-key"


class Settings(BaseSettings):
    """The application's environment variables.

    Each attribute matches the environment variable with the same name in
    capitals (for example ``secret_key`` -> ``SECRET_KEY``).
    """

    # env_ignore_empty: a variable that is set but empty falls back to the default.
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore", env_ignore_empty=True)

    # --- General ---
    app_name: str = "OTP Auth API"
    environment: Literal["development", "production", "test"] = "development"

    # --- Database ---
    database_url: str = "sqlite:///./auth.db"

    # --- JWT ---
    # Required: without SECRET_KEY the app won't start (so an insecure default key is never used).
    secret_key: str = Field(..., min_length=32)
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30

    # --- Passwords ---
    bcrypt_rounds: int = Field(12, ge=4, le=16)  # bcrypt cost (the tests use 4 to run fast)

    # --- OTP ---
    otp_expire_minutes: int = Field(15, ge=1, le=15)  # the assignment requires 15 minutes at most
    otp_max_attempts: int = 5          # failed attempts before the code is invalidated
    otp_resend_cooldown_seconds: int = 60  # minimum wait between two codes

    # --- Rate limiting ---
    rate_limit_enabled: bool = True
    # Proxies in front of the app that append to X-Forwarded-For (Render and
    # Railway: 1). The client IP is the entry that many places from the RIGHT,
    # because a client can put anything at the left of the header.
    # 0 = ignore the header and use the TCP peer (no proxy). Unset: 1 when
    # ENVIRONMENT=production, else 0 (local runs and docker compose).
    trusted_proxy_hops: int | None = Field(None, ge=0)

    @property
    def proxy_hops(self) -> int:
        """TRUSTED_PROXY_HOPS, or its default for the current environment."""
        if self.trusted_proxy_hops is not None:
            return self.trusted_proxy_hops
        return 1 if self.environment == "production" else 0

    # --- Email ---
    # smtp      -> smtplib (Gmail, Brevo SMTP, etc.)
    # brevo_api -> Brevo's HTTPS API (for hosts that block SMTP)
    # console   -> prints the email to the console (local development ONLY)
    email_backend: Literal["smtp", "brevo_api", "console"] = "console"
    email_from: str = "no-reply@example.com"
    email_from_name: str = "OTP Auth API"

    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_use_ssl: bool = False  # True for port 465 (direct SSL); False uses STARTTLS
    smtp_timeout: int = 10

    brevo_api_key: str = ""


@lru_cache
def get_settings() -> Settings:
    """Returns a single (cached) settings instance."""
    return Settings()


settings = get_settings()
