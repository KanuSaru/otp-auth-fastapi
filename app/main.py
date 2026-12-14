"""The FastAPI application's entry point.

Run locally::

    uvicorn app.main:app --reload
"""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import SQLAlchemyError

from app import __version__
from app.config import INSECURE_KEY_PREFIX, settings
from app.database import init_db
from app.middleware import JWTAuthMiddleware
from app.routes import auth, users

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("app")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Startup tasks: check the settings and create the tables."""
    if settings.environment == "production" and settings.email_backend == "console":
        # The "console" backend prints the OTP: it must never be used in production.
        raise RuntimeError("EMAIL_BACKEND=console is not allowed in production")
    if settings.environment == "production" and settings.secret_key.startswith(INSECURE_KEY_PREFIX):
        # docker-compose.yml ships a placeholder key so it starts with one command.
        raise RuntimeError("Set your own SECRET_KEY: the docker-compose placeholder is not allowed in production")
    init_db()
    logger.info("App started (environment=%s, email=%s)", settings.environment, settings.email_backend)
    yield


app = FastAPI(
    title=settings.app_name,
    version=__version__,
    description=(
        "Two-step authentication (an OTP sent by email) with JWTs.\n\n"
        "**Flow:** `/auth/register` → `/auth/login` (a code arrives by email) → "
        "`/auth/verify-otp` (returns the JWT) → use the **Authorize** button with the token.\n\n"
        "**Try it here:**\n"
        "1. Open `POST /auth/register`, click **Try it out** and send the example body.\n"
        "2. Send the same email and password to `POST /auth/login`. Locally the code is printed "
        "in the server's terminal (`EMAIL_BACKEND=console`).\n"
        "3. Send the email and code to `POST /auth/verify-otp` and copy `access_token`.\n"
        "4. Click **Authorize**, paste the token, and call `GET /users/profile`.\n\n"
        "Prefer a guided version? The [web page](/) runs the same flow and shows every request."
    ),
    lifespan=lifespan,
)

app.add_middleware(JWTAuthMiddleware)
app.include_router(auth.router)
app.include_router(users.router)


# ---------- Error handling ----------

@app.exception_handler(RequestValidationError)
async def validation_error_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """422 with clean messages.

    FastAPI's default response echoes the value received ("input"), which
    could reflect a password. This returns only the field and the reason.
    """
    errors = [
        {"field": ".".join(str(p) for p in err["loc"] if p != "body"), "message": err["msg"]}
        for err in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.exception_handler(SQLAlchemyError)
async def database_error_handler(_request: Request, exc: SQLAlchemyError) -> JSONResponse:
    """Generic 500 for database errors (the details only go to the log)."""
    logger.error("Database error: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.exception_handler(Exception)
async def unhandled_error_handler(_request: Request, exc: Exception) -> JSONResponse:
    """Generic 500 for any unexpected error, without exposing tracebacks."""
    logger.exception("Unhandled error: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


# ---------- Basic routes ----------

STATIC_DIR = Path(__file__).parent / "static"

# Fonts and any other files the web page needs, served by the app itself.
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    """A web page to use the API without Swagger (sign up, sign in, OTP and profile).

    It's served by the same server, so the browser calls the API on the same
    domain and no CORS setup is needed.
    """
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> FileResponse:
    """Browsers ask for this path even when the page links its icons."""
    return FileResponse(STATIC_DIR / "favicon.ico")


@app.get("/info", tags=["Status"])
def info() -> dict:
    """Basic information about the API and the OTP timings.

    ``otp_in_console`` is true when codes are printed in the server's terminal
    instead of emailed (local development), so the web page can say so.
    """
    return {
        "name": settings.app_name,
        "version": __version__,
        "docs": "/docs",
        "otp": {
            "expires_in": settings.otp_expire_minutes * 60,
            "resend_cooldown": settings.otp_resend_cooldown_seconds,
            "max_attempts": settings.otp_max_attempts,
        },
        "otp_in_console": settings.email_backend == "console",
    }


@app.get("/health", tags=["Status"])
def health() -> dict:
    """Health check for the host (Railway used it to know the app was alive)."""
    return {"status": "ok"}
