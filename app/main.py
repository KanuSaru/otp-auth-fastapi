"""Punto de entrada de la aplicación FastAPI.

Ejecutar en local::

    uvicorn app.main:app --reload
"""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app import __version__
from app.config import settings
from app.database import init_db
from app.middleware import JWTAuthMiddleware
from app.routes import auth, users

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("app")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Tareas al arrancar: validar configuración y crear tablas."""
    if settings.environment == "production" and settings.email_backend == "console":
        # El backend "console" imprime el OTP: jamás debe usarse en producción.
        raise RuntimeError("EMAIL_BACKEND=console no está permitido en producción")
    init_db()
    logger.info("App iniciada (entorno=%s, correo=%s)", settings.environment, settings.email_backend)
    yield


app = FastAPI(
    title=settings.app_name,
    version=__version__,
    description=(
        "Sistema de autenticación con verificación en dos pasos (OTP por correo) y tokens JWT.\n\n"
        "**Flujo:** `/auth/register` → `/auth/login` (llega un código al correo) → "
        "`/auth/verify-otp` (devuelve el JWT) → usar el botón **Authorize** con el token."
    ),
    lifespan=lifespan,
)

app.add_middleware(JWTAuthMiddleware)
app.include_router(auth.router)
app.include_router(users.router)


# ---------- Manejo de errores ----------

@app.exception_handler(RequestValidationError)
async def validation_error_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """422 con mensajes limpios.

    La respuesta por defecto de FastAPI devuelve el valor recibido ("input"),
    lo que podría reflejar una contraseña. Aquí solo se devuelve el campo y el
    motivo.
    """
    errors = [
        {"field": ".".join(str(p) for p in err["loc"] if p != "body"), "message": err["msg"]}
        for err in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.exception_handler(SQLAlchemyError)
async def database_error_handler(_request: Request, exc: SQLAlchemyError) -> JSONResponse:
    """500 genérico para errores de base de datos (el detalle solo va al log)."""
    logger.error("Error de base de datos: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Error interno del servidor"})


@app.exception_handler(Exception)
async def unhandled_error_handler(_request: Request, exc: Exception) -> JSONResponse:
    """500 genérico para cualquier error no previsto, sin exponer trazas."""
    logger.exception("Error no controlado: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Error interno del servidor"})


# ---------- Rutas básicas ----------

STATIC_DIR = Path(__file__).parent / "static"


@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    """Página web para usar la API sin Swagger (registro, login, OTP y perfil).

    Se sirve desde el mismo servidor, así el navegador llama a la API en el
    mismo dominio y no hace falta configurar CORS.
    """
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/info", tags=["Estado"])
def info() -> dict:
    """Información básica de la API."""
    return {"name": settings.app_name, "version": __version__, "docs": "/docs"}


@app.get("/health", tags=["Estado"])
def health() -> dict:
    """Chequeo de salud para el hosting (Railway lo usa para saber si la app está viva)."""
    return {"status": "ok"}
