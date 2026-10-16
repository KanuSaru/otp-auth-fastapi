"""Rate limiting en memoria con ventana deslizante.

Cada combinación (ruta, IP) guarda las marcas de tiempo de sus últimas
peticiones. Si dentro de la ventana hay ``limit`` o más, se responde 429.

Limitación conocida: el contador vive en la memoria del proceso. Con un
solo worker de Uvicorn (como en este despliegue) es suficiente; con varios
workers o servidores habría que usar Redis.
"""

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status

from app.config import settings


class RateLimiter:
    """Contador de peticiones por clave con ventana deslizante."""

    def __init__(self) -> None:
        """Crea el diccionario de marcas de tiempo y el candado entre hilos."""
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()  # FastAPI atiende rutas síncronas en varios hilos

    def hit(self, key: str, limit: int, window_seconds: int) -> int:
        """Registra una petición.

        Returns:
            0 si se permite, o los segundos que faltan para poder reintentar.
        """
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            # Descarta las peticiones que ya salieron de la ventana.
            while hits and hits[0] <= now - window_seconds:
                hits.popleft()
            if len(hits) >= limit:
                return max(1, int(hits[0] + window_seconds - now) + 1)
            hits.append(now)
            return 0

    def reset(self) -> None:
        """Borra todos los contadores (se usa en los tests)."""
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def _client_ip(request: Request) -> str:
    """IP del cliente. Detrás del proxy de Railway, Uvicorn la toma de
    X-Forwarded-For gracias a ``--proxy-headers``."""
    return request.client.host if request.client else "unknown"


def rate_limit(limit: int, window_seconds: int):
    """Crea una dependencia de FastAPI que limita peticiones por IP y ruta.

    Uso::

        @router.post("/login", dependencies=[Depends(rate_limit(5, 60))])
    """

    def dependency(request: Request) -> None:
        """Cuenta la petición y responde 429 si se superó el límite."""
        if not settings.rate_limit_enabled:
            return
        key = f"{request.url.path}:{_client_ip(request)}"
        retry_after = limiter.hit(key, limit, window_seconds)
        if retry_after:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Demasiadas solicitudes. Intenta de nuevo más tarde.",
                headers={"Retry-After": str(retry_after)},
            )

    return dependency
