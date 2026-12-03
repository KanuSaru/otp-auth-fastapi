"""In-memory rate limiting with a sliding window.

Each (route, IP) pair keeps the timestamps of its latest requests. If the
window holds ``limit`` or more, the answer is 429.

Known limitation: the counter lives in the process's memory. With a single
Uvicorn worker (as deployed) that's enough; with several workers or servers
it would need Redis.
"""

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status

from app.config import settings


class RateLimiter:
    """Per-key request counter with a sliding window."""

    def __init__(self) -> None:
        """Creates the timestamp dictionary and the cross-thread lock."""
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()  # FastAPI runs sync routes on several threads

    def hit(self, key: str, limit: int, window_seconds: int) -> int:
        """Records a request.

        Returns:
            0 if allowed, or the seconds left before a retry is allowed.
        """
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            # Drop the requests that have left the window.
            while hits and hits[0] <= now - window_seconds:
                hits.popleft()
            if len(hits) >= limit:
                return max(1, int(hits[0] + window_seconds - now) + 1)
            hits.append(now)
            return 0

    def reset(self) -> None:
        """Clears every counter (used in the tests)."""
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def _client_ip(request: Request) -> str:
    """The client's IP. Behind a proxy such as Railway's, Uvicorn reads it from
    X-Forwarded-For thanks to ``--proxy-headers``."""
    return request.client.host if request.client else "unknown"


def rate_limit(limit: int, window_seconds: int):
    """Creates a FastAPI dependency that limits requests per IP and route.

    Usage::

        @router.post("/login", dependencies=[Depends(rate_limit(5, 60))])
    """

    def dependency(request: Request) -> None:
        """Counts the request and answers 429 if over the limit."""
        if not settings.rate_limit_enabled:
            return
        key = f"{request.url.path}:{_client_ip(request)}"
        retry_after = limiter.hit(key, limit, window_seconds)
        if retry_after:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )

    return dependency
