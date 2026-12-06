import time
from collections import defaultdict, deque

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse


class InMemoryRateLimitMiddleware(BaseHTTPMiddleware):
    """Simple per-process IP limiter; use a shared gateway for multi-instance deployments."""

    def __init__(self, app, requests_per_minute: int = 120):
        super().__init__(app)
        self.limit = requests_per_minute
        self.buckets: dict[str, deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next):
        if request.url.path in {"/health/live", "/health/ready"}:
            return await call_next(request)
        # Uvicorn's proxy-header handling provides the client address from Render's trusted proxy.
        # Do not trust a caller-supplied X-Forwarded-For header directly.
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        bucket = self.buckets[client_ip]
        while bucket and now - bucket[0] >= 60:
            bucket.popleft()
        if len(bucket) >= self.limit:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Please retry shortly."},
                headers={"Retry-After": "60"},
            )
        bucket.append(now)
        return await call_next(request)
