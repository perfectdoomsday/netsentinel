import logging
import time
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.api.v1.router import api_router
from backend.app.core.config import settings
from backend.app.core.database import SessionLocal
from backend.app.core.logging import configure_logging
from backend.app.core.rate_limit import InMemoryRateLimitMiddleware
from backend.app.schemas.common import HealthResponse
from backend.app.services.bootstrap import bootstrap_admin

configure_logging()
logger = logging.getLogger("netsentinel.api")


@asynccontextmanager
async def lifespan(_: FastAPI):
    logger.info("NetSentinel API starting", extra={"environment": settings.app_env})
    if settings.bootstrap_admin_email and settings.bootstrap_admin_password:
        with SessionLocal() as db:
            bootstrap_admin(db)
    yield
    logger.info("NetSentinel API stopping")


app = FastAPI(
    title=settings.app_name,
    description="Network-flow dataset management, machine-learning training and intrusion detection API.",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
)
app.add_middleware(InMemoryRateLimitMiddleware, requests_per_minute=120)


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("x-request-id", str(uuid.uuid4()))[:80]
        start = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            logger.exception("Unhandled request failure", extra={"request_id": request_id, "path": request.url.path})
            raise
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        response.headers["X-Request-ID"] = request_id
        logger.info(
            "HTTP request",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
            },
        )
        return response


app.add_middleware(RequestLoggingMiddleware)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(_: Request, exc: StarletteHTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_: Request, exc: RequestValidationError):
    safe_errors = [{"loc": error.get("loc"), "msg": error.get("msg"), "type": error.get("type")} for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": safe_errors})


@app.exception_handler(SQLAlchemyError)
async def database_exception_handler(_: Request, exc: SQLAlchemyError):
    logger.exception("Database operation failed", exc_info=exc)
    return JSONResponse(status_code=500, content={"detail": "A database operation failed"})


@app.get("/", tags=["System"])
def root():
    return {"application": settings.app_name, "version": app.version, "docs": "/docs"}


@app.get("/health/live", response_model=HealthResponse, tags=["System"])
def liveness():
    return HealthResponse(status="ok", database="not_checked", timestamp=datetime.now(UTC))


@app.get("/health/ready", response_model=HealthResponse, tags=["System"])
def readiness():
    with SessionLocal() as db:
        db.execute(text("SELECT 1"))
    return HealthResponse(status="ready", database="connected", timestamp=datetime.now(UTC))


app.include_router(api_router)
